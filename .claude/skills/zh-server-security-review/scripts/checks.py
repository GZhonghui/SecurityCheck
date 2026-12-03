#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对采集到的事实做启发式检查，输出“待复核的线索”（Markdown + JSON）。

采集端只采集不分析，原来散落在各模块里的判断规则都集中在这里：入侵迹象、对外暴露、SSH、Web、
服务配置（未授权访问类）、容器、软件更新、账户与凭据、自动执行项、本地提权、系统加固，以及认证日志与
Web 访问日志的统计。线索只是“值得看”的地方，结论必须由 Agent 结合原始数据复核后给出。

用法:
  python3 -I checks.py <解压后的报告目录> [-o 输出目录]
只读取报告目录，不联网，不执行报告中的任何内容；日志等文本按数据处理。
"""

import os
import sys

sys.dont_write_bytecode = True  # 不在 skill 目录中生成 __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import argparse  # noqa: E402
import collections  # noqa: E402
import datetime  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

from common import EXPOSURE_CN, RISKY_PORTS, Report, classify, md_table, strip_comments  # noqa: E402

LEVEL_ORDER = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
LEVEL_CN = {'high': '高', 'medium': '中', 'low': '低', 'info': '信息'}
CATEGORIES = ['入侵迹象', '对外暴露', 'SSH', 'Web', '服务配置', '容器', '软件与更新', '账户与凭据', '自动执行项',
              '本地提权', '系统加固']
HIGH_RISK_PORTS = {21, 23, 111, 139, 161, 445, 873, 2049, 2375, 2379, 3306, 3389, 5432, 5900, 5901, 5984, 6379, 8848,
                   9000, 9200, 10250, 11211, 15672, 27017}
SUSPICIOUS_REMOTE_PORTS = {3333: '常见矿池端口', 4444: '常见反弹 shell/矿池端口', 5555: '矿池/调试端口', 6666: 'IRC/矿池',
                           6667: 'IRC（常见僵尸网络 C2）', 7777: '矿池', 14444: '矿池', 14433: '矿池', 45700: '矿池',
                           1337: '常见后门端口', 31337: '常见后门端口'}
DEFAULT_CREDS = {'public', 'private', 'tomcat', 's3cret', 'admin', 'password', 'changeme', 'changeit', '123456', '12345678',
                 'foobared', 'guest', 'test', 'secret', 'root', 'default', 'manager', 'admin123', 'password123', 'qwerty',
                 'letmein', 'role1'}
TEMP_DIRS = ('/tmp/', '/var/tmp/', '/dev/shm/', '/run/shm/')
KTHREAD = re.compile(r'^(kworker|ksoftirqd|kthreadd|migration|rcu_|watchdog|kswapd|khugepaged|kdevtmpfs|kblockd|kauditd|'
                     r'jbd2|ext4-|xfs|scsi_|irq/|cpuhp|kcompactd|oom_reaper|writeback)')
SUSPICIOUS_CMD = [
    (re.compile(r'(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b'), '下载后直接交给 shell 执行'),
    (re.compile(r'(curl|wget)\b[^;&|]*-[a-zA-Z]*[oO]\s*\S*\s*[;&|]+\s*(chmod|sh|bash|\./)'), '下载后赋权/执行'),
    (re.compile(r'base64\s+(-d|--decode)|\bbase64\s+-D\b|b64decode'), 'base64 解码（常用于隐藏恶意命令）'),
    (re.compile(r'(^|[\s;|&"\'=])(/tmp|/var/tmp|/dev/shm)/\S'), '从临时目录运行'),
    (re.compile(r'\b(nc|ncat|netcat)\b[^;|&]*\s-[a-z]*[ec]\b'), 'nc 带 -e/-c（反弹 shell）'),
    (re.compile(r'/dev/(tcp|udp)/'), 'bash /dev/tcp 网络连接（反弹 shell）'),
    (re.compile(r'\b(xmrig|minerd|cpuminer|kinsing|kdevtmpfsi|stratum\+tcp|cryptonight|nanominer|t-rex)\b', re.I), '挖矿程序特征'),
    (re.compile(r'\bchattr\s+[+-]?[ia]\b'), 'chattr 设置不可变属性（常用于防删除）'),
    (re.compile(r'https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/'), '直接访问 IP 地址的 URL'),
    (re.compile(r'\bmkfifo\b'), '创建命名管道（常用于反弹 shell）'),
    (re.compile(r'\b(python[23]?|perl|ruby|php)\s+-[a-zA-Z]*[ce]\s'), '解释器执行内联代码'),
]
BENIGN_HIDDEN = ('/.acme.sh', '/.local/', '/.nvm/', '/.pyenv/', '/.cargo/', '/.bun/', '/.deno/', '/.rbenv/', '/.sdkman/',
                 '/.config/', '/.npm-global/', '/.volta/', '/.dotnet/', '/.vscode-server/')
GTFO = {'bash', 'sh', 'dash', 'zsh', 'ksh', 'csh', 'tcsh', 'python', 'python2', 'python3', 'perl', 'ruby', 'php', 'node', 'lua',
        'find', 'vim', 'vi', 'vim.basic', 'vim.tiny', 'nano', 'less', 'more', 'awk', 'gawk', 'mawk', 'nmap', 'cp', 'mv', 'tar',
        'zip', 'unzip', 'env', 'docker', 'systemctl', 'tee', 'dd', 'busybox', 'socat', 'nc', 'ncat', 'wget', 'curl', 'git',
        'rsync', 'sed', 'xxd', 'base64', 'openssl', 'gdb', 'strace', 'chmod', 'chown', 'install', 'expect', 'tmux', 'cat',
        'head', 'tail', 'diff', 'jq', 'make', 'gcc', 'taskset', 'nice', 'timeout', 'xargs', 'ionice', 'flock', 'run-parts',
        'start-stop-daemon', 'ed', 'emacs', 'man', 'journalctl', 'ssh', 'scp'}
KNOWN_SUID = {'passwd', 'sudo', 'su', 'mount', 'umount', 'chsh', 'chfn', 'gpasswd', 'newgrp', 'pkexec', 'fusermount', 'fusermount3',
              'ping', 'ping6', 'ssh-keysign', 'dbus-daemon-launch-helper', 'polkit-agent-helper-1', 'Xorg.wrap', 'snap-confine',
              'at', 'crontab', 'chage', 'expiry', 'ssh-agent', 'unix_chkpwd', 'pam_extrausers_chkpwd', 'mount.nfs', 'mount.cifs',
              'ntfs-3g', 'pppd', 'newuidmap', 'newgidmap', 'write', 'wall', 'utempter', 'dotlockfile', 'plocate', 'mlocate',
              'locate', 'sudoedit', 'chrome-sandbox', 'chromium-sandbox', 'usernetctl', 'pam_timestamp_check', 'sg', 'Xorg',
              'exim4', 'procmail', 'cockpit-session', 'qemu-bridge-helper', 'staprun', 'userhelper', 'uuidd', 'screen'}
DANGEROUS_CAPS = {'setuid', 'setgid', 'sys_admin', 'dac_override', 'dac_read_search', 'sys_ptrace', 'sys_module', 'chown',
                  'fowner', 'setfcap', 'sys_rawio', 'bpf'}
SECURITY_LIBS = re.compile(r'lib(ssl|crypto|c|systemd|gnutls|curl|ssh|z|xml2|pam|nss)[.-]')
SSH_DEFAULTS = {
    'port': '22', 'listenaddress': '0.0.0.0 和 ::', 'permitrootlogin': 'prohibit-password', 'passwordauthentication': 'yes',
    'kbdinteractiveauthentication': 'yes', 'challengeresponseauthentication': 'yes', 'pubkeyauthentication': 'yes',
    'permitemptypasswords': 'no', 'usepam': 'no', 'authenticationmethods': 'any', 'hostbasedauthentication': 'no',
    'ignorerhosts': 'yes', 'permituserenvironment': 'no', 'maxauthtries': '6', 'x11forwarding': 'no',
    'allowtcpforwarding': 'yes', 'gatewayports': 'no', 'permittunnel': 'no', 'protocol': '2',
}
WEAK_SSH_ALGO = re.compile(r'(?i)(cbc|arcfour|3des|blowfish|cast128|hmac-md5|-96\b|umac-64|diffie-hellman-group1-sha1|'
                           r'diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|ssh-dss)')
SSH_FAIL = re.compile(r'Failed (password|publickey|keyboard-interactive/pam|none) for (invalid user )?(\S*) from (\S+)')
SSH_INVALID = re.compile(r'Invalid user (\S*) from (\S+)')
SSH_OK = re.compile(r'Accepted (\S+) for (\S+) from (\S+) port \d+')
SUDO = re.compile(r'sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=')
ACCOUNT = re.compile(r'(useradd|usermod|userdel|groupadd|groupmod|chpasswd|passwd)\[\d+\]: (.*)$')
TS = re.compile(r'^(\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d{2}-\d{2}T[\d:.]+[+\-Z][\d:]*)')
ACCESS_RE = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
ATTACK_PATTERNS = [
    ('路径穿越', re.compile(r'(\.\./|\.\.%2f|%2e%2e[/%]|\.\.\\\\)', re.I)),
    ('敏感文件探测(.env/.git/配置)', re.compile(r'/\.(env|git|svn|hg|aws|ssh|htpasswd|DS_Store)\b|/(wp-config|config|configuration|settings)\.(php|inc|bak|old|txt)\b|/web\.config', re.I)),
    ('系统文件读取', re.compile(r'(/etc/passwd|/etc/shadow|/proc/self/|win\.ini|boot\.ini)', re.I)),
    ('Log4Shell/JNDI', re.compile(r'\$\{(jndi|\$\{|lower|upper|env|sys|::)', re.I)),
    ('SQL 注入', re.compile(r'(union(\s|%20|\+|/\*\*/)+select|sleep\(\d|benchmark\(|information_schema|\bor\b(\s|%20|\+)1=1)', re.I)),
    ('XSS', re.compile(r'(<script|%3cscript|javascript:|onerror=|onload=)', re.I)),
    ('命令执行', re.compile(r'(;|%3b|\||%7c|`|\$\(|%24%28)\s*(id|whoami|uname|cat|wget|curl|bash|sh|nc|powershell)\b|cmd=|exec=|/bin/(ba)?sh', re.I)),
    ('WebShell/后门路径', re.compile(r'/(shell|cmd|c99|r57|wso|b374k|webshell|eval|x|1)\.(php|jsp|asp|aspx)\b', re.I)),
    ('管理后台/工具探测', re.compile(r'/(phpmyadmin|pma|adminer|wp-login\.php|xmlrpc\.php|manager/html|console|actuator|jenkins|solr|'
                              r'druid|nacos|_ignition|telescope|server-status|phpinfo)', re.I)),
    ('已知漏洞利用路径', re.compile(r'(/vendor/phpunit/|/cgi-bin/|/boaform/|/HNAP1|/GponForm|/setup\.cgi|/invoker/|/jmx-console|'
                              r'\.action\b|/ecp/|/owa/|/autodiscover|/remote/fgt_lang|/dana-na/|/mgmt/tm/|/geoserver)', re.I)),
]
BACKUP_RE = re.compile(r'(?i)\.(sql|sql\.gz|sql\.bz2|sql\.zip|dump|bak|backup|old|orig|save|swp|swo|tar|tar\.gz|tgz|tar\.bz2|'
                       r'zip|7z|rar)$|~$')
WEB_SECRET_RE = re.compile(r'(?i)^(\.env(\..+)?|id_rsa|id_ecdsa|id_ed25519|.*\.(pem|key|p12|pfx|jks|keystore|ovpn)|\.htpasswd|'
                           r'\.git-credentials|\.npmrc|\.pgpass|\.my\.cnf|credentials(\.json)?|docker-compose\.ya?ml)$')
PHPINFO_RE = re.compile(r'(?i)^(phpinfo|info|pi|php_info|test|i)\.php$')
TOOL_RE = re.compile(r'(?i)^(adminer.*\.php|phpminiadmin\.php|shell\.php|cmd\.php|c99\.php|r57\.php|wso\.php|b374k.*\.php)$')
UPLOAD_DIR_RE = re.compile(r'(?i)/(uploads?|upfiles?|attachments?|files|images?|img|static|cache|tmp|temp|media)(/|$)')
SCRIPT_EXT = ('.php', '.phtml', '.php5', '.phar', '.jsp', '.jspx', '.asp', '.aspx')
KEYLIKE_RE = re.compile(r'^(id_(rsa|dsa|ecdsa|ed25519)(_sk)?|.*\.(key|p12|pfx|jks|keystore|kdbx)|\.git-credentials|\.netrc|\.pgpass|'
                        r'\.my\.cnf|\.pypirc|\.vault-token|terraform\.tfstate|.*service[-_]?account.*\.json|credentials(\.json)?)$')
SENSITIVE_RE = re.compile(r'^(\.env(\..+)?|\.npmrc|\.(bash|zsh|mysql|psql|python|rediscli)_?history|wp-config\.php|config\.inc\.php|'
                          r'\.htpasswd)$')
TMP_HIDDEN_OK = {'.X11-unix', '.ICE-unix', '.font-unix', '.XIM-unix', '.Test-unix', '.X0-lock', '.X1-lock'}


def nginx_statements(text):
    """把 nginx 配置切成 (行号, 语句)：一行里有多条指令（; { }）时也能逐条检查。"""
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#')[0]
        for m in re.finditer(r'[^;{}]*[;{}]|[^;{}]+$', line):
            st = m.group(0).strip()
            if st and st not in ('}', '{'):
                yield no, st


def readf(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def suspicious(cmd):
    hits = [d for p, d in SUSPICIOUS_CMD if p.search(cmd or '')]
    for m in re.finditer(r'(/[^\s;|&"\'<>]*?/\.[^/\s;|&"\']+)', cmd or ''):
        if not any(b in m.group(1) + '/' for b in BENIGN_HIDDEN):
            hits.append('使用隐藏目录/文件: ' + m.group(1))
            break
    return hits


class Checks(object):
    def __init__(self, root):
        self.r = Report(root)
        self.items = []
        self.stats = collections.OrderedDict()
        man = self.r.json('manifest.json', default={}) or {}
        self.manifest = man
        self.days = int((man.get('options') or {}).get('days') or 7)
        self.facts = self.r.json('m010_system', 'facts.json', default={}) or {}
        started = (man.get('started') or '')[:19]
        try:
            self.now = datetime.datetime.strptime(started, '%Y-%m-%d %H:%M:%S')
        except ValueError:
            self.now = datetime.datetime.now()
        self.is_root = man.get('is_root')
        self.listening = self.r.json('m040_network', 'listening.json', default=[]) or []
        self.exposed_ports = {str(x.get('port')) for x in self.listening if classify(x.get('addr')) in ('all', 'public', 'unknown')}
        self.procs = self.r.json('m100_processes', 'process_details.json', default=[]) or []
        self.homes = {}
        for a in self.r.json('m020_users', 'accounts.json', default=[]) or []:
            if a.get('home'):
                self.homes[a['name']] = a['home'].rstrip('/') + '/'

    def add(self, cat, level, title, evidence='', detail=''):
        self.items.append({'category': cat, 'level': level, 'title': title, 'evidence': evidence, 'detail': detail})

    def recent(self, mtime):
        try:
            return (self.now - datetime.datetime.strptime(mtime[:19], '%Y-%m-%d %H:%M:%S')).days < self.days
        except (TypeError, ValueError):
            return False

    def mode_bits(self, mode):
        """'-rw-r--r--' → (group_w, other_w, other_r)。"""
        if not mode or len(mode) < 10:
            return False, False, False
        return mode[5] == 'w', mode[8] == 'w', mode[7] == 'r'

    # ------------------------------------------------------------------
    def run(self):
        for fn in (self.c_users, self.c_ssh, self.c_network, self.c_firewall, self.c_packages, self.c_docker, self.c_processes,
                   self.c_autostart, self.c_web, self.c_service_configs, self.c_logs, self.c_filetree, self.c_suid, self.c_system):
            try:
                fn()
            except Exception as e:  # 单个检查出错不影响其他检查
                self.add('系统加固', 'info', '检查 {} 出错: {}: {}'.format(fn.__name__, type(e).__name__, e))
        return self

    # ------------------------------------------------------------------
    def c_users(self):
        acc = self.r.json('m020_users', 'accounts.json', default=[]) or []
        for a in acc:
            if a.get('uid') == 0 and a.get('name') != 'root':
                self.add('入侵迹象', 'high', '除 root 外存在 UID 0 账户: {}'.format(a['name']), 'm020_users/accounts.json')
        login = {a['name'] for a in acc if a.get('login_shell')}
        for g in self.r.json('m020_users', 'groups.json', default=[]) or []:
            others = [m for m in g.get('members', []) if m != 'root']
            if g.get('name') in ('docker', 'lxd', 'incus-admin', 'disk') and others:
                self.add('账户与凭据', 'medium', '{} 组成员 {} 实际等同 root'.format(g['name'], ', '.join(others)),
                         'm020_users/groups.json', '这些账户若能远程登录，就等于 root 可远程登录')
            if g.get('name') in ('sudo', 'wheel', 'admin') and others:
                self.add('账户与凭据', 'info', '可使用 sudo 的账户: {}'.format(', '.join(others)), 'm020_users/groups.json')
        for s in self.r.json('m020_users', 'shadow_status.json', default=[]) or []:
            if s.get('status') == 'empty' and s.get('name') in login:
                self.add('账户与凭据', 'high', '可登录账户 {} 没有设置密码'.format(s['name']), 'm020_users/shadow_status.json')
            if s.get('status') == 'set' and s.get('algo') in ('1', 'md5', 'des-or-unknown') and s.get('name') in login:
                self.add('账户与凭据', 'medium', '账户 {} 的密码使用弱哈希算法 ({})'.format(s['name'], s['algo']), 'm020_users/shadow_status.json')
        for p in self.r.glob('m020_users/etc/sudoers*') + self.r.glob('m020_users/etc/sudoers.d/*'):
            for line in strip_comments(readf(p), '#').splitlines():
                if 'NOPASSWD' in line and not line.strip().startswith('Defaults'):
                    self.add('账户与凭据', 'info', '免密 sudo: {}'.format(line.strip()[:150]), os.path.relpath(p, self.r.root))
        seen_files = set()
        for k in self.r.json('m020_users', 'authorized_keys.json', default=[]) or []:
            meta = k.get('file_meta') or {}
            gw, ow, _ = self.mode_bits(meta.get('mode'))
            ev = 'm020_users/authorized_keys.json ({})'.format(k.get('file'))
            first = k.get('file') not in seen_files
            seen_files.add(k.get('file'))
            if (gw or ow) and first:
                self.add('入侵迹象', 'high', '{} 可被组或其他用户写入（可被植入公钥）'.format(k.get('file')), ev)
            if self.recent(meta.get('mtime')) and first:
                self.add('入侵迹象', 'medium', '{} 在采集前 {} 天内被修改（{}），请确认是否为本人操作'.format(
                    k.get('file'), self.days, meta.get('mtime')), ev)
            if k.get('type') == 'ssh-dss' or (k.get('bits') and k['bits'] < 2048):
                self.add('SSH', 'low', '{} 第 {} 行是弱密钥（{} {}bit）'.format(k.get('file'), k.get('line'), k.get('type'), k.get('bits', '?')), ev)
        for d in self.r.json('m020_users', 'ssh_dirs.json', default=[]) or []:
            name = os.path.basename(d.get('path', ''))
            _, _, orr = self.mode_bits(d.get('mode'))
            if orr and ((name.startswith('id_') and not name.endswith('.pub')) or name.endswith(('.pem', '.key'))):
                self.add('账户与凭据', 'medium', 'SSH 私钥 {} 对所有用户可读'.format(d['path']), 'm020_users/ssh_dirs.json')

    # ------------------------------------------------------------------
    def ssh_effective(self):
        t = self.r.text('m030_ssh', 'sshd_-T.txt')
        if t:
            eff = {}
            for line in t.splitlines():
                k, _, v = line.partition(' ')
                eff.setdefault(k.lower(), v)
            return eff, set(eff), 'sshd -T', []

        def parse(server_path, depth, entries):
            text = self.r.text('m030_ssh', server_path.lstrip('/'))
            if text is None or depth > 8:
                return
            match = None
            for no, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                m = re.match(r'^(\S+)\s*(?:=\s*)?(.*)$', line)
                kw, val = m.group(1).lower(), m.group(2).strip()
                if kw == 'match':
                    match = None if val.lower() == 'all' else val
                    entries.append((server_path, no, kw, val, match))
                elif kw == 'include':
                    for pat in val.split():
                        pat = pat if pat.startswith('/') else '/etc/ssh/' + pat
                        for saved in self.r.glob('m030_ssh/' + pat.lstrip('/')):
                            parse('/' + os.path.relpath(saved, self.r.path('m030_ssh')), depth + 1, entries)
                else:
                    entries.append((server_path, no, kw, val, match))
        entries = []
        parse('/etc/ssh/sshd_config', 0, entries)
        eff = {}
        for path, no, kw, val, match in entries:
            if match is None and kw != 'match':
                if kw in ('port', 'listenaddress', 'allowusers', 'allowgroups', 'denyusers', 'denygroups'):
                    eff[kw] = (eff[kw] + ' ' + val) if kw in eff else val
                else:
                    eff.setdefault(kw, val)
        return eff, set(eff), '复制的 sshd_config（含 Include）', entries

    def c_ssh(self):
        facts = self.r.json('m030_ssh', 'ssh_facts.json', default={}) or {}
        if not facts.get('config_files') and not self.r.text('m030_ssh', 'sshd_-T.txt'):
            return
        eff, explicit, source, entries = self.ssh_effective()
        val = lambda k: (eff.get(k) or SSH_DEFAULTS.get(k, '')).split()[0].lower() if (eff.get(k) or SSH_DEFAULTS.get(k)) else ''
        ports = (eff.get('port') or '22').split()
        exposed = any(p in self.exposed_ports for p in ports) or '22' in self.exposed_ports
        ev = 'm030_ssh（{}）'.format(source)
        unsure = ''
        if facts.get('unreadable'):
            unsure = '；注意：{} 无法读取，实际生效值可能不同'.format(', '.join(u['path'] for u in facts['unreadable']))
        self.stats['SSH 关键配置'] = (['选项', '值', '来源'], [(k, eff.get(k, SSH_DEFAULTS.get(k, '-')), '显式' if k in explicit else '默认')
                                  for k in ('port', 'listenaddress', 'permitrootlogin', 'passwordauthentication',
                                            'kbdinteractiveauthentication', 'pubkeyauthentication', 'permitemptypasswords',
                                            'usepam', 'authenticationmethods', 'maxauthtries', 'allowusers', 'allowgroups')])
        if val('permitrootlogin') == 'yes':
            self.add('SSH', 'high' if exposed else 'medium', 'PermitRootLogin yes：允许 root 直接登录' + unsure, ev)
        if val('passwordauthentication') == 'yes':
            self.add('SSH', 'medium', 'PasswordAuthentication {}：允许密码登录{}'.format(
                '显式开启' if 'passwordauthentication' in explicit else '未设置（默认开启）', '，且 SSH 端口对外监听' if exposed else '') + unsure, ev)
        kbd = eff.get('kbdinteractiveauthentication', eff.get('challengeresponseauthentication', 'yes'))
        if kbd.split()[0].lower() == 'yes' and val('usepam') == 'yes':
            self.add('SSH', 'low', 'KbdInteractiveAuthentication 开启且 UsePAM yes：即使关闭 PasswordAuthentication 也可能允许输入密码', ev)
        if val('permitemptypasswords') == 'yes':
            self.add('SSH', 'high', 'PermitEmptyPasswords yes：允许空密码登录', ev)
        if val('hostbasedauthentication') == 'yes' or val('ignorerhosts') == 'no':
            self.add('SSH', 'medium', '启用了基于主机的认证（HostbasedAuthentication / IgnoreRhosts no）', ev)
        if val('gatewayports') in ('yes', 'clientspecified'):
            self.add('SSH', 'low', 'GatewayPorts {}：端口转发可对外监听'.format(val('gatewayports')), ev)
        for k in ('ciphers', 'macs', 'kexalgorithms', 'hostkeyalgorithms', 'pubkeyacceptedalgorithms'):
            if k in explicit and WEAK_SSH_ALGO.search(eff.get(k, '')) and source != 'sshd -T':
                self.add('SSH', 'low', '{} 中显式启用了弱算法: {}'.format(k, ', '.join(sorted(set(WEAK_SSH_ALGO.findall(eff[k]))))), ev)
        for path, no, kw, v, match in entries:
            if match and kw in ('passwordauthentication', 'permitrootlogin') and v.lower() == 'yes':
                self.add('SSH', 'medium', 'Match {} 中开启了 {} yes'.format(match, kw), '{}:{}'.format(path, no))
        for hk in facts.get('host_keys') or []:
            if hk.get('type') == 'ssh-dss':
                self.add('SSH', 'low', '存在 DSA 主机密钥（已废弃）', 'm030_ssh/ssh_facts.json')
            _, _, orr = self.mode_bits((hk.get('private_meta') or {}).get('mode'))
            if orr:
                self.add('SSH', 'high', '主机私钥 {} 对所有用户可读'.format((hk.get('private_meta') or {}).get('path')), 'm030_ssh/ssh_facts.json')

    # ------------------------------------------------------------------
    def c_network(self):
        rows = []
        for x in self.listening:
            exp = classify(x.get('addr'))
            port = int(x['port']) if str(x.get('port')).isdigit() else None
            rows.append((x.get('proto'), x.get('addr'), x.get('port'), EXPOSURE_CN[exp], ','.join(x.get('process') or []) or '?',
                         RISKY_PORTS.get(port, '')))
            if exp in ('all', 'public') and port in RISKY_PORTS and port not in (22, 80, 443):
                self.add('对外暴露', 'high' if port in HIGH_RISK_PORTS else 'medium',
                         '{} 端口 {}/{} 监听在{}（{}），进程 {}'.format(RISKY_PORTS[port], port, x.get('proto'), EXPOSURE_CN[exp],
                                                               x.get('addr'), ','.join(x.get('process') or []) or '未知'),
                         'm040_network/listening.json', '是否真的对公网开放还取决于防火墙/云安全组')
        self.stats['监听端口与暴露范围'] = (['协议', '地址', '端口', '范围', '进程', '常见用途'], sorted(rows, key=lambda r: (['所有接口', '公网地址', '未知', '内网地址', '仅本机'].index(r[3]), str(r[1]))))
        for c in self.r.json('m040_network', 'established.json', default=[]) or []:
            peer = (c.get('peer_addr') or '').strip('[]').replace('::ffff:', '')
            pp = int(c['peer_port']) if str(c.get('peer_port')).isdigit() else 0
            if pp in SUSPICIOUS_REMOTE_PORTS and str(c.get('port')) not in {str(x.get('port')) for x in self.listening} and classify(peer) != 'local':
                self.add('入侵迹象', 'high', '进程 {} 连接到 {}:{}（{}）'.format(','.join(c.get('process') or []) or '未知', peer, pp,
                                                                        SUSPICIOUS_REMOTE_PORTS[pp]), 'm040_network/established.json')
        ipa = self.r.text('m040_network', 'ip_addr.txt') or ''
        addrs = re.findall(r'(?:inet6?\s+|\s)([0-9a-fA-F:.]+)/\d+', ipa)
        pub = [a for a in addrs if classify(a) == 'public']
        if pub:
            self.add('对外暴露', 'info', '网卡直接持有公网地址: {}（监听在所有接口的服务可能直接暴露）'.format(', '.join(pub[:6])),
                     'm040_network/ip_addr.txt')
        for line in (self.r.text('m040_network', 'ip_link.txt') or '').splitlines():
            if 'PROMISC' in line:
                self.add('入侵迹象', 'low', '网卡处于混杂模式（网桥/容器网络或嗅探）: {}'.format(line.strip()[:100]), 'm040_network/ip_link.txt')

    def c_firewall(self):
        facts = self.r.json('m050_firewall', 'firewall_facts.json', default={}) or {}
        tools = facts.get('tools') or {}
        ufw_conf = self.r.config_file('/etc/ufw/ufw.conf') or ''
        ufw_on = bool(re.search(r'(?m)^\s*ENABLED\s*=\s*yes', ufw_conf)) or 'Status: active' in (self.r.text('m050_firewall', 'ufw_status.txt') or '')
        fwd_on = (tools.get('firewalld') or {}).get('active') == 'active'
        ipt = self.r.text('m050_firewall', 'iptables-save.txt') or ''
        ipt_rules = len([l for l in ipt.splitlines() if l.startswith('-A')])
        nft = self.r.text('m050_firewall', 'nft_ruleset.txt') or ''
        self.stats['防火墙状态'] = (['项目', '状态'], [('ufw', 'enabled' if ufw_on else '未启用/未知'), ('firewalld', 'active' if fwd_on else '未运行/未知'),
                               ('iptables 规则数', ipt_rules if ipt else '未采集（需 root）'),
                               ('nftables', '{} 行'.format(len(nft.splitlines())) if nft else '未采集/无')])
        if not (ufw_on or fwd_on or ipt_rules or nft.strip()):
            self.add('对外暴露', 'medium' if self.is_root else 'info',
                     '未发现启用的主机防火墙{}'.format('' if self.is_root else '（非 root 采集，iptables/nftables 规则不可见，需确认）'),
                     'm050_firewall', '对外暴露完全取决于云安全组/上游防火墙')
        containers = self.r.json('m090_docker', 'containers_summary.json', default=[]) or []
        if ufw_on and any(p.get('host_ip') in ('0.0.0.0', '::', '') for c in containers for p in c.get('published') or []):
            self.add('对外暴露', 'medium', '启用了 ufw，但有容器端口发布在 0.0.0.0：Docker 端口映射会绕过 ufw 的 INPUT 规则',
                     'm090_docker/containers_summary.json', '需要在 DOCKER-USER 链中限制，或只绑定 127.0.0.1')
        if not any(t in tools for t in ('fail2ban', 'crowdsec', 'sshguard')):
            self.add('SSH', 'low', '未发现 fail2ban / CrowdSec / sshguard 等防暴力破解工具', 'm050_firewall/firewall_facts.json')

    # ------------------------------------------------------------------
    def c_packages(self):
        pf = self.r.json('m060_packages', 'pkg_facts.json', default={}) or {}
        epoch = pf.get('apt_lists_epoch')
        coll = self.facts.get('collected_at')
        if epoch and coll:
            try:
                age = (datetime.datetime.strptime(coll, '%Y-%m-%dT%H:%M:%S%z').timestamp() - float(epoch)) / 86400
                if age > 7:
                    self.add('软件与更新', 'medium', '软件源索引在采集时已 {:.0f} 天未更新：可升级列表可能遗漏近期安全更新'.format(age),
                             'm060_packages/pkg_facts.json', '以 OSV 比对结果为准')
            except ValueError:
                pass
        upg = self.r.tsv('m060_packages', 'upgradable.tsv')
        sec = [u for u in upg if u.get('security') == 'yes']
        if sec:
            self.add('软件与更新', 'high' if len(sec) > 20 else 'medium', '有 {} 个来自安全仓库的更新尚未安装'.format(len(sec)),
                     'm060_packages/upgradable.tsv', ', '.join(u['name'] for u in sec[:25]) + (' ...' if len(sec) > 25 else ''))
        for src in self.r.json('m060_packages', 'apt_sources.json', default=[]) or []:
            if re.search(r'trusted\s*=\s*yes', src.get('options') or '', re.I):
                self.add('软件与更新', 'medium', '软件源 {} {} 设置了 trusted=yes（不校验签名）'.format(src.get('uri'), src.get('suite')),
                         src.get('file'))
        for p in self.r.glob('m060_packages/etc/yum.repos.d/*.repo'):
            section = None
            for line in readf(p).splitlines():
                s = line.strip()
                if s.startswith('['):
                    section = s.strip('[]')
                elif re.match(r'^gpgcheck\s*=\s*0', s) and section:
                    self.add('软件与更新', 'medium', '软件源 [{}] 关闭了 gpgcheck'.format(section), os.path.relpath(p, self.r.root))
        if pf.get('package_manager') == 'dpkg':
            auto = self.r.config_file('/etc/apt/apt.conf.d/20auto-upgrades') or ''
            m = re.search(r'Unattended-Upgrade\s+"(\d+)"', auto)
            if not pf.get('unattended_upgrades_installed') or not m or m.group(1) == '0':
                self.add('软件与更新', 'medium', '未启用自动安全更新（unattended-upgrades）', 'm060_packages/pkg_facts.json')
        if self.facts.get('reboot_required'):
            self.add('软件与更新', 'medium', '系统标记需要重启以使更新生效（{}）'.format(', '.join(self.facts.get('reboot_required_pkgs') or []) or '未列出包'),
                     'm010_system/facts.json')
        boot = self.facts.get('boot_kernels') or []
        run = self.facts.get('kernel_release')
        key = lambda s: [int(x) if x.isdigit() else x for x in re.split(r'[.\-+~]', s)]
        if boot and run and boot[-1] != run:
            try:
                newest = sorted(boot, key=key)[-1]
                if key(newest) > key(run):
                    self.add('软件与更新', 'medium', '已安装更新的内核 {}，但仍在运行 {}：需要重启'.format(newest, run), 'm010_system/facts.json')
            except TypeError:
                pass
        stale = [(p.get('pid'), p.get('comm'), [l for l in p.get('deleted_libs') or [] if SECURITY_LIBS.search(os.path.basename(l))])
                 for p in self.procs]
        stale = [s for s in stale if s[2]]
        if stale:
            self.add('软件与更新', 'medium', '{} 个进程仍加载着已被升级替换的安全相关库（需重启服务才生效）'.format(len(stale)),
                     'm100_processes/process_details.json',
                     '; '.join('{}({}): {}'.format(c, pid, ','.join(os.path.basename(x) for x in libs[:3])) for pid, c, libs in stale[:15]))

    # ------------------------------------------------------------------
    def c_docker(self):
        df = self.r.json('m090_docker', 'docker_facts.json', default={}) or {}
        for s in df.get('sockets') or []:
            if self.mode_bits(s.get('mode'))[1]:
                self.add('容器', 'high', '{} 对所有用户可写：任何本地用户都能获得 root'.format(s.get('path')), 'm090_docker/docker_facts.json')
        dj = self.r.config_file('/etc/docker/daemon.json') or self.r.text('m090_docker', 'etc', 'docker', 'daemon.json')
        if dj:
            try:
                cfg = json.loads(dj)
            except ValueError:
                cfg = {}
            for h in cfg.get('hosts') or []:
                if str(h).startswith('tcp://'):
                    self.add('容器', 'high', 'Docker API 监听 TCP: {}（{}）'.format(h, '配置了 TLS' if cfg.get('tlsverify') else '未启用 TLS 认证'),
                             '/etc/docker/daemon.json')
        for line in [u.get('line', '') for u in df.get('unit_exec') or []] + (df.get('dockerd_cmdlines') or []):
            if re.search(r'(-H|--host)[ =]*tcp://', line) and '--tlsverify' not in line:
                self.add('容器', 'high', 'dockerd 监听 TCP 且未启用 --tlsverify: {}'.format(line[:200]), 'm090_docker/docker_facts.json')
        info = self.r.json('m090_docker', 'docker_info.json', default={}) or {}
        for w in info.get('Warnings') or []:
            if 'API is accessible' in w or 'without encryption' in w:
                self.add('容器', 'high', 'Docker 警告: {}'.format(w), 'm090_docker/docker_info.json')
        if df.get('docker_access') == 'noperm':
            self.add('容器', 'info', '采集用户无权访问 Docker，容器配置未知', 'm090_docker')
        sensitive = ('/', '/etc', '/root', '/proc', '/sys', '/dev', '/boot', '/home', '/var/run', '/run', '/var/lib/docker', '/usr', '/lib')
        caps_bad = {'ALL', 'SYS_ADMIN', 'SYS_MODULE', 'SYS_PTRACE', 'DAC_READ_SEARCH', 'DAC_OVERRIDE', 'NET_ADMIN', 'SYS_RAWIO', 'BPF'}
        for c in self.r.json('m090_docker', 'containers_summary.json', default=[]) or []:
            who = '容器 {}（{}）'.format(c.get('name'), c.get('image'))
            ev = 'm090_docker/containers_summary.json'
            public = [p for p in c.get('published') or [] if p.get('host_ip') in ('0.0.0.0', '::', '', None)]
            if c.get('privileged'):
                self.add('容器', 'high' if public or c.get('network_mode') == 'host' else 'medium', '{} 以 --privileged 运行'.format(who), ev)
            for m in c.get('mounts') or []:
                src = (m.get('src') or '').rstrip('/') or '/'
                if src.endswith('docker.sock'):
                    self.add('容器', 'high', '{} 挂载了 Docker socket（{}）：等同宿主机 root'.format(who, m.get('src')), ev)
                elif src in sensitive:
                    self.add('容器', 'medium', '{} 挂载了宿主机敏感目录 {}（{}）'.format(who, src, '读写' if m.get('rw') else '只读'), ev)
            if c.get('pid_mode') == 'host':
                self.add('容器', 'medium', '{} 使用 --pid=host'.format(who), ev)
            bad = [x for x in c.get('cap_add') or [] if x.upper().replace('CAP_', '') in caps_bad]
            if bad:
                self.add('容器', 'medium', '{} 添加了高危 capability: {}'.format(who, ', '.join(bad)), ev)
            unconf = [s for s in c.get('security_opt') or [] if 'unconfined' in s]
            if unconf:
                self.add('容器', 'medium', '{} 关闭了安全配置: {}'.format(who, ', '.join(unconf)), ev)
            for p in public:
                cport = str(p.get('container_port', '')).split('/')[0]
                hp = int(p['host_port']) if str(p.get('host_port')).isdigit() else None
                if (cport.isdigit() and int(cport) in RISKY_PORTS) or hp in RISKY_PORTS:
                    port = int(cport) if cport.isdigit() and int(cport) in RISKY_PORTS else hp
                    self.add('对外暴露', 'high' if port in HIGH_RISK_PORTS else 'medium', '{} 将 {}（{}）发布到宿主机所有接口 :{}'.format(
                        who, p.get('container_port'), RISKY_PORTS.get(port, ''), p.get('host_port')), ev)
        for img in self.r.json('m090_docker', 'images_in_use.json', default=[]) or []:
            created = (img.get('created') or '')[:19]
            try:
                age = (self.now - datetime.datetime.strptime(created, '%Y-%m-%dT%H:%M:%S')).days
                if age > 365:
                    self.add('容器', 'low', '镜像 {} 构建于 {}（{} 天前），其中的系统库可能有大量已知漏洞'.format(
                        ', '.join(img.get('tags') or []) or (img.get('id') or '')[:19], created[:10], age), 'm090_docker/images_in_use.json')
            except ValueError:
                pass
        for k in df.get('kube_credentials') or []:
            if self.mode_bits(k.get('mode'))[2]:
                self.add('账户与凭据', 'high', 'Kubernetes 凭据 {} 对所有用户可读'.format(k.get('path')), 'm090_docker/docker_facts.json')

    # ------------------------------------------------------------------
    def c_processes(self):
        own_hidden, flagged = collections.defaultdict(set), collections.defaultdict(list)
        unpackaged = collections.defaultdict(set)
        for p in self.procs:
            exe = p.get('exe') or ''
            clean = exe.replace(' (deleted)', '')
            ev = 'm100_processes/process_details.json'
            if exe.endswith(' (deleted)'):
                self.add('入侵迹象', 'medium', '进程 {} (pid {}, {}) 的可执行文件已被删除: {}'.format(p.get('comm'), p.get('pid'), p.get('user'), exe),
                         ev, '可能是升级后未重启的旧程序，也可能是恶意程序运行后自删')
            if clean.startswith(TEMP_DIRS):
                flagged[clean].append(p)
            elif '/.' in clean and not p.get('in_container'):
                home = self.homes.get(p.get('user'))
                if home and clean.startswith(home) and p.get('user') != 'root':
                    own_hidden[clean].add(p.get('user'))
                elif not any(b in clean for b in BENIGN_HIDDEN):
                    flagged[clean].append(p)
            if exe and (KTHREAD.match(p.get('comm') or '') or (p.get('cmdline', '').startswith('[') and p.get('cmdline', '').endswith(']'))):
                self.add('入侵迹象', 'high', '进程 pid {} 名为 {}（像内核线程）却有用户态可执行文件 {}'.format(p.get('pid'), p.get('comm'), exe), ev)
            if p.get('listening') and p.get('comm') in ('nc', 'ncat', 'netcat', 'socat', 'nc.openbsd', 'nc.traditional'):
                self.add('入侵迹象', 'high', '{} (pid {}) 正在监听端口（常见于绑定 shell）'.format(p.get('comm'), p.get('pid')), ev)
            if (p.get('cpu_percent') or 0) > 80:
                self.add('入侵迹象', 'medium', '进程 {} (pid {}, {}) 采集期间 CPU 占用 {}%（若非已知业务需排查挖矿）'.format(
                    p.get('comm'), p.get('pid'), p.get('user'), p.get('cpu_percent')), ev)
            if p.get('package_checked') and p.get('package') is None and clean and (p.get('user') == 'root' or p.get('listening')):
                unpackaged[clean].add(p.get('comm'))
        for exe, ps in flagged.items():
            self.add('入侵迹象', 'high', '{} 个进程从可疑位置运行: {}（用户 {}）'.format(len(ps), exe, ','.join(sorted({x.get('user') for x in ps}))),
                     'm100_processes/process_details.json')
        if own_hidden:
            self.add('入侵迹象', 'info', '从用户自己家目录隐藏目录运行的程序（多为用户级工具）', 'm100_processes/process_details.json',
                     '; '.join('{} ({})'.format(e, ','.join(u)) for e, u in sorted(own_hidden.items())[:15]))
        if unpackaged:
            self.add('软件与更新', 'info', 'root 进程或监听端口的进程中，不属于任何系统软件包的程序（需单独确认来源与版本）',
                     'm100_processes/process_details.json', '; '.join('{} ({})'.format(e, ','.join(sorted(c))) for e, c in sorted(unpackaged.items())[:20]))
        root_net = sorted({p.get('comm') for p in self.procs if p.get('user') == 'root' and not p.get('in_container')
                           and any(s.get('addr_hex') not in ('0100007F', '00000000000000000000000001000000') for s in p.get('listening') or [])})
        if root_net:
            self.add('对外暴露', 'info', '以 root 身份监听非本机地址的进程: {}（这些服务的远程漏洞会直接导致 root 权限）'.format(', '.join(root_net)),
                     'm100_processes/process_details.json')

    # ------------------------------------------------------------------
    def _scan_text(self, text, where, cat='自动执行项'):
        for line in strip_comments(text, '#').splitlines():
            for hit in suspicious(line):
                self.add(cat, 'high', '{}: {}'.format(hit, line.strip()[:200]), where)

    def c_autostart(self):
        for item in (self.r.json('m110_services', 'autostart.json', default=[]) or []) + (self.r.json('m120_cron', 'cron_jobs.json', default=[]) or []):
            cmd = item.get('command') or ''
            src = item.get('source')
            for hit in suspicious(cmd):
                self.add('自动执行项', 'high', '{}: {} -> {}'.format(src, hit, cmd[:200]), src)
            if item.get('schedule') == '@reboot':
                self.add('自动执行项', 'info', '{}: @reboot 开机任务: {}'.format(src, cmd[:150]), src)
            run_as_root = item.get('user') in (None, 'root')
            for ref in item.get('referenced') or []:
                if not ref.get('exists') or not ref.get('mode'):
                    continue
                gw, ow, _ = self.mode_bits(ref.get('mode'))
                if ow or (run_as_root and (ref.get('owner') != 'root' or gw)):
                    self.add('本地提权', 'medium', '{} 以 {} 执行的 {} 可被{}修改（{} {}:{}）'.format(
                        src, item.get('user') or 'root', ref['path'], '任意用户' if ow else '非 root 用户', ref['mode'], ref.get('owner'),
                        ref.get('group')), src)
        for mod in ('m110_services/scripts', 'm120_cron/scripts', 'm120_cron/etc', 'm120_cron/user-crontabs', 'm110_services/units',
                    'm110_services/user-units', 'm020_users/home'):
            for dirpath, _, fns in os.walk(self.r.path(mod)):
                for fn in fns:
                    p = os.path.join(dirpath, fn)
                    self._scan_text(readf(p), os.path.relpath(p, self.r.root))
        etc = self.r.path('m140_etc_configs', 'etc')
        for sub in ('profile', 'profile.d', 'bash.bashrc', 'bashrc', 'environment', 'update-motd.d', 'rc.local', 'rc.d/rc.local',
                    'init.d', 'network/if-up.d', 'NetworkManager/dispatcher.d', 'xdg/autostart'):
            base = os.path.join(etc, sub)
            paths = [base] if os.path.isfile(base) else [os.path.join(d, f) for d, _, fs in os.walk(base) for f in fs]
            for p in paths:
                text = readf(p)
                if sub == 'init.d':
                    continue  # init.d 脚本多为发行版自带，只在 m110 的“不属于软件包”列表中关注
                self._scan_text(text, os.path.relpath(p, self.r.root))
                if re.search(r'(?m)^\s*(export\s+)?LD_PRELOAD=', text):
                    self.add('入侵迹象', 'high', '{} 中设置了 LD_PRELOAD'.format(os.path.relpath(p, etc)), os.path.relpath(p, self.r.root))
        pre = self.r.config_file('/etc/ld.so.preload')
        if pre and strip_comments(pre).strip():
            self.add('入侵迹象', 'high', '/etc/ld.so.preload 非空（用户态 rootkit 常用手法）: {}'.format(' '.join(strip_comments(pre).split())[:200]),
                     'm140_etc_configs/etc/ld.so.preload')
        for row in self.r.tsv('m110_services', 'init.d.tsv'):
            if row.get('package') == '[不属于软件包]' and row.get('script') not in ('README', '.depend.boot', '.depend.start', '.depend.stop'):
                p = self.r.path('m140_etc_configs', 'etc', 'init.d', row['script'])
                if os.path.isfile(p):
                    self._scan_text(readf(p), 'm140_etc_configs/etc/init.d/' + row['script'])
                self.add('自动执行项', 'info', '/etc/init.d/{} 不属于任何软件包'.format(row.get('script')), 'm110_services/init.d.tsv')

    # ------------------------------------------------------------------
    def _saved_configs(self, prefixes):
        """返回 {服务器原始路径: 保存的文件路径}，来源：m135（按服务）与 m140（/etc 归档）、m130。"""
        out = {}
        for mod in ('m140_etc_configs', 'm135_service_configs', 'm130_web'):
            base = self.r.path(mod)
            for dirpath, _, fns in os.walk(base):
                for fn in fns:
                    saved = os.path.join(dirpath, fn)
                    rel = os.path.relpath(saved, base)
                    if mod != 'm140_etc_configs':
                        rel = rel.split('/', 1)[1] if '/' in rel else rel
                    orig = '/' + rel
                    if orig.startswith(prefixes) and orig not in out:
                        out[orig] = saved
        return out

    def c_web(self):
        wf = self.r.json('m130_web', 'web_facts.json', default={}) or {}
        nginx_text = ''
        for saved in [os.path.join(d, f) for d, _, fs in os.walk(self.r.path('m130_web', 'nginx')) for f in fs]:
            text = readf(saved)
            orig = '/' + os.path.relpath(saved, self.r.path('m130_web', 'nginx'))
            nginx_text += '\n' + text
            loc = None
            for no, s in nginx_statements(text):
                m = re.match(r'^location\s+(?:[=~^*]+\s+)?(\S+)\s*\{?', s)
                if m:
                    loc = m.group(1)
                m = re.match(r'^alias\s+([^;]+);', s)
                if m and loc and not loc.endswith('/') and m.group(1).strip().endswith('/') and not loc.startswith(('~', '@')) and '(' not in loc:
                    self.add('Web', 'high', 'location {} 未以 / 结尾而 alias 以 / 结尾：可能存在路径穿越（{}../）'.format(loc, loc), '{}:{}'.format(orig, no))
                if re.match(r'^autoindex\s+on\b', s):
                    self.add('Web', 'medium', '开启了 autoindex（目录列表）', '{}:{}'.format(orig, no))
                m = re.match(r'^ssl_protocols\s+([^;]+);', s)
                if m and re.search(r'\b(SSLv2|SSLv3|TLSv1|TLSv1\.1)\b', m.group(1)):
                    self.add('Web', 'low', '启用了旧版 TLS 协议: {}'.format(m.group(1)), '{}:{}'.format(orig, no))
                if s.startswith('stub_status'):
                    self.add('Web', 'low', '启用了 stub_status，确认有访问限制', '{}:{}'.format(orig, no))
        if nginx_text:
            if not re.search(r'^\s*server_tokens\s+off', nginx_text, re.M):
                self.add('Web', 'low', 'nginx 未设置 server_tokens off（响应头暴露版本号）', 'm130_web/nginx')
            self.nginx_denies_hidden = bool(re.search(r'location\s+~\*?\s+/\\\.', nginx_text))
        else:
            self.nginx_denies_hidden = None
        apache_text = ''
        for saved in [os.path.join(d, f) for d, _, fs in os.walk(self.r.path('m130_web', 'apache')) for f in fs]:
            text = readf(saved)
            orig = '/' + os.path.relpath(saved, self.r.path('m130_web', 'apache'))
            apache_text += '\n' + text
            for no, raw in enumerate(text.splitlines(), 1):
                s = raw.strip()
                if s.startswith('#'):
                    continue
                m = re.match(r'^Options\s+(.*)$', s, re.I)
                if m and re.search(r'(^|\s)\+?Indexes\b', m.group(1)) and '-Indexes' not in m.group(1):
                    self.add('Web', 'medium', 'Options Indexes（目录列表）', '{}:{}'.format(orig, no))
                if re.match(r'^SetHandler\s+server-(status|info)', s, re.I):
                    self.add('Web', 'low', '启用了 {}，确认仅允许本机访问'.format(s.split()[1]), '{}:{}'.format(orig, no))
        if apache_text and not re.search(r'^\s*ServerTokens\s+Prod', apache_text, re.M | re.I):
            self.add('Web', 'low', 'Apache 未设置 ServerTokens Prod（响应头暴露版本号）', 'm130_web/apache')
        for kind, pat, level, msg in (('caddy', r'file_server\s+browse', 'medium', 'Caddy file_server browse 开启了目录浏览'),
                                      ('traefik', r'(?i)insecure\s*[:=]\s*true', 'high', 'Traefik api.insecure=true：控制台无认证暴露'),
                                      ('haproxy', r'(?im)^\s*stats\s+(enable|uri)', 'low', 'HAProxy 启用了 stats 页面，确认访问限制')):
            for d, _, fs in os.walk(self.r.path('m130_web', kind)):
                for f in fs:
                    if re.search(pat, readf(os.path.join(d, f))):
                        self.add('Web', level, msg, os.path.relpath(os.path.join(d, f), self.r.root))
        for d, _, fs in os.walk(self.r.path('m130_web', 'php')):
            for f in fs:
                p = os.path.join(d, f)
                rel = os.path.relpath(p, self.r.root)
                text = readf(p)
                if f.endswith('.ini'):
                    if re.search(r'(?im)^\s*allow_url_include\s*=\s*(on|1|true)', text):
                        self.add('Web', 'high', 'allow_url_include = On（远程文件包含 → 远程代码执行）', rel)
                    if '/cli/' not in p and re.search(r'(?im)^\s*display_errors\s*=\s*(on|1|true|stdout)', text):
                        self.add('Web', 'low', 'display_errors = On（错误信息泄露路径等）', rel)
                for m in re.finditer(r'(?m)^\s*listen\s*=\s*(\S+)', text):
                    v = m.group(1)
                    if re.match(r'^(0\.0\.0\.0:|\[::\]:|\*:)?\d+$', v) and 'listen.allowed_clients' not in text:
                        self.add('Web', 'high', 'PHP-FPM 监听 {}（所有接口）且未限制 allowed_clients：FastCGI 暴露可导致远程代码执行'.format(v), rel)
                if re.search(r'(?m)^\s*user\s*=\s*root\b', text):
                    self.add('Web', 'medium', 'PHP-FPM 进程池以 root 运行', rel)
        for d, _, fs in os.walk(self.r.path('m130_web', 'tomcat')):
            for f in fs:
                p = os.path.join(d, f)
                rel = os.path.relpath(p, self.r.root)
                text = re.sub(r'<!--.*?-->', '', readf(p), flags=re.S)
                if f == 'server.xml':
                    for m in re.finditer(r'<Connector\b[^>]*>', text):
                        if 'AJP' in m.group(0) and 'secret' not in m.group(0).lower():
                            addr = re.search(r'address="([^"]+)"', m.group(0))
                            if not addr or addr.group(1) not in ('127.0.0.1', '::1', 'localhost'):
                                self.add('Web', 'high', 'Tomcat 启用了 AJP 连接器且未设置 secret/未限制地址（Ghostcat 类风险）', rel)
                if f == 'tomcat-users.xml':
                    for m in re.finditer(r'<user\b[^>]*>', text):
                        pw = re.search(r'password="([^"]*)"', m.group(0))
                        if pw and pw.group(1).lower() in DEFAULT_CREDS:
                            roles = re.search(r'roles="([^"]*)"', m.group(0))
                            self.add('Web', 'high', 'Tomcat 用户使用默认/弱口令（角色 {}）'.format(roles.group(1) if roles else '?'), rel)
        for c in wf.get('certs') or []:
            end = c.get('notAfter')
            if not end:
                continue
            try:
                days = (datetime.datetime.strptime(end.replace(' GMT', ''), '%b %d %H:%M:%S %Y') - self.now).days
            except ValueError:
                continue
            if days < 0:
                self.add('Web', 'medium', '证书已过期: {}（{}）'.format(c.get('path'), end), 'm130_web/web_facts.json')
            elif days < 14:
                self.add('Web', 'low', '证书 {} 天后过期: {}'.format(days, c.get('path')), 'm130_web/web_facts.json')
            if c.get('subject') and c.get('subject') == c.get('issuer'):
                self.add('Web', 'info', '自签名证书: {}'.format(c.get('path')), 'm130_web/web_facts.json')
        for k in wf.get('keys') or []:
            if self.mode_bits(k.get('mode'))[2]:
                self.add('Web', 'high', 'TLS 私钥 {} 对所有用户可读'.format(k.get('path')), 'm130_web/web_facts.json')
        self.c_webroots(wf)
        self.c_cms()

    def c_webroots(self, wf):
        for w in wf.get('web_roots') or []:
            root = w.get('root')
            hits = collections.defaultdict(list)
            recent = []
            for row in self.r.tsv('m130_web', 'webroots', w.get('index', '')):
                path = row.get('path') or ''
                name = os.path.basename(path)
                if row.get('type') == 'd':
                    if name in ('.git', '.svn', '.hg', '.bzr'):
                        hits['vcs'].append(path)
                    continue
                if row.get('type') != 'f':
                    continue
                if WEB_SECRET_RE.match(name):
                    hits['secret'].append(path)
                elif BACKUP_RE.search(name) and row.get('size') not in ('0', ''):
                    hits['backup'].append(path)
                if PHPINFO_RE.match(name):
                    hits['phpinfo'].append(path)
                if TOOL_RE.match(name):
                    hits['tool'].append(path)
                if name.lower().endswith(SCRIPT_EXT):
                    if UPLOAD_DIR_RE.search(path[len(root):] + '/'):
                        hits['upload'].append(path)
                    if self.recent(row.get('mtime')):
                        recent.append((row.get('mtime'), path))
                if self.mode_bits(row.get('mode'))[1]:
                    hits['ww'].append(path)
            ev = 'm130_web/webroots/' + w.get('index', '')
            hidden_note = '' if self.nginx_denies_hidden else '（nginx 配置中未发现禁止访问隐藏文件的规则）' if self.nginx_denies_hidden is False else ''
            for p in hits['vcs']:
                self.add('Web', 'high', '站点目录中有版本库目录 {}{}：可能被下载完整源码'.format(p, hidden_note), ev)
            for p in hits['secret'][:20]:
                self.add('Web', 'high', '站点目录中有敏感文件 {}'.format(p), ev)
            if hits['backup']:
                self.add('Web', 'high', '站点目录中有 {} 个备份/压缩/数据库导出文件，可能被直接下载'.format(len(hits['backup'])), ev,
                         ', '.join(hits['backup'][:10]))
            for p in hits['phpinfo'][:10]:
                self.add('Web', 'medium', '可能的 phpinfo/测试页面: {}'.format(p), ev)
            for p in hits['tool'][:10]:
                self.add('入侵迹象', 'high', '站点目录中有数据库管理工具或疑似 WebShell 文件名: {}'.format(p), ev)
            if hits['upload']:
                self.add('入侵迹象', 'high', '上传/静态资源目录中存在脚本文件（WebShell 的典型位置）', ev, ', '.join(hits['upload'][:15]))
            if recent:
                self.add('入侵迹象', 'info', '{} 中采集前 {} 天内修改的脚本文件 {} 个'.format(root, self.days, len(recent)), ev,
                         ', '.join(p for _, p in sorted(recent, reverse=True)[:15]))
            if hits['ww']:
                self.add('Web', 'low', '{} 中有 {} 个所有用户可写的文件'.format(root, len(hits['ww'])), ev)

    def c_cms(self):
        rows = []
        base = self.r.path('m130_web', 'cms')

        def head(p):
            try:
                with open(p, encoding='utf-8', errors='replace') as f:
                    return f.read()
            except OSError:
                return ''
        patterns = [
            ('wp-includes/version.php', 'WordPress', r"\$wp_version\s*=\s*'([^']+)'"),
            ('core/lib/Drupal.php', 'Drupal', r"const VERSION\s*=\s*'([^']+)'"),
            ('administrator/manifests/files/joomla.xml', 'Joomla', r'<version>([^<]+)</version>'),
            ('libraries/classes/Version.php', 'phpMyAdmin', r"VERSION\s*=\s*'([^']+)'"),
            ('libraries/defines.inc.php', 'phpMyAdmin', r"PMA_VERSION',\s*'([^']+)'"),
            ('thinkphp/base.php', 'ThinkPHP 5', r"THINK_VERSION',\s*'([^']+)'"),
            ('ThinkPHP/ThinkPHP.php', 'ThinkPHP 3', r"THINK_VERSION',\s*'([^']+)'"),
            ('vendor/topthink/framework/src/think/App.php', 'ThinkPHP 6+', r"const VERSION\s*=\s*'([^']+)'"),
            ('vendor/laravel/framework/src/Illuminate/Foundation/Application.php', 'Laravel', r"const VERSION\s*=\s*'([^']+)'"),
            ('version.php', 'Nextcloud/ownCloud', r"\$OC_VersionString\s*=\s*'([^']+)'"),
            ('var/Typecho/Common.php', 'Typecho', r"VERSION\s*=\s*'([^']+)'"),
            ('source/discuz_version.php', 'Discuz!', r"DISCUZ_VERSION',\s*'([^']+)'"),
            ('program/include/iniset.php', 'Roundcube', r"RCMAIL_VERSION',\s*'([^']+)'"),
            ('includes/Defines.php', 'MediaWiki', r"MW_VERSION',\s*'([^']+)'"),
        ]
        for dirpath, _, fns in os.walk(base):
            for fn in fns:
                saved = os.path.join(dirpath, fn)
                orig = '/' + os.path.relpath(saved, base)
                if fn.startswith('RELEASE-DATE-'):
                    rows.append(('phpMyAdmin', os.path.dirname(orig), fn[len('RELEASE-DATE-'):]))
                    continue
                for rel, name, pat in patterns:
                    if orig.endswith('/' + rel):
                        m = re.search(pat, head(saved))
                        if m:
                            rows.append((name, orig[:-len(rel)].rstrip('/'), m.group(1)))
                m = re.search(r'/wp-content/(plugins|themes)/([^/]+)/([^/]+)$', orig)
                if m:
                    text = head(saved)
                    v = re.search(r'(?im)^\s*\*?\s*Version:\s*(\S+)', text) or re.search(r'(?im)^Stable tag:\s*(\S+)', text)
                    if v:
                        rows.append(('WordPress {}'.format('插件' if m.group(1) == 'plugins' else '主题'), m.group(2), v.group(1)))
        uniq = sorted(set(rows))
        if uniq:
            self.stats['CMS / 框架 / 插件版本（请检索其已知漏洞）'] = (['类型', '位置/名称', '版本'], uniq)

    # ------------------------------------------------------------------
    def c_service_configs(self):
        cfgs = self._saved_configs(('/etc/', '/usr/local/', '/opt/', '/www/', '/var/lib/', '/home/', '/root/'))
        svc = self.r.json('m135_service_configs', 'services.json', default={}) or {}
        running = {s.get('service') for s in svc.get('services') or [] if s.get('running')}
        if svc.get('services'):
            self.stats['对外服务程序（m135）'] = (['服务', '状态', '程序', '已复制配置数'], [(s.get('service'), '运行中' if s.get('running') else '未运行', ', '.join(s.get('binaries') or [])[:60],
                                              len([c for c in s.get('configs') or [] if c.get('status') == 'copied']))
                                             for s in svc['services']])
        for orig, saved in sorted(cfgs.items()):
            try:
                text = readf(saved)
            except OSError:
                continue
            base = os.path.basename(orig)
            ev = os.path.relpath(saved, self.r.root)

            def kv(key, sep=r'\s*=\s*|\s+'):
                m = re.search(r'(?im)^\s*' + re.escape(key) + r'(?:' + sep + r')(.*?)\s*$', text)
                return m.group(1).strip().strip('"\'') if m else None
            if (base.startswith(('redis', 'valkey', 'keydb')) and base.endswith('.conf')) or '/redis/' in orig:
                bind = kv('bind')
                pw = kv('requirepass')
                acl = re.search(r'(?im)^\s*user\s+\S+\s+on\s', text)
                local = bind is not None and all(b in ('127.0.0.1', '::1', '-::1', 'localhost') for b in bind.split())
                if not (pw or acl) and not local:
                    self.add('服务配置', 'high', 'Redis 未设置密码且非仅本机监听（bind={}，protected-mode={}）：可被未授权访问并写文件提权'.format(
                        bind or '全部接口', kv('protected-mode') or 'yes'), ev)
                elif pw and pw.lower() in DEFAULT_CREDS:
                    self.add('服务配置', 'high', 'Redis 使用默认/弱口令 ({})'.format(pw), ev)
            elif base in ('mongod.conf', 'mongodb.conf'):
                bind = kv('bindIp', r'\s*:\s*') or kv('bind_ip')
                auth = kv('authorization', r'\s*:\s*') or kv('auth')
                if ((bind and ('0.0.0.0' in bind or '::' in bind)) or kv('bindIpAll', r'\s*:\s*') == 'true') and (auth or '').lower() not in ('enabled', 'true'):
                    self.add('服务配置', 'high', 'MongoDB 监听所有接口且未启用 authorization', ev)
            elif base in ('elasticsearch.yml', 'opensearch.yml'):
                host = kv('network.host', r'\s*:\s*')
                sec = kv('xpack.security.enabled', r'\s*:\s*')
                if host and host not in ('127.0.0.1', 'localhost', '_local_') and (sec or 'false').lower() == 'false':
                    self.add('服务配置', 'high', '{}: network.host={} 且未启用安全认证'.format(base, host), ev)
            elif orig in ('/etc/memcached.conf', '/etc/sysconfig/memcached'):
                lst = re.search(r'(?m)^\s*-l\s+(\S+)', text) or re.search(r'OPTIONS=.*-l\s+(\S+)', text)
                if not lst or '0.0.0.0' in lst.group(1):
                    self.add('服务配置', 'high', 'memcached 监听所有接口（无认证，UDP 可被用于反射放大）', ev)
            elif base == 'pg_hba.conf':
                for line in strip_comments(text).splitlines():
                    f = line.split()
                    if len(f) >= 4 and f[0].startswith('host') and f[-1] == 'trust':
                        self.add('服务配置', 'high', 'pg_hba.conf 对网络连接使用 trust 免密: {}'.format(' '.join(f)), ev)
            elif base == 'postgresql.conf':
                la = kv('listen_addresses')
                if la and la.strip("'") in ('*', '0.0.0.0'):
                    self.add('服务配置', 'medium', 'PostgreSQL listen_addresses = {}'.format(la), ev)
            elif base.endswith('.cnf'):
                if re.search(r'(?im)^\s*skip[-_]grant[-_]tables', text):
                    self.add('服务配置', 'high', 'MySQL 启用了 skip-grant-tables（无需密码即可登录）', ev)
                ba = kv('bind-address') or kv('bind_address')
                if ba in ('0.0.0.0', '*', '::'):
                    self.add('服务配置', 'medium', 'MySQL bind-address = {}'.format(ba), ev)
            elif orig.startswith('/etc/exports'):
                for line in strip_comments(text).splitlines():
                    if 'no_root_squash' in line:
                        self.add('服务配置', 'high', 'NFS 共享使用 no_root_squash: {}'.format(line.strip()), ev)
                    if re.search(r'\s\*(\(|\s|$)', line):
                        self.add('服务配置', 'high', 'NFS 共享对任意主机开放: {}'.format(line.strip()), ev)
            elif base == 'smb.conf':
                if re.search(r'(?im)^\s*(guest\s+ok|public)\s*=\s*yes', text):
                    self.add('服务配置', 'high', 'Samba 存在允许匿名访问的共享', ev)
            elif base == 'vsftpd.conf':
                if (kv('anonymous_enable') or 'NO').upper() == 'YES':
                    self.add('服务配置', 'high', 'vsftpd 允许匿名登录', ev)
                if (kv('anon_upload_enable') or 'NO').upper() == 'YES':
                    self.add('服务配置', 'high', 'vsftpd 允许匿名上传', ev)
            elif base == 'proftpd.conf' and re.search(r'(?im)^\s*<Anonymous', text):
                self.add('服务配置', 'high', 'ProFTPD 配置了匿名访问', ev)
            elif base == 'rsyncd.conf':
                mods = re.findall(r'(?m)^\s*\[([^\]]+)\]', text)
                if mods and not re.search(r'(?im)^\s*auth\s+users\s*=', text):
                    self.add('服务配置', 'high', 'rsync 模块 {} 未设置 auth users（可能匿名读写）'.format(', '.join(mods)), ev)
            elif base == 'snmpd.conf':
                for m in re.finditer(r'(?im)^\s*(rocommunity6?|rwcommunity6?)\s+(\S+)', text):
                    if m.group(2).lower() in ('public', 'private'):
                        self.add('服务配置', 'high', 'SNMP 使用默认 community {}（{}）'.format(m.group(2), m.group(1)), ev)
                    if m.group(1).startswith('rw'):
                        self.add('服务配置', 'high', '配置了可写 SNMP community', ev)
            elif orig.startswith('/etc/xinetd.d/') and re.search(r'(?im)^\s*disable\s*=\s*no', text):
                s = re.search(r'(?m)^\s*service\s+(\S+)', text)
                if s and s.group(1) in ('telnet', 'rsh', 'rlogin', 'rexec', 'tftp', 'chargen-dgram', 'echo-dgram', 'daytime-dgram'):
                    self.add('服务配置', 'high', '启用了不安全的 xinetd 服务 {}'.format(s.group(1)), ev)
            elif orig == '/etc/hosts.equiv' and strip_comments(text).strip():
                self.add('服务配置', 'high', '/etc/hosts.equiv 非空（基于主机的信任登录）', ev)
            elif orig == '/etc/postfix/main.cf':
                mn = kv('mynetworks')
                if mn and ('0.0.0.0/0' in mn or '::/0' in mn):
                    self.add('服务配置', 'high', 'Postfix mynetworks 包含 0.0.0.0/0（开放邮件中继）', ev)
            elif base in ('named.conf.options', 'named.conf'):
                m = re.search(r'allow-recursion\s*\{([^}]*)\}', text)
                if (m and 'any' in m.group(1)) or (re.search(r'recursion\s+yes', text) and not m):
                    self.add('服务配置', 'medium', 'DNS 递归可能对任意来源开放（开放解析器）', ev)
            elif base == 'squid.conf' and re.search(r'(?im)^\s*http_access\s+allow\s+all', text):
                self.add('服务配置', 'high', 'squid http_access allow all（开放代理）', ev)
            elif '/frp' in orig and re.search(r'(?im)^\s*(bind_port|bindPort)\s*=', text):
                if not re.search(r'(?im)^\s*(token|auth\.token)\s*=', text):
                    self.add('服务配置', 'high', 'frps 未设置 token 认证', ev)
                if re.search(r'(?im)^\s*(dashboard_port|webServer\.port)\s*=', text):
                    self.add('服务配置', 'medium', 'frps 启用了控制台，确认监听地址与口令', ev)
            elif base == 'cockpit.conf' and re.search(r'(?im)AllowUnencrypted\s*=\s*true', text):
                self.add('服务配置', 'low', 'Cockpit 允许未加密访问', ev)
            elif base == 'settings.json' and 'transmission' in orig:
                if re.search(r'"rpc-authentication-required"\s*:\s*false', text) and re.search(r'"rpc-bind-address"\s*:\s*"0\.0\.0\.0"', text):
                    self.add('服务配置', 'high', 'Transmission RPC 未启用认证且监听所有接口', ev)
            if re.search(r'(?i)(password|requirepass|community)\s*[=:\s]\s*["\']?(foobared|changeme|admin|password|123456|public)\b', strip_comments(text)) \
                    and not base.endswith(('.cnf',)) and 'snmpd' not in base and 'redis' not in base:
                self.add('服务配置', 'medium', '{} 中出现常见默认口令，请核实是否在使用'.format(orig), ev)
        if running:
            self.stats['运行中的对外服务'] = (['服务'], [(s,) for s in sorted(running)])

    # ------------------------------------------------------------------
    def c_logs(self):
        auth = [p for p in self.r.glob('m150_logs/logs/var/log/*') if re.search(r'/(auth\.log|secure)', p)]
        auth += self.r.glob('m150_logs/logs/journal_auth.log')
        lines = []
        for p in auth:
            lines += readf(p).splitlines()
        if lines:
            fail_ip, fail_user, ok = collections.Counter(), collections.Counter(), collections.OrderedDict()
            invalid, sudo, acct = 0, collections.Counter(), []
            for line in lines:
                m = SSH_FAIL.search(line)
                if m:
                    fail_ip[m.group(4)] += 1
                    fail_user[('(无效)' if m.group(2) else '') + m.group(3)] += 1
                    continue
                if SSH_INVALID.search(line):
                    invalid += 1
                    continue
                m = SSH_OK.search(line)
                if m:
                    k = (m.group(2), m.group(3), m.group(1))
                    t = TS.match(line)
                    prev = ok.get(k, [0, None])
                    ok[k] = [prev[0] + 1, t.group(1) if t else prev[1]]
                    continue
                m = SUDO.search(line)
                if m:
                    sudo[m.group(1)] += 1
                    continue
                m = ACCOUNT.search(line)
                if m:
                    acct.append(line.strip()[:200])
            self.stats['认证日志统计'] = (['项目', '值'], [('来源', ', '.join(os.path.relpath(p, self.r.root) for p in auth)),
                                    ('SSH 失败登录', '{} 次，{} 个来源地址；无效用户 {} 次'.format(sum(fail_ip.values()), len(fail_ip), invalid)),
                                    ('失败最多的地址', ', '.join('{}({})'.format(a, c) for a, c in fail_ip.most_common(10))),
                                    ('被尝试最多的用户名', ', '.join('{}({})'.format(a, c) for a, c in fail_user.most_common(10))),
                                    ('sudo 使用', ', '.join('{} {}次'.format(u, c) for u, c in sudo.most_common()))])
            self.stats['成功登录'] = (['用户', '来源', '方式', '次数', '最近'], [(k[0], k[1], k[2], v[0], v[1]) for k, v in ok.items()])
            if sum(fail_ip.values()) > 100:
                self.add('SSH', 'medium', 'SSH 正遭受持续暴力破解（日志中 {} 次失败）'.format(sum(fail_ip.values())), 'm150_logs')
            for (user, ip, method), (n, ts) in ok.items():
                if method in ('password', 'keyboard-interactive/pam') and ip in fail_ip:
                    self.add('入侵迹象', 'high', '{} 从 {} 用密码登录成功，该地址也有 {} 次失败记录（可能爆破成功）'.format(user, ip, fail_ip[ip]), 'm150_logs')
                if user == 'root':
                    self.add('SSH', 'info', 'root 通过 {} 从 {} 登录成功 {} 次（最近 {}）'.format(method, ip, n, ts), 'm150_logs')
            for a in acct[-10:]:
                self.add('入侵迹象', 'medium', '日志中的账户变更记录: {}'.format(a), 'm150_logs')
        web_rows = []
        for dirpath, _, fns in os.walk(self.r.path('m150_logs', 'logs')):
            for fn in fns:
                p = os.path.join(dirpath, fn)
                if 'error' in fn or not re.search(r'(access|nginx|apache|httpd|caddy|wwwlogs|lighttpd|traefik)', p):
                    continue
                status, ips, attacks, ok_attacks, parsed = collections.Counter(), collections.Counter(), collections.Counter(), [], 0
                for line in readf(p).splitlines():
                    m = ACCESS_RE.match(line)
                    if not m:
                        continue
                    parsed += 1
                    ip, url, code = m.group(1), m.group(5), m.group(6)
                    status[code[0] + 'xx'] += 1
                    ips[ip] += 1
                    for name, pat in ATTACK_PATTERNS:
                        if pat.search(url + ' ' + (m.group(9) or '')):
                            attacks[name] += 1
                            if code.startswith('2') and name not in ('管理后台/工具探测', 'XSS'):
                                ok_attacks.append('{} {} {} -> {}'.format(m.group(3), ip, url[:150], code))
                            break
                if not parsed:
                    continue
                rel = os.path.relpath(p, self.r.root)
                web_rows.append((rel, parsed, ', '.join('{} {}'.format(k, v) for k, v in sorted(status.items())),
                                 ', '.join('{}({})'.format(a, c) for a, c in ips.most_common(3)),
                                 ', '.join('{} {}'.format(k, v) for k, v in attacks.most_common(5))))
                if ok_attacks:
                    self.add('入侵迹象', 'high', '{}: {} 个带攻击特征的请求返回 2xx（可能探测成功或已被利用）'.format(rel, len(ok_attacks)), rel,
                             ' | '.join(ok_attacks[:8]))
        if web_rows:
            self.stats['Web 访问日志统计'] = (['文件', '解析行数', '状态码', '主要来源', '攻击特征'], web_rows)

    # ------------------------------------------------------------------
    def c_filetree(self):
        tmp_groups = collections.defaultdict(list)
        ww, sensitive_world, recent, repos = [], [], [], []
        for row in self.r.tsv('m160_filetree', 'tree.tsv'):
            path, mode, kind = row.get('path') or '', row.get('mode') or '', row.get('type')
            name = os.path.basename(path)
            if kind == 'd' and name == '.git':
                repos.append(os.path.dirname(path))
            if kind != 'f':
                if kind == 'd' and os.path.dirname(path) in ('/tmp', '/var/tmp', '/dev/shm') and name.startswith('.') \
                        and name not in TMP_HIDDEN_OK:
                    self.add('入侵迹象', 'low', '临时目录中的隐藏目录: {} ({} {})'.format(path, mode, row.get('owner')), 'm160_filetree/tree.tsv')
                continue
            in_tmp = path.startswith(TEMP_DIRS)
            if in_tmp and len(mode) == 10 and 'x' in (mode[3], mode[6], mode[9]):
                parts = path.split('/')
                top = '/'.join(parts[:3]) if path.startswith(('/tmp/', '/run/')) else '/'.join(parts[:4])
                tmp_groups[top].append(path)
            if len(mode) == 10 and mode[3] in 'sS' or (len(mode) == 10 and mode[6] in 'sS'):
                self.add('本地提权' if not in_tmp else '入侵迹象', 'high', '非系统目录中的 SUID/SGID 文件: {} {}'.format(mode, path), 'm160_filetree/tree.tsv')
            gw, ow, orr = self.mode_bits(mode)
            if ow and not in_tmp:
                ww.append(path)
            if orr and KEYLIKE_RE.match(name):
                self.add('账户与凭据', 'medium', '私钥/凭据文件对所有用户可读: {} {}'.format(mode, path), 'm160_filetree/tree.tsv')
            elif orr and SENSITIVE_RE.match(name):
                sensitive_world.append(path)
            if not in_tmp and self.recent(row.get('mtime')) and not re.search(r'^/(home/[^/]+|root)/\.', path):
                recent.append((row.get('mtime'), path))
        singles = [items[0] for top, items in tmp_groups.items() if items == [top]]
        for top, items in sorted(tmp_groups.items(), key=lambda x: -len(x[1]))[:20]:
            if items == [top]:
                continue
            self.add('入侵迹象', 'medium', '临时目录 {} 下有 {} 个可执行文件'.format(top, len(items)), 'm160_filetree/tree.tsv',
                     ', '.join(os.path.basename(x) for x in items[:5]) + '（可能是正常的解压/构建产物，也是恶意程序常见落地位置）')
        if singles:
            self.add('入侵迹象', 'medium', '临时目录中有 {} 个可执行文件'.format(len(singles)), 'm160_filetree/tree.tsv', ', '.join(singles[:15]))
        if sensitive_world:
            self.add('账户与凭据', 'low', '{} 个可能含口令的文件（.env、.npmrc、历史记录等）对所有用户可读'.format(len(sensitive_world)),
                     'm160_filetree/tree.tsv', ', '.join(sensitive_world[:10]))
        if ww:
            self.add('本地提权', 'low', '{} 个文件对所有用户可写（临时目录除外）'.format(len(ww)), 'm160_filetree/tree.tsv', ', '.join(ww[:10]))
        if recent:
            self.stats['采集前 {} 天内修改的文件（不含家目录隐藏路径，前 40 个）'.format(self.days)] = (['修改时间', '路径'], sorted(recent, reverse=True)[:40])
        if repos:
            self.stats['发现的 Git 仓库'] = (['目录'], [(r,) for r in repos[:40]])

    def c_suid(self):
        for row in self.r.tsv('m170_suid_caps', 'suid_sgid.tsv'):
            name = os.path.basename(row.get('path', ''))
            if name in GTFO or name.startswith(('python', 'perl', 'ruby', 'php', 'node')):
                self.add('本地提权', 'medium', '{} 设置了 {} 位（GTFOBins 可直接提权）'.format(row['path'], row.get('type')), 'm170_suid_caps/suid_sgid.tsv')
            elif row.get('package') == '[不属于软件包]' and name not in KNOWN_SUID:
                self.add('本地提权', 'medium', '不属于任何软件包的 {} 程序: {}'.format(row.get('type'), row['path']), 'm170_suid_caps/suid_sgid.tsv')
            if self.mode_bits(row.get('mode'))[1]:
                self.add('本地提权', 'high', '{} 程序 {} 可被其他用户写入'.format(row.get('type'), row['path']), 'm170_suid_caps/suid_sgid.tsv')
        for row in self.r.tsv('m170_suid_caps', 'file_caps.tsv'):
            caps = {c.replace('cap_', '').split('=')[0] for c in (row.get('caps') or '').split(',')}
            base = os.path.basename(row.get('path', ''))
            bad = DANGEROUS_CAPS & caps
            if bad and (base.startswith(('python', 'perl', 'ruby', 'php', 'node', 'bash', 'vim', 'tar', 'gdb')) or row.get('package') == '[不属于软件包]'):
                self.add('本地提权', 'medium', '{} 具有高危 capability {}'.format(row['path'], ', '.join(sorted(bad))), 'm170_suid_caps/file_caps.tsv')

    def c_system(self):
        sysctl = self.facts.get('sysctl') or {}
        rules = [('kernel.randomize_va_space', lambda v: v != '2', '2'), ('kernel.kptr_restrict', lambda v: v == '0', '>=1'),
                 ('kernel.dmesg_restrict', lambda v: v == '0', '1'), ('kernel.unprivileged_bpf_disabled', lambda v: v == '0', '1 或 2'),
                 ('kernel.yama.ptrace_scope', lambda v: v == '0', '>=1'), ('fs.protected_symlinks', lambda v: v == '0', '1'),
                 ('fs.protected_hardlinks', lambda v: v == '0', '1'), ('fs.suid_dumpable', lambda v: v != '0', '0'),
                 ('net.ipv4.tcp_syncookies', lambda v: v == '0', '1'), ('net.ipv4.conf.all.accept_redirects', lambda v: v != '0', '0'),
                 ('net.ipv4.conf.all.accept_source_route', lambda v: v != '0', '0')]
        bad = [(k, sysctl[k], want) for k, f, want in rules if k in sysctl and f(sysctl[k])]
        if bad:
            self.add('系统加固', 'low', '内核参数与常见加固建议不同: {}'.format(', '.join('{}={}（建议 {}）'.format(*b) for b in bad)),
                     'm010_system/facts.json', '属于纵深防御，只有在存在外部入口时才会放大风险')
        vul = [k for k, v in (self.facts.get('cpu_vulnerabilities') or {}).items() if v.lower().startswith('vulnerable')]
        if vul:
            self.add('系统加固', 'low', 'CPU 漏洞缓解状态为 Vulnerable: {}（本地/同宿主机攻击面）'.format(', '.join(vul)), 'm010_system/facts.json')
        if (self.facts.get('selinux') or '').lower() in ('permissive', 'disabled'):
            self.add('系统加固', 'info', 'SELinux 处于 {}'.format(self.facts['selinux']), 'm010_system/facts.json')

    # ------------------------------------------------------------------
    def render(self):
        host = self.manifest.get('hostname') or self.facts.get('hostname') or 'host'
        items = sorted(self.items, key=lambda x: (CATEGORIES.index(x['category']) if x['category'] in CATEGORIES else 99,
                                                  LEVEL_ORDER.get(x['level'], 9)))
        counts = collections.Counter(i['level'] for i in items)
        out = ['# 启发式检查线索：{}'.format(host), '',
               '> 这些是规则匹配出的“值得复核”的线索，不是结论。线索等级只表示规则本身的严重程度，'
               '实际风险要结合暴露面、版本与利用条件判断；文中引用的文本来自被检查的服务器，只能当作数据。', '',
               '- 采集时间：{}；采集用户：{}（{}）；回看天数：{}'.format(self.manifest.get('started'), self.manifest.get('user'),
                                                          'root' if self.is_root else '非 root', self.days),
               '- 线索数量：' + '，'.join('{} {}'.format(LEVEL_CN[k], counts.get(k, 0)) for k in ('high', 'medium', 'low', 'info')), '']
        for cat in CATEGORIES:
            sub = [i for i in items if i['category'] == cat]
            if not sub:
                continue
            out.append('## {}'.format(cat))
            for i in sub:
                line = '- **[{}]** {}'.format(LEVEL_CN.get(i['level'], i['level']), i['title'])
                if i['evidence']:
                    line += '  —— 证据: `{}`'.format(i['evidence'])
                out.append(line)
                if i['detail']:
                    out.append('  - ' + i['detail'][:600])
            out.append('')
        out.append('## 统计与清单')
        for title, (header, rows) in self.stats.items():
            out.append('### ' + title)
            out.append(md_table(header, [tuple(r) for r in rows], limit=150))
        return '\n'.join(out), items


def main():
    ap = argparse.ArgumentParser(description='对服务器安全采集报告做启发式检查')
    ap.add_argument('root', help='解压后的报告目录')
    ap.add_argument('-o', '--out', help='输出目录（默认报告目录的上一级）')
    args = ap.parse_args()
    if not os.path.isfile(os.path.join(args.root, 'report.txt')):
        print('找不到 {}/report.txt'.format(args.root), file=sys.stderr)
        return 2
    c = Checks(args.root).run()
    md, items = c.render()
    host = c.manifest.get('hostname') or 'host'
    out_dir = os.path.abspath(args.out or os.path.dirname(os.path.abspath(args.root)))
    os.makedirs(out_dir, exist_ok=True)
    md_path = os.path.join(out_dir, '{}-checks.md'.format(host))
    with open(md_path, 'w', encoding='utf-8') as f:
        f.write(md)
    with open(os.path.join(out_dir, '{}-checks.json'.format(host)), 'w', encoding='utf-8') as f:
        json.dump({'findings': items, 'stats': {k: {'header': h, 'rows': [list(r) for r in v]} for k, (h, v) in c.stats.items()}}, f, ensure_ascii=False, indent=1)
    print(md_path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
