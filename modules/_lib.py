# -*- coding: utf-8 -*-
"""
采集模块共用的只读工具。

所有模块必须遵守的约定：
  - 只采集，不分析：除了复制文件、整理格式（如把命令输出转成 TSV/JSON）、脱敏和主动等待（进程快照间隔）
    之外不做任何判断，风险研判全部交给分析端（zh-server-security-review skill）；
  - 不提权：不调用 sudo / su / pkexec / doas；
  - 不修改系统状态、不写任何文件（结果只通过 collect() 的返回值交给启动脚本）；
  - 不联网（不做 DNS 查询、不访问远程 Docker、不触发包管理器的在线检查）；
  - 不加锁、不独占文件；读文件用非阻塞只读方式，尽量不更新 atime；
  - 文件、目录、命令都可能不存在：一律先判断或用 guard() 包住，找不到时记录后继续；
  - 不复制疑似密码/密钥文件（is_secret_path），复制的文本做脱敏；二进制文件不复制。

外部命令一律通过 run() 执行：带超时、独立进程组、固定 C 语言环境、
关闭分页器/颜色/各类更新提示，工作目录为 /。

本文件需兼容 Python 3.6（不要使用 3.7+ 才有的语法或 API）。
"""

import contextlib
import errno
import functools
import glob
import grp
import hashlib
import base64
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import time

KB = 1024
MB = 1024 * 1024

# 额外加入的命令搜索路径：普通用户的 PATH 往往不含 sbin，但 ip/ss/iptables 等常在其中。
_EXTRA_PATH = ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin', '/snap/bin']

# 这些命令无论如何都不允许执行（提权类）。
_FORBIDDEN_COMMANDS = {'sudo', 'su', 'pkexec', 'doas', 'runuser', 'machinectl'}


def _build_search_path():
    parts = [p for p in os.environ.get('PATH', '').split(os.pathsep) if p and os.path.isabs(p)]
    for p in _EXTRA_PATH:
        if p not in parts:
            parts.append(p)
    return os.pathsep.join(parts)


SEARCH_PATH = _build_search_path()


def which(name):
    """在扩展后的 PATH 中查找可执行文件，找不到返回 None。"""
    if os.sep in name:
        return name if os.path.isfile(name) and os.access(name, os.X_OK) else None
    return shutil.which(name, path=SEARCH_PATH)


def base_env(extra=None):
    """子进程使用的最小环境变量集合。"""
    env = {
        'PATH': SEARCH_PATH,
        'LANG': 'C',
        'LC_ALL': 'C',
        'TERM': 'dumb',
        'PAGER': 'cat',
        'SYSTEMD_PAGER': '',
        'SYSTEMD_COLORS': '0',
        'NO_COLOR': '1',
        'PYTHONDONTWRITEBYTECODE': '1',
        'PYTHONNOUSERSITE': '1',
        'PIP_DISABLE_PIP_VERSION_CHECK': '1',
        'PIP_NO_INPUT': '1',
        'DOCKER_CLI_HINTS': 'false',
        'DOTNET_CLI_TELEMETRY_OPTOUT': '1',
        'CHECKPOINT_DISABLE': '1',          # HashiCorp 工具的联网版本检查
        'DO_NOT_TRACK': '1',
        'GOTOOLCHAIN': 'local',             # go 不自动下载工具链
        'DENO_NO_UPDATE_CHECK': '1',
        'npm_config_update_notifier': 'false',
        'npm_config_logs_max': '0',
        'npm_config_offline': 'true',
    }
    for k in ('HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR'):
        if os.environ.get(k):
            env[k] = os.environ[k]
    if extra:
        env.update(extra)
    return env


# ---------------------------------------------------------------------------
# 外部命令
# ---------------------------------------------------------------------------

class CmdResult(object):
    def __init__(self, argv):
        self.argv = list(argv)
        self.rc = None
        self.out = ''
        self.err = ''
        self.missing = False
        self.timed_out = False
        self.error = None
        self.truncated = False
        self.elapsed = 0.0

    @property
    def ok(self):
        return self.rc == 0 and not (self.missing or self.timed_out or self.error)

    @property
    def ran(self):
        """命令确实被执行了（无论返回码）。"""
        return not self.missing and self.error is None

    def text(self):
        """stdout + stderr（stderr 非空时附在后面）。"""
        if self.err.strip():
            return (self.out.rstrip('\n') + '\n' + self.err).strip('\n')
        return self.out

    def lines(self):
        return self.out.splitlines()

    def status(self):
        if self.missing:
            return '[MISSING] 未找到命令: {}'.format(self.argv[0])
        if self.error:
            return '[ERROR] 无法执行: {}'.format(self.error)
        if self.timed_out:
            return '[ERROR] 执行超时'
        return 'rc={}'.format(self.rc)

    def looks_noperm(self):
        t = (self.out + self.err).lower()
        keys = ('permission denied', 'operation not permitted', 'must be root', 'need to be root',
                'are you root', 'access denied', 'not permitted', 'requires root', 'run as root',
                'superuser', 'interactive authentication required', 'got permission denied')
        return any(k in t for k in keys)


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run(argv, timeout=20, max_bytes=8 * MB, env=None, merge_stderr=False):
    """执行一个只读命令，返回 CmdResult。不会抛出异常。"""
    res = CmdResult(argv)
    name = os.path.basename(argv[0])
    if name in _FORBIDDEN_COMMANDS:
        res.error = '禁止执行提权类命令'
        return res
    path = which(argv[0])
    if not path:
        res.missing = True
        return res
    t0 = time.time()
    try:
        proc = subprocess.Popen(
            [path] + [str(a) for a in argv[1:]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            env=base_env(env), cwd='/', close_fds=True, start_new_session=True)
    except OSError as e:
        res.error = str(e)
        return res
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        res.timed_out = True
        _kill_group(proc)
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:
            out, err = b'', b''
    res.rc = proc.returncode
    res.elapsed = time.time() - t0
    out = out or b''
    err = err or b''
    if len(out) > max_bytes:
        out = out[:max_bytes]
        res.truncated = True
    res.out = out.decode('utf-8', 'replace')
    res.err = err[:64 * KB].decode('utf-8', 'replace')
    return res


def first_line(argv, timeout=10, use_stderr=True):
    """执行命令并返回第一行非空输出（常用于 --version）。"""
    r = run(argv, timeout=timeout, merge_stderr=use_stderr)
    if not r.ran or r.timed_out:
        return None
    for line in r.out.splitlines():
        if line.strip():
            return line.strip()
    return None


# ---------------------------------------------------------------------------
# 文件读取（只读、非阻塞、限量）
# ---------------------------------------------------------------------------

def _open_ro(path):
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    noatime = getattr(os, 'O_NOATIME', 0)
    if noatime:
        try:
            return os.open(path, flags | noatime)
        except OSError as e:
            if e.errno != errno.EPERM:
                raise
    return os.open(path, flags)


def read_bytes(path, max_bytes=1 * MB, tail=False):
    """读取普通文件（跟随符号链接），最多 max_bytes 字节。
    返回 (data, size, truncated)；无法读取时抛出 OSError。"""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, '不是普通文件', path)
    fd = _open_ro(path)
    try:
        size = os.fstat(fd).st_size
        if tail and size > max_bytes:
            os.lseek(fd, size - max_bytes, os.SEEK_SET)
        chunks = []
        remaining = max_bytes
        while remaining > 0:
            b = os.read(fd, min(256 * KB, remaining))
            if not b:
                break
            chunks.append(b)
            remaining -= len(b)
        data = b''.join(chunks)
        truncated = size > len(data) if size else bool(remaining <= 0 and os.read(fd, 1))
        return data, size, truncated
    finally:
        os.close(fd)


def read_text(path, max_bytes=1 * MB, tail=False):
    """读取文本文件，返回 (text, truncated)。tail=True 时读末尾并丢弃第一行残片。"""
    data, size, truncated = read_bytes(path, max_bytes=max_bytes, tail=tail)
    text = data.decode('utf-8', 'replace')
    if tail and truncated:
        nl = text.find('\n')
        if nl >= 0:
            text = text[nl + 1:]
    return text, truncated


def try_read(path, max_bytes=256 * KB, default=None):
    """读取小文件，失败返回 default。"""
    try:
        return read_text(path, max_bytes=max_bytes)[0]
    except (OSError, IOError):
        return default


def oserror_tag(e):
    """把 OSError 转成统一的标记文本。"""
    code = getattr(e, 'errno', None)
    if code in (errno.EACCES, errno.EPERM):
        return '[NOPERM] 无权限读取'
    if code == errno.ENOENT:
        return '不存在'
    return '[ERROR] {}'.format(getattr(e, 'strerror', None) or e)


def strip_comments(text, chars='#;'):
    """去掉注释行和空行（行内注释保留）。"""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s[0] in chars:
            continue
        out.append(line.rstrip())
    return '\n'.join(out)


def existing(patterns):
    """按 glob 展开路径（去重、排序、只保留存在的）。"""
    seen = []
    for pat in patterns:
        for p in sorted(glob.glob(pat)):
            if p not in seen and os.path.lexists(p):
                seen.append(p)
    return seen


# ---------------------------------------------------------------------------
# 元数据
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=4096)
def user_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


@functools.lru_cache(maxsize=4096)
def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OverflowError):
        return str(gid)


def fmt_time(ts):
    if ts is None:
        return '-'
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))
    except (ValueError, OverflowError, OSError):
        return str(ts)


def human(n):
    n = float(n or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return '{:.0f}{}'.format(n, unit) if unit == 'B' else '{:.1f}{}'.format(n, unit)
        n /= 1024.0


def ls_line(path, st=None):
    """形如 `-rw-r--r-- root:root 1234 2026-01-01 00:00:00 /path` 的元数据行（不跟随符号链接）。"""
    try:
        st = st or os.lstat(path)
    except OSError as e:
        return '{}  {}'.format(path, oserror_tag(e))
    s = '{} {}:{} {:>9} {} {}'.format(stat.filemode(st.st_mode), user_name(st.st_uid),
                                      group_name(st.st_gid), st.st_size, fmt_time(st.st_mtime), path)
    if stat.S_ISLNK(st.st_mode):
        try:
            s += ' -> ' + os.readlink(path)
        except OSError:
            pass
    return s


def stat_dict(path, follow=False):
    try:
        st = os.stat(path) if follow else os.lstat(path)
    except OSError as e:
        return {'path': path, 'error': oserror_tag(e)}
    return {'path': path, 'mode': stat.filemode(st.st_mode), 'owner': user_name(st.st_uid),
            'group': group_name(st.st_gid), 'size': st.st_size, 'mtime': fmt_time(st.st_mtime)}


def is_world_writable(st):
    return bool(st.st_mode & stat.S_IWOTH)


def is_world_readable(st):
    return bool(st.st_mode & stat.S_IROTH)


# ---------------------------------------------------------------------------
# 系统信息
# ---------------------------------------------------------------------------

def os_release():
    info = {}
    text = try_read('/etc/os-release') or try_read('/usr/lib/os-release') or ''
    for line in text.splitlines():
        if '=' in line and not line.startswith('#'):
            k, v = line.split('=', 1)
            info[k.strip()] = v.strip().strip('"').strip("'")
    return info


def is_systemd():
    return os.path.isdir('/run/systemd/system')


def home_dirs():
    """返回 [(用户名, uid, 家目录)]：root、uid>=1000 或家目录位于 /home 下的账户，去重且家目录存在。"""
    out = []
    seen = set()
    try:
        entries = pwd.getpwall()
    except Exception:
        entries = []
    for e in entries:
        home = e.pw_dir or ''
        if not home or home in ('/', '/nonexistent') or home in seen:
            continue
        if e.pw_uid == 0 or e.pw_uid >= 1000 or home.startswith('/home/'):
            if os.path.isdir(home):
                seen.add(home)
                out.append((e.pw_name, e.pw_uid, home))
    return out


NETWORK_FS = {'nfs', 'nfs4', 'cifs', 'smb3', 'smbfs', 'ncpfs', 'afs', 'ceph', 'glusterfs', '9p',
              'davfs', 'fuse.sshfs', 'fuse.rclone', 'fuse.s3fs', 'fuse.gcsfuse', 'fuse.glusterfs',
              'fuse.davfs2', 'fuse.cephfs', 'lustre', 'gpfs', 'beegfs', 'virtiofs'}
PSEUDO_FS = {'proc', 'sysfs', 'devtmpfs', 'devpts', 'cgroup', 'cgroup2', 'debugfs', 'tracefs',
             'securityfs', 'bpf', 'pstore', 'configfs', 'fusectl', 'mqueue', 'hugetlbfs',
             'binfmt_misc', 'autofs', 'efivarfs', 'rpc_pipefs', 'nsfs', 'squashfs',
             'fuse.lxcfs', 'fuse.portal', 'ramfs'}
# overlay 不算伪文件系统：容器/LXC 中的服务器根目录就是 overlay；Docker/Podman 的存储目录按路径跳过（见 SKIP_STORAGE）
SKIP_STORAGE = ('/var/lib/docker', '/var/lib/containers', '/var/lib/containerd', '/var/lib/kubelet/pods', '/var/snap',
                '/snap', '/proc', '/sys')


def mounts():
    """解析 /proc/self/mounts，返回 [(挂载点, 文件系统类型)]，按挂载点长度降序。"""
    result = []
    text = try_read('/proc/self/mounts', max_bytes=4 * MB) or ''
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            mnt = parts[1].replace('\\040', ' ').replace('\\011', '\t')
            result.append((mnt, parts[2]))
    result.sort(key=lambda x: len(x[0]), reverse=True)
    return result


def fstype_of(path, mount_list=None):
    path = os.path.abspath(path)
    for mnt, fstype in (mount_list if mount_list is not None else mounts()):
        if path == mnt or path.startswith(mnt.rstrip('/') + '/') or mnt == '/':
            return fstype
    return None


def kernel_module_present(name):
    """内核模块是否已加载或内建（用于避免触发自动加载）。"""
    if os.path.isdir('/sys/module/' + name):
        return True
    text = try_read('/proc/modules', max_bytes=2 * MB) or ''
    if any(line.split(' ', 1)[0] == name for line in text.splitlines()):
        return True
    builtin = try_read('/lib/modules/{}/modules.builtin'.format(os.uname().release), max_bytes=4 * MB) or ''
    return any(line.rsplit('/', 1)[-1] in (name + '.ko', name + '.ko.xz', name + '.ko.zst')
               for line in builtin.splitlines())


def package_manager():
    if which('dpkg-query'):
        return 'dpkg'
    if which('rpm'):
        return 'rpm'
    if which('apk'):
        return 'apk'
    if which('pacman'):
        return 'pacman'
    return None


def _usrmerge_alternatives(path):
    alts = [path]
    for a, b in (('/usr/bin/', '/bin/'), ('/usr/sbin/', '/sbin/'), ('/usr/lib/', '/lib/'),
                 ('/usr/lib64/', '/lib64/')):
        if path.startswith(a):
            alts.append(b + path[len(a):])
        elif path.startswith(b):
            alts.append(a + path[len(b):])
    return alts


def package_owners(paths, timeout=60):
    """查询文件归属的软件包：返回 {路径: 包名 或 None}。无包管理器时返回空字典。"""
    paths = [p for p in dict.fromkeys(paths) if p and os.path.isabs(p)]
    if not paths:
        return {}
    pm = package_manager()
    owners = {}
    if pm == 'dpkg':
        candidates = {}
        for p in paths:
            for alt in _usrmerge_alternatives(p):
                if not re.search(r'[*?\[\]]', alt):
                    candidates.setdefault(alt, set()).add(p)
        found = {}
        names = list(candidates)
        for i in range(0, len(names), 200):
            r = run(['dpkg-query', '-S'] + names[i:i + 200], timeout=timeout)
            for line in r.out.splitlines():
                if line.startswith('diversion '):
                    continue
                m = re.match(r'^(.+?): (/.*)$', line)
                if m:
                    for f in m.group(2).split(', '):
                        found[f.strip()] = m.group(1)
        for p in paths:
            owners[p] = next((found[a] for a in _usrmerge_alternatives(p) if a in found), None)
    elif pm == 'rpm':
        for i in range(0, len(paths), 200):
            chunk = paths[i:i + 200]
            r = run(['rpm', '-qf', '--qf', '%{NAME}\n'] + chunk, timeout=timeout)
            lines = r.out.splitlines()
            if len(lines) == len(chunk):
                for p, line in zip(chunk, lines):
                    owners[p] = None if ('not owned' in line or 'No such file' in line) else line.strip()
    elif pm == 'apk':
        for p in paths:
            r = run(['apk', 'info', '--who-owns', p], timeout=10)
            m = re.search(r'is owned by (\S+)', r.out)
            owners[p] = m.group(1) if m else None
    return owners


# ---------------------------------------------------------------------------
# 脱敏
# ---------------------------------------------------------------------------

REDACTED = '<REDACTED>'

_SECRET_WORDS = (
    r'(?:passw(?:or)?ds?|passwd|pass|pwd|passphrase|secrets?|tokens?|authtoken|_auth|'
    r'api[_-]?keys?|apikey|access[_-]?keys?|secret[_-]?keys?|private[_-]?keys?|privatekey|'
    r'pre[_-]?shared[_-]?keys?|client[_-]?secret|credentials?|requirepass|masterauth|community|psk|'
    r'webhook(?:[_-]?url)?|dsn|connection[_-]?string|database[_-]?url|redis[_-]?url|mongo(?:db)?[_-]?ur[il]|'
    r'signing[_-]?key|encryption[_-]?key|jwt[_-]?key|salt|cookie[_-]?secret|session[_-]?key|'
    r'auth[_-]?key|license[_-]?key|key[_-]?data)')

# 键名以上述词结尾、后跟 = 或 : 的“键值对”
_KV_RE = re.compile(
    r'(?P<key>(?<![A-Za-z0-9])[A-Za-z0-9_.\-/@]*?' + _SECRET_WORDS + r')(?P<q>["\']?)'
    r'(?P<sep>[ \t]*(?:=>|=|:)[ \t]*)'
    r'(?P<val>"[^"\n]*"|\'[^\'\n]*\'|[^\s,;&"\'<>(){}\[\]]+)',
    re.IGNORECASE)

# 配置文件模式：行首的 “键 空白 值”（redis/snmp/sshd 风格）
_CONF_LINE_RE = re.compile(
    r'^(?P<lead>[ \t]*-?[ \t]*)(?P<key>[A-Za-z0-9_.\-]*?' + _SECRET_WORDS + r')'
    r'(?P<sep>[ \t]+)(?P<val>\S.*?)[ \t]*$',
    re.IGNORECASE | re.MULTILINE)

_NOT_SECRET_KEYS = re.compile(
    r'^(?:nopasswd|passwd|(?:proxy|fastcgi|uwsgi|scgi|grpc|memcached)_pass|bypass|.*compass)$',
    re.IGNORECASE)

_BOOLISH = {'yes', 'no', 'true', 'false', 'on', 'off', 'none', 'null', 'nil', '0', '1', 'enabled',
            'disabled', 'enable', 'disable', 'required', 'optional', 'sufficient', 'requisite',
            'prohibit-password', 'without-password', 'forced-commands-only', 'files', 'ldap',
            'sss', 'systemd', 'compat', 'nis', 'auto', 'default', 'empty', 'unset', 'all', 'any'}

# 常见默认/弱口令：保留原值不脱敏，便于分析端发现“使用默认口令”的问题（zip 仅供用户本人使用）
_WELL_KNOWN_DEFAULTS = {'public', 'private', 'tomcat', 's3cret', 'admin', 'password', 'changeme', 'changeit',
                        '123456', '12345678', 'foobared', 'guest', 'test', 'secret', 'root', 'default', 'manager',
                        'admin123', 'password123', 'qwerty', 'letmein', 'role1'}

_PEM_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)',
                     re.DOTALL)
_STATIC_KEY_RE = re.compile(r'-----BEGIN ([A-Za-z0-9 ]*(?:Static key|PRIVATE KEY BLOCK|SECRET KEY)[A-Za-z0-9 ]*)-----.*?'
                            r'(?:-----END [^-]*-----|\Z)', re.DOTALL)
_URL_CRED_RE = re.compile(r'(?i)\b([a-z][a-z0-9+.\-]*://[^/\s:@"\']*:)([^@\s/"\']+)(@)')
_AUTH_HEADER_RE = re.compile(r'(?i)(\bauthorization\s*[:=]\s*(?:bearer|basic|token|digest)?\s*)([A-Za-z0-9._~+/=\-]{8,})')
_TOKEN_PATTERNS = [
    re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{30,}\b'),
    re.compile(r'\bglpat-[A-Za-z0-9_\-]{20,}\b'),
    re.compile(r'\bxox[abposr]-[A-Za-z0-9\-]{10,}\b'),
    re.compile(r'\bsk-(?:ant-|proj-|live_|test_)?[A-Za-z0-9_\-]{20,}\b'),
    re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b'),
    re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b'),
    re.compile(r'\$(?:1|2[abxy]?|5|6|7|y|gy|apr1|argon2(?:id|i|d))\$[./A-Za-z0-9$=,+]{8,}'),  # 密码哈希
    re.compile(r'\{(?:SSHA|SHA|SMD5|MD5|CRYPT|PBKDF2[-A-Z0-9]*)\}[A-Za-z0-9+/=$.]{8,}', re.I),  # LDAP 风格哈希
]
_CLI_OPT_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9])(--?[a-z0-9_\-]*(?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?key|'
    r'private[_-]?key|credential|auth[_-]?key)[a-z0-9_\-]*)(=|[ \t]+)("[^"]*"|\'[^\']*\'|[^\s]+)')


def _keep_value(val):
    s = val.strip().strip('"\'').strip()
    if not s:
        return True
    if s.lower() in _BOOLISH or s.lower() in _WELL_KNOWN_DEFAULTS:
        return True
    if s == REDACTED or set(s) <= set('*'):
        return True
    if s.startswith(('/', '~/', './', '$', '%(', '{{', '<', '@', 'file:', 'env:', 'hash:', 'lmdb:', 'proxy:')):
        return True
    return False


def _kv_sub(m):
    key = m.group('key')
    if _NOT_SECRET_KEYS.match(key) or _keep_value(m.group('val')):
        return m.group(0)
    return m.group('key') + m.group('q') + m.group('sep') + REDACTED


def _conf_sub(m):
    key = m.group('key')
    val = m.group('val')
    if val[:1] in '=:' or REDACTED in val:  # 已按 key=value 处理过
        return m.group(0)
    if _NOT_SECRET_KEYS.match(key) or _keep_value(val.split()[0] if val.split() else ''):
        return m.group(0)
    return m.group('lead') + key + m.group('sep') + REDACTED


def redact(text, mode='text'):
    """脱敏。mode:
       'text'   ：通用文本/日志——只处理 key=value / key: value 形式及已知令牌格式；
       'config' ：配置文件——另外处理行首的 “key 空白 value”（如 redis 的 requirepass）；
       'cmdline'：命令行——另外处理 --password xxx 一类参数；
       'minimal'：只处理私钥块、URL 中的口令、Authorization 头与已知令牌格式（用于依赖锁文件等清单，
                  避免把 js-tokens、minipass 之类包名后的版本号误当成口令）；
       None     ：不处理。"""
    if not text or mode is None:
        return text
    text = _PEM_RE.sub(lambda m: '<REDACTED {}PRIVATE KEY>'.format(m.group(1)), text)
    text = _STATIC_KEY_RE.sub(lambda m: '<REDACTED {}>'.format(m.group(1)), text)
    text = _URL_CRED_RE.sub(lambda m: m.group(1) + REDACTED + m.group(3), text)
    text = _AUTH_HEADER_RE.sub(lambda m: m.group(1) + REDACTED, text)
    for pat in _TOKEN_PATTERNS:
        text = pat.sub(REDACTED, text)
    if mode == 'minimal':
        return text
    if mode == 'cmdline':
        text = _CLI_OPT_RE.sub(lambda m: m.group(0) if _keep_value(m.group(3)) else m.group(1) + m.group(2) + REDACTED, text)
    text = _KV_RE.sub(_kv_sub, text)
    if mode == 'config':
        text = _CONF_LINE_RE.sub(_conf_sub, text)
    return text


def redact_argv(argv):
    """进程参数列表脱敏，返回字符串。"""
    if not argv:
        return ''
    name = os.path.basename(argv[0])
    parts = []
    for a in argv:
        if name.startswith(('mysql', 'mariadb')) and a.startswith('-p') and len(a) > 2 and not a.startswith('-port'):
            a = '-p' + REDACTED
        parts.append(a)
    return redact(' '.join(parts), mode='cmdline')


_ENV_KEEP = re.compile(
    r'^(?:PATH|HOME|LANG|LANGUAGE|LC_[A-Z]+|TZ|TERM|SHELL|USER|LOGNAME|HOSTNAME|PWD|'
    r'.*_VERSION|VERSION|.*_HOME|NODE_ENV|RAILS_ENV|APP_ENV|ENV|ENVIRONMENT|PYTHONUNBUFFERED|'
    r'PYTHONDONTWRITEBYTECODE|PYTHONPATH|GOPATH|GOSU_VERSION|DEBIAN_FRONTEND|container|'
    r'NVIDIA_.*|CUDA_.*|JAVA_OPTS|GPG_KEY|PUID|PGID|UMASK|.*_PORT|PORT|.*_HOST|HOST|.*_USER|'
    r'.*_DB|.*_DATABASE|.*_URL_PATH|.*_MODE|.*_LEVEL|LOG_.*|DEBUG|.*_ENABLED?)$')
_ENV_FORCE_REDACT = re.compile(r'(?i)(pass|secret|token|key|credential|auth|dsn|cookie|salt|private)')


def redact_env_list(env_list):
    """["K=V", ...] 形式的环境变量：只保留无害变量（版本号、路径等）的值，其余值替换为 <REDACTED>。"""
    out = []
    for item in env_list or []:
        if '=' not in item:
            out.append(item)
            continue
        k, v = item.split('=', 1)
        if _ENV_KEEP.match(k) and not _ENV_FORCE_REDACT.search(k):
            out.append(k + '=' + redact(v, 'text'))
        else:
            out.append(k + '=' + (REDACTED if v else ''))
    return out


def ssh_key_fingerprint(b64):
    """OpenSSH 风格的 SHA256 指纹。"""
    try:
        raw = base64.b64decode(b64.encode('ascii'), validate=True)
    except Exception:
        return None
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii').rstrip('=')


# ---------------------------------------------------------------------------
# 输出构造器：文本接口与文件接口
# ---------------------------------------------------------------------------

def _tsv_cell(v):
    if v is None:
        return ''
    return str(v).replace('\t', ' ').replace('\r', ' ').replace('\n', ' ')


def tsv(header, rows):
    lines = ['\t'.join(header)]
    for r in rows:
        lines.append('\t'.join(_tsv_cell(c) for c in r))
    return '\n'.join(lines) + '\n'


class Report(object):
    """文本接口：模块把要记录的文字写进来，最后 text() 交给启动脚本。

    只记录事实，不写风险判断。行首标记约定（分析端会据此检索）：
      [NOPERM]  权限不足，未能采集
      [MISSING] 命令或组件不存在
      [ERROR]   采集出错
      [TRUNC]   内容被截断
      [SKIP]    按规则未复制（疑似密码/密钥文件、二进制文件等）
      [NOTE]    关于采集本身的说明（不是风险判断）
    """

    def __init__(self):
        self._lines = []

    def add(self, *items):
        for item in items:
            s = '' if item is None else str(item)
            self._lines.extend(s.splitlines() or [''])

    def h(self, title):
        self._lines.extend(['', '### ' + title])

    def kv(self, key, value):
        self._lines.append('{}: {}'.format(key, '-' if value is None or value == '' else value))

    def note(self, msg):
        self._lines.append('[NOTE] ' + msg)

    def noperm(self, msg):
        self._lines.append('[NOPERM] ' + msg)

    def missing(self, msg):
        self._lines.append('[MISSING] ' + msg)

    def error(self, msg):
        self._lines.append('[ERROR] ' + msg)

    def block(self, text, max_lines=300, indent='    '):
        lines = (text or '').rstrip('\n').splitlines()
        if not lines:
            self._lines.append(indent + '(空)')
            return
        for line in lines[:max_lines]:
            self._lines.append(indent + line)
        if len(lines) > max_lines:
            self._lines.append('[TRUNC] 仅显示前 {} 行，共 {} 行'.format(max_lines, len(lines)))

    def table(self, header, rows, max_rows=200):
        rows = [[('' if c is None else str(c)) for c in r] for r in rows]
        if not rows:
            self._lines.append('    (无)')
            return
        widths = [len(h) for h in header]
        for r in rows[:max_rows]:
            for i, c in enumerate(r):
                if i < len(widths):
                    widths[i] = min(max(widths[i], len(c)), 60)
        fmt = lambda r: '  '.join((c if len(c) <= 60 else c[:57] + '...').ljust(widths[i])
                                  for i, c in enumerate(r)).rstrip()
        self._lines.append('    ' + fmt(header))
        for r in rows[:max_rows]:
            self._lines.append('    ' + fmt(r))
        if len(rows) > max_rows:
            self._lines.append('[TRUNC] 仅显示前 {} 行，共 {} 行'.format(max_rows, len(rows)))

    def cmd(self, title, argv, timeout=20, max_lines=300, redact_mode='text', stderr=True, quiet_missing=False):
        """执行命令并把结果记为一个小节。返回 CmdResult。"""
        r = run(argv, timeout=timeout, merge_stderr=stderr)
        if r.missing and quiet_missing:
            return r
        self.h('{}  ($ {})'.format(title, ' '.join(str(a) for a in argv)))
        if not r.ran or r.timed_out:
            self._lines.append(r.status())
            return r
        if r.rc != 0:
            self._lines.append('{}rc={}'.format('[NOPERM] ' if r.looks_noperm() else '', r.rc))
        self.block(redact(r.out, redact_mode), max_lines=max_lines)
        if r.truncated:
            self._lines.append('[TRUNC] 输出过大已截断')
        return r

    def file(self, title, path, max_bytes=256 * KB, redact_mode='config', comments=False, max_lines=300):
        """读取文件并记为一个小节。返回读到的（已脱敏）文本或 None。"""
        self.h('{}  ({})'.format(title, path))
        try:
            text, truncated = read_text(path, max_bytes=max_bytes)
        except (OSError, IOError) as e:
            self._lines.append(oserror_tag(e))
            return None
        if not comments:
            text = strip_comments(text)
        text = redact(text, redact_mode)
        self.block(text, max_lines=max_lines)
        if truncated:
            self._lines.append('[TRUNC] 文件超过 {}，只读取了开头部分'.format(human(max_bytes)))
        return text

    @contextlib.contextmanager
    def guard(self, title):
        """包住一段采集逻辑：出错只记录，不中断整个模块。"""
        try:
            yield
        except Exception as e:  # noqa
            self._lines.append('[ERROR] {}: {}: {}'.format(title, type(e).__name__, e))

    def text(self):
        return '\n'.join(self._lines).strip('\n') + '\n'


class Files(object):
    """文件接口：模块把要保存的文件（名称 + 二进制数据）放进来，最后 result() 交给启动脚本。"""

    def __init__(self, max_total=64 * MB):
        self._items = []
        self._names = set()
        self.total = 0
        self.max_total = max_total
        self.skipped = []
        self.skips = []

    def add(self, name, data):
        if data is None:
            return False
        if not isinstance(data, bytes):
            data = str(data).encode('utf-8', 'replace')
        name = name.lstrip('/').replace('\\', '/') or 'unnamed'
        base, n = name, 2
        while name in self._names:
            stem, dot, ext = base.rpartition('.')
            name = '{}-{}.{}'.format(stem, n, ext) if dot and '/' not in ext else '{}-{}'.format(base, n)
            n += 1
        if self.total + len(data) > self.max_total:
            self.skipped.append(name)
            return False
        self._names.add(name)
        self._items.append((name, data))
        self.total += len(data)
        return True

    def add_json(self, name, obj):
        return self.add(name, json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=False, default=str))

    def add_tsv(self, name, header, rows):
        return self.add(name, tsv(header, rows))

    def copy(self, path, name=None, max_bytes=1 * MB, redact_mode='config', comments=True, allow_secret=False):
        """复制（并脱敏）一个文本文件。返回 None 表示成功，否则返回原因（以 [SKIP]/[NOPERM]/[TRUNC] 等开头）。
        疑似密码/密钥文件与二进制文件不复制，记录在 self.skips 中（启动脚本会汇总到人工检查清单）。"""
        if not allow_secret and is_secret_path(path):
            self.skips.append((path, '疑似密码/密钥文件'))
            return '[SKIP] 疑似密码/密钥文件，按规则不复制'
        try:
            data, size, truncated = read_bytes(path, max_bytes=max_bytes)
        except (OSError, IOError) as e:
            return oserror_tag(e)
        if is_binary(data):
            return '[SKIP] 二进制文件'
        text = data.decode('utf-8', 'replace')
        if not comments:
            text = strip_comments(text)
        text = redact(text, redact_mode)
        if truncated:
            text += '\n[TRUNC] 文件超过 {}，只保存了开头部分\n'.format(human(max_bytes))
        if not self.add(name or path, text):
            return '[TRUNC] 模块文件总量超限，未保存'
        return None

    def report_skips(self, rep):
        """把因“疑似密码/密钥文件”未复制的文件写进报告（[SKIP] 行），供人工检查清单汇总。"""
        for path, why in self.skips:
            rep.add('[SKIP] {}: {}（未复制）'.format(path, why))

    def result(self):
        return list(self._items)


# ---------------------------------------------------------------------------
# 敏感文件识别（这些文件不复制，只记录元数据）
# ---------------------------------------------------------------------------

_SECRET_BASENAME = re.compile(
    r'(?i)^(shadow-?|gshadow-?|opasswd|\.?htpasswd.*|.*\.htpasswd|.*passwd\.db|sasl_passwd.*|smbpasswd|secrets\.tdb|'
    r'passdb\.tdb|chap-secrets|pap-secrets|ipsec\.secrets|.*secrets?(\.[\w.]+)?|.*\.key|.*\.key\.\w+|.*privkey.*|'
    r'.*private[_-]?key.*|.*\.p12|.*\.pfx|.*\.jks|.*\.keystore|.*\.keytab|.*\.keyring|.*\.kdbx|.*credentials?(\.\w+)?|'
    r'.*password.*|key\.json|miniserv\.users|id_(rsa|dsa|ecdsa|ed25519)(_sk)?|.*\.psk|.*\.token|token|\.vault-token|'
    r'secring\..*|\.netrc|\.pgpass|\.git-credentials|auth\.conf|.*\.pem\.key|wg\d*\.key|.*_rsa|.*_ed25519|.*_ecdsa)$')
_SECRET_DIRS = ('/etc/ssl/private/', '/etc/pki/tls/private/', '/etc/letsencrypt/archive/', '/etc/letsencrypt/accounts/',
                '/etc/letsencrypt/keys/', '/etc/kubernetes/pki/', '/etc/ipsec.d/private/', '/etc/swanctl/private/',
                '/etc/strongswan/ipsec.d/private/', '/etc/NetworkManager/system-connections/', '/etc/apt/auth.conf.d/',
                '/etc/ceph/', '/etc/libvirt/secrets/', '/etc/openvpn/easy-rsa/pki/private/', '/etc/ssh/ssh_host_')
_SECRET_COMPONENTS = {'private', 'secrets', 'secret', 'private-keys-v1.d', '.gnupg'}
_NOT_SECRET = {'/etc/passwd', '/etc/passwd-', '/etc/group', '/etc/group-', '/etc/security/pwquality.conf'}


def is_secret_path(path):
    """是否疑似存放密码/密钥的文件（按路径与文件名判断，不读取内容）。"""
    path = os.path.normpath(path)
    if path in _NOT_SECRET or path.startswith(('/etc/pam.d/', '/etc/apparmor.d/', '/etc/selinux/')):
        return False
    base = os.path.basename(path)
    if base.startswith('ssh_host_') and base.endswith('.pub'):
        return False
    if any(path.startswith(d) for d in _SECRET_DIRS):
        return True
    if any(c in _SECRET_COMPONENTS for c in path.split('/')[:-1]):
        return True
    return bool(_SECRET_BASENAME.match(base))


def is_binary(data):
    return b'\x00' in data[:8192]


def is_text_script(path, max_bytes=4 * KB):
    """是否为文本脚本（用于决定是否复制被自动执行的程序；ELF 等二进制不复制）。"""
    try:
        data, _, _ = read_bytes(path, max_bytes=max_bytes)
    except (OSError, IOError):
        return False
    return bool(data) and not is_binary(data) and not data.startswith(b'\x7fELF')


def abs_paths_in(cmd):
    """提取命令中出现的绝对路径（去掉引号与重定向目标）。"""
    out = []
    cmd = re.sub(r'\d*(>>?|<)&?\s*[^\s;|&]+', ' ', cmd or '')  # 去掉重定向及其目标（日志文件不是被执行的程序）
    for m in re.finditer(r'(?<![>\w/:.])(/(?:[\w.+@-]+/)*[\w.+@-]+)', cmd):
        p = m.group(1)
        if p.startswith(('/dev/', '/proc/')) or p in out:
            continue
        out.append(p)
    return out


def referenced_scripts(files, cmd, seen, max_bytes=256 * KB, prefix='scripts'):
    """对命令中出现的绝对路径：记录元数据（属主、权限、修改时间），并复制其中的文本脚本。
    返回 [{path, exists, mode, owner, group, mtime, copied}]。seen 用于跨调用去重。"""
    out = []
    for p in abs_paths_in(cmd):
        try:
            st = os.stat(p)
        except OSError as e:
            out.append({'path': p, 'exists': False, 'error': oserror_tag(e) if getattr(e, 'errno', None) != errno.ENOENT else None})
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        info = {'path': p, 'exists': True, 'mode': stat.filemode(st.st_mode), 'owner': user_name(st.st_uid),
                'group': group_name(st.st_gid), 'mtime': fmt_time(st.st_mtime), 'copied': False}
        if p in seen:
            info['copied'] = seen[p]
        elif is_text_script(p):
            err = files.copy(p, name=prefix + p, max_bytes=max_bytes, redact_mode='cmdline')
            seen[p] = err is None
            info['copied'] = err is None
            if err:
                info['skip'] = err
        else:
            seen[p] = False
        out.append(info)
    return out
