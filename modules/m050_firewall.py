# -*- coding: utf-8 -*-
"""防火墙（ufw / firewalld / nftables / iptables）与入侵防护软件的状态（只采集事实）。

以 root 运行时，若相关内核模块尚未加载，iptables/nft 可能触发模块自动加载（修改系统状态），
因此只在模块已加载或内建时才执行；用 iptables-save 而不是 iptables -S（后者会短暂持有 xtables 锁）。
"""

import os

from . import _lib as L

TITLE = '防火墙与入侵防护'

SECURITY_TOOLS = [
    ('fail2ban', 'fail2ban', ['fail2ban-client']), ('crowdsec', 'crowdsec', ['cscli']), ('sshguard', 'sshguard', ['sshguard']),
    ('auditd', 'auditd', ['auditctl']), ('clamav', 'clamav-daemon', ['clamscan', 'clamdscan']),
    ('freshclam', 'clamav-freshclam', ['freshclam']), ('rkhunter', None, ['rkhunter']), ('chkrootkit', None, ['chkrootkit']),
    ('aide', None, ['aide']), ('wazuh-agent', 'wazuh-agent', []), ('ossec', 'ossec', []), ('falco', 'falco', ['falco']),
    ('osquery', 'osqueryd', ['osqueryi']), ('lynis', None, ['lynis']), ('bt-panel', 'bt', []), ('1panel', '1panel', ['1pctl']),
    ('ufw', 'ufw', ['ufw']), ('firewalld', 'firewalld', ['firewall-cmd']), ('nftables', 'nftables', ['nft']),
    ('netfilter-persistent', 'netfilter-persistent', []), ('iptables-service', 'iptables', []),
]


def _service_state(name):
    if not (name and L.is_systemd()):
        return None
    a = L.run(['systemctl', 'is-active', name], timeout=10)
    e = L.run(['systemctl', 'is-enabled', name], timeout=10)
    return [a.out.strip() if a.ran else '?', e.out.strip() if e.ran else '?']


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    facts = {'tools': {}, 'kernel_modules': {}}

    with rep.guard('防护软件'):
        rep.h('防火墙与安全软件（命令是否存在 / systemd 服务状态）')
        rows = []
        for name, svc, bins in SECURITY_TOOLS:
            found = [L.which(b) for b in bins if L.which(b)]
            st = _service_state(svc)
            if found or (st and st[1] not in ('', '?', 'not-found') and 'No such' not in st[1]):
                facts['tools'][name] = {'bins': found, 'service': svc, 'active': st[0] if st else None,
                                        'enabled': st[1] if st else None}
                rows.append((name, ', '.join(found) or '-', '{} / {}'.format(*st) if st else '-'))
        rep.table(['软件', '命令', '服务 active / enabled'], rows)

    with rep.guard('ufw'):
        if L.which('ufw') or os.path.exists('/etc/ufw/ufw.conf'):
            rep.h('ufw')
            r = L.run(['ufw', 'status', 'verbose'], timeout=15)
            if r.ok:
                files.add('ufw_status.txt', r.out)
                rep.block(r.out, max_lines=200)
            else:
                rep.noperm('ufw status 需要 root；规则文件见下（可读时）')
            for f in L.existing(['/etc/ufw/ufw.conf', '/etc/default/ufw', '/etc/ufw/user.rules', '/etc/ufw/user6.rules',
                                 '/etc/ufw/before.rules', '/etc/ufw/after.rules', '/etc/ufw/applications.d/*']):
                err = files.copy(f, name=f.lstrip('/'), redact_mode=None)
                rep.add('{}  {}'.format(L.ls_line(f), err or '已保存'))

    with rep.guard('firewalld'):
        if L.which('firewall-cmd') or os.path.isdir('/etc/firewalld'):
            rep.h('firewalld')
            r = L.run(['firewall-cmd', '--state'], timeout=15, merge_stderr=True)
            rep.kv('firewall-cmd --state', r.out.strip() if r.ran else r.status())
            if r.ok and 'running' in r.out:
                for argv, name in ((['firewall-cmd', '--list-all-zones'], 'firewalld_zones.txt'),
                                   (['firewall-cmd', '--list-all'], 'firewalld_default_zone.txt')):
                    rr = L.run(argv, timeout=30)
                    if rr.ok:
                        files.add(name, rr.out)
                    elif rr.looks_noperm():
                        rep.noperm('{} 需要授权'.format(' '.join(argv)))
            for f in L.existing(['/etc/firewalld/firewalld.conf', '/etc/firewalld/zones/*.xml', '/etc/firewalld/direct.xml',
                                 '/etc/firewalld/policies/*.xml']):
                files.copy(f, name=f.lstrip('/'), redact_mode=None)

    with rep.guard('nftables'):
        loaded = L.kernel_module_present('nf_tables')
        facts['kernel_modules']['nf_tables'] = loaded
        if L.which('nft') or os.path.exists('/etc/nftables.conf'):
            rep.h('nftables')
            if not loaded:
                rep.add('nf_tables 内核模块未加载（不执行 nft，避免触发模块加载）')
            else:
                r = L.run(['nft', 'list', 'ruleset'], timeout=20)
                if r.ok:
                    files.add('nft_ruleset.txt', r.out)
                    rep.add('nft list ruleset: {} 行，见 m050_firewall/nft_ruleset.txt'.format(len(r.out.splitlines())))
                else:
                    rep.noperm('nft list ruleset 需要 root') if not ctx.is_root or r.looks_noperm() else rep.add(r.status())
            for f in L.existing(['/etc/nftables.conf', '/etc/nftables.d/*', '/etc/sysconfig/nftables.conf']):
                files.copy(f, name=f.lstrip('/'), redact_mode=None)

    with rep.guard('iptables'):
        if L.which('iptables') or L.which('iptables-save'):
            rep.h('iptables')
            ver = L.first_line(['iptables', '-V']) or ''
            facts['iptables_version'] = ver
            rep.kv('版本', ver or '-')
            loaded = L.kernel_module_present('nf_tables') if 'nf_tables' in ver else (
                os.path.exists('/proc/net/ip_tables_names') or L.kernel_module_present('ip_tables'))
            facts['kernel_modules']['iptables_backend_loaded'] = loaded
            if not ctx.is_root:
                rep.noperm('列出 iptables 规则需要 root')
            elif not loaded:
                rep.add('相关内核模块未加载（不执行 iptables-save，避免触发模块加载）')
            else:
                for cmd in ('iptables-save', 'ip6tables-save'):
                    r = L.run([cmd], timeout=20)
                    if r.ok:
                        files.add(cmd + '.txt', r.out)
                        rep.add('{}: {} 行，见 m050_firewall/{}.txt'.format(cmd, len(r.out.splitlines()), cmd))
                    else:
                        rep.add('{}: {}'.format(cmd, r.status() if not r.ran else (r.text().strip()[:200] or r.status())))
            for f in L.existing(['/etc/iptables/rules.v4', '/etc/iptables/rules.v6', '/etc/sysconfig/iptables',
                                 '/etc/sysconfig/ip6tables']):
                files.copy(f, name=f.lstrip('/'), redact_mode=None)

    with rep.guard('fail2ban'):
        if os.path.isdir('/etc/fail2ban'):
            rep.h('fail2ban')
            for f in L.existing(['/etc/fail2ban/jail.conf', '/etc/fail2ban/jail.local', '/etc/fail2ban/jail.d/*',
                                 '/etc/fail2ban/fail2ban.local']):
                files.copy(f, name=f.lstrip('/'), comments=False)
                rep.add(L.ls_line(f))
            if ctx.is_root:
                r = L.run(['fail2ban-client', 'status'], timeout=15)
                if r.ok:
                    files.add('fail2ban_status.txt', r.out)
                    rep.block(r.out, max_lines=20)

    with rep.guard('TCP wrappers'):
        for f in L.existing(['/etc/hosts.allow', '/etc/hosts.deny']):
            files.copy(f, name=f.lstrip('/'), redact_mode=None)

    rep.note('云厂商安全组/上游防火墙在本机不可见')
    files.add_json('firewall_facts.json', facts)
    files.report_skips(rep)
    return rep.text(), files.result()
