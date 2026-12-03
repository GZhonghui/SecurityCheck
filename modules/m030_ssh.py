# -*- coding: utf-8 -*-
"""SSH 服务：版本、配置文件（含 Include 展开后的全部文件）、sshd -T（root 时）、socket 激活、主机密钥信息。

只采集，不计算“生效配置”与风险——这些由分析端根据复制的配置文件完成。
"""

import glob
import os
import re
import shlex

from . import _lib as L

TITLE = 'SSH 服务配置'


def include_files(path, base='/etc/ssh', depth=0, files=None, errors=None):
    """按 sshd 规则找出主配置及其 Include 的全部文件（只解析 Include 行）。"""
    if files is None:
        files, errors = [], []
    if depth > 8 or path in files:
        return files, errors
    try:
        text, _ = L.read_text(path, max_bytes=512 * L.KB)
    except (OSError, IOError) as e:
        errors.append((path, L.oserror_tag(e)))
        return files, errors
    files.append(path)
    for line in text.splitlines():
        m = re.match(r'^\s*include\s+(.+)$', line, re.I)
        if not m:
            continue
        try:
            pats = shlex.split(m.group(1))
        except ValueError:
            pats = m.group(1).split()
        for pat in pats:
            if not os.path.isabs(pat):
                pat = os.path.join(base, pat)
            for inc in sorted(glob.glob(pat)):
                include_files(inc, base, depth + 1, files, errors)
            if not glob.glob(pat) and os.path.isdir(os.path.dirname(pat)) and not os.access(os.path.dirname(pat), os.R_OK):
                errors.append((pat, '[NOPERM] 无权限列出目录'))
    return files, errors


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    facts = {'config_files': [], 'unreadable': [], 'host_keys': []}
    sshd = L.which('sshd') or ('/usr/sbin/sshd' if os.path.exists('/usr/sbin/sshd') else None)

    with rep.guard('版本'):
        rep.h('版本')
        facts['ssh_client_version'] = L.first_line(['ssh', '-V'])
        rep.kv('ssh 客户端', facts['ssh_client_version'])
        facts['sshd_path'] = sshd
        if sshd:
            r = L.run([sshd, '-V'], timeout=10, merge_stderr=True)
            m = re.search(r'(OpenSSH_[^\s,]+[^\n]*)', r.out)
            facts['sshd_version'] = m.group(1).strip() if m else (r.out.strip().splitlines() or [None])[0]
            rep.kv('sshd', facts['sshd_version'])
            rep.kv('sshd 路径', sshd)
        else:
            rep.missing('未找到 sshd')
        for alt in ('dropbear', 'tinysshd'):
            if L.which(alt):
                facts.setdefault('other_servers', []).append(L.which(alt))
                rep.kv('其他 SSH 服务端', L.which(alt))

    with rep.guard('配置文件'):
        rep.h('配置文件（已复制到 m030_ssh/etc/ssh/...）')
        main = '/etc/ssh/sshd_config'
        if not os.path.exists(main):
            rep.add('{} 不存在'.format(main))
        else:
            cfgs, errors = include_files(main)
            for f in cfgs:
                err = files.copy(f, name=f.lstrip('/'))
                facts['config_files'].append({'path': f, 'meta': L.stat_dict(f, follow=True), 'copied': err is None})
                rep.add('{}  {}'.format(L.ls_line(f), err or '已保存'))
            for f, why in errors:
                facts['unreadable'].append({'path': f, 'reason': why})
                rep.add('{}: {}'.format(f, why))
            for f in L.existing(['/etc/ssh/ssh_config', '/etc/ssh/ssh_config.d/*']):
                files.copy(f, name=f.lstrip('/'))

    with rep.guard('sshd -T'):
        if sshd and ctx.is_root:
            r = L.run([sshd, '-T'], timeout=15)
            rep.h('sshd -T（sshd 计算出的生效配置）')
            if r.ok and r.out.strip():
                files.add('sshd_-T.txt', L.redact(r.out, 'config'))
                rep.add('已保存到 m030_ssh/sshd_-T.txt（{} 行）'.format(len(r.out.splitlines())))
                facts['sshd_T'] = True
            else:
                rep.add(r.status() if not r.ran else (r.text().strip()[:300] or r.status()))
        else:
            rep.note('非 root 时不运行 sshd -T（需要读取主机私钥）；分析端根据复制的配置文件推算生效值')

    with rep.guard('socket 激活'):
        if L.is_systemd():
            r = L.run(['systemctl', 'is-active', 'ssh.socket', 'sshd.socket'], timeout=10)
            facts['socket_units_active'] = r.out.split() if r.ran else []
            if 'active' in facts['socket_units_active']:
                r2 = L.run(['systemctl', 'cat', 'ssh.socket'], timeout=10)
                if r2.ok:
                    files.add('ssh.socket.txt', r2.out)
                    facts['socket_listen'] = re.findall(r'^\s*ListenStream\s*=\s*(\S+)', r2.out, re.M)
                rep.h('systemd socket 激活')
                rep.kv('ssh.socket', 'active，ListenStream: {}'.format(', '.join(facts.get('socket_listen') or []) or '?'))

    with rep.guard('主机密钥'):
        rep.h('主机密钥（只记录公钥指纹与私钥文件权限）')
        for pub in sorted(glob.glob('/etc/ssh/ssh_host_*_key.pub')):
            parts = (L.try_read(pub) or '').split()
            info = {'file': pub, 'type': parts[0] if parts else None,
                    'fingerprint': L.ssh_key_fingerprint(parts[1]) if len(parts) >= 2 else None,
                    'private_meta': L.stat_dict(pub[:-4])}
            facts['host_keys'].append(info)
            rep.add('{}  {}  {}  私钥: {}'.format(os.path.basename(pub), info['type'], info['fingerprint'],
                                                L.ls_line(pub[:-4]).split(' /')[0]))

    files.add_json('ssh_facts.json', facts)
    files.report_skips(rep)
    return rep.text(), files.result()
