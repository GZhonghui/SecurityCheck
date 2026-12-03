# -*- coding: utf-8 -*-
"""账户、组、密码状态、sudo 授权、SSH 公钥、各用户登录时自动执行的脚本、登录记录（只采集事实）。

- 即使能读取 /etc/shadow，也只输出“锁定 / 无密码 / 已设置(算法)”等状态，不输出哈希；
- authorized_keys 只记录密钥类型、长度、指纹、注释与选项，不保存公钥本体；
- 登录脚本（.bashrc、.profile 等）会在用户登录时自动执行，复制时做脱敏。
"""

import base64
import grp
import os
import pwd
import re
import struct
import time

from . import _lib as L

TITLE = '账户、特权组、登录脚本与登录记录'

NOLOGIN = ('nologin', 'false', 'sync', 'halt', 'shutdown', 'true')
KEY_RE = re.compile(r'(?:^|\s)((?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.\-]+|'
                    r'ssh-[a-z0-9@.\-]+-cert-v01@openssh\.com))\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$')
LOGIN_SCRIPTS = ['.bashrc', '.bash_profile', '.bash_login', '.profile', '.bash_logout', '.zshrc', '.zprofile', '.zshenv',
                 '.zlogin', '.cshrc', '.tcshrc', '.kshrc', '.config/fish/config.fish', '.xprofile', '.xinitrc',
                 '.ssh/rc', '.ssh/environment', '.forward', '.pam_environment']


def _login_capable(shell):
    return bool(shell) and not any(shell.rstrip('/').endswith(x) for x in NOLOGIN)


def _rsa_bits(blob):
    try:
        pos, parts = 0, []
        for _ in range(3):
            (n,) = struct.unpack('>I', blob[pos:pos + 4])
            parts.append(blob[pos + 4:pos + 4 + n])
            pos += 4 + n
        mod = parts[2].lstrip(b'\x00')
        return len(mod) * 8 - (8 - mod[0].bit_length()) if mod else None
    except Exception:
        return None


def parse_authorized_keys(text):
    keys = []
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        m = KEY_RE.search(s)
        if not m:
            keys.append({'line': lineno, 'type': '?', 'error': '无法解析'})
            continue
        ktype, b64, comment = m.group(1), m.group(2), (m.group(3) or '').strip()
        info = {'line': lineno, 'type': ktype, 'fingerprint': L.ssh_key_fingerprint(b64), 'comment': comment,
                'options': L.redact(s[:m.start(1)].strip(), 'text')}
        if ktype == 'ssh-rsa':
            try:
                info['bits'] = _rsa_bits(base64.b64decode(b64))
            except Exception:
                pass
        keys.append(info)
    return keys


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    try:
        accounts = sorted(pwd.getpwall(), key=lambda e: e.pw_uid)
    except Exception:
        accounts = []
    homes = L.home_dirs()

    with rep.guard('账户'):
        rep.h('账户')
        rows = [{'name': e.pw_name, 'uid': e.pw_uid, 'gid': e.pw_gid, 'home': e.pw_dir, 'shell': e.pw_shell,
                 'login_shell': _login_capable(e.pw_shell)} for e in accounts]
        files.add_json('accounts.json', rows)
        rep.kv('账户总数', len(rows))
        rep.add('可登录 shell 的账户:')
        rep.table(['用户', 'UID', 'GID', '家目录', 'Shell'],
                  [(r['name'], r['uid'], r['gid'], r['home'], r['shell']) for r in rows if r['login_shell']])
        rep.add('UID 为 0 的账户: ' + ', '.join(r['name'] for r in rows if r['uid'] == 0))
        for f in ('/etc/passwd', '/etc/group'):
            if os.path.exists(f):
                files.copy(f, name='etc/' + os.path.basename(f), redact_mode=None)
                rep.add(L.ls_line(f))

    with rep.guard('组'):
        rep.h('组成员（含主组）')
        primary = {}
        for e in accounts:
            primary.setdefault(e.pw_gid, []).append(e.pw_name)
        groups = []
        try:
            for g in grp.getgrall():
                members = sorted(set(g.gr_mem) | set(primary.get(g.gr_gid, [])))
                groups.append({'name': g.gr_name, 'gid': g.gr_gid, 'members': members})
        except Exception:
            pass
        files.add_json('groups.json', groups)
        show = [g for g in groups if g['name'] in ('sudo', 'wheel', 'admin', 'root', 'docker', 'lxd', 'incus-admin', 'libvirt',
                                                    'disk', 'shadow', 'adm', 'systemd-journal', 'kvm') and g['members']]
        rep.table(['组', '成员'], [(g['name'], ', '.join(g['members'])) for g in show])

    with rep.guard('密码状态'):
        rep.h('密码状态（来自 /etc/shadow，只输出状态，不含哈希）')
        try:
            text, _ = L.read_text('/etc/shadow', max_bytes=4 * L.MB)
        except (OSError, IOError) as e:
            rep.add(L.oserror_tag(e) + '（非 root 时正常）')
            text = None
        if text is not None:
            status = []
            for line in text.splitlines():
                parts = line.split(':')
                if len(parts) < 3:
                    continue
                name, h, last = parts[0], parts[1], parts[2]
                if h == '':
                    st, algo = 'empty', None
                elif h[0] in '!*':
                    st, algo = 'locked', None
                elif h.startswith('$'):
                    st, algo = 'set', h.split('$')[1] if len(h.split('$')) > 2 else '?'
                else:
                    st, algo = 'set', 'des-or-unknown'
                changed = time.strftime('%Y-%m-%d', time.gmtime(int(last) * 86400)) if last.isdigit() else None
                status.append({'name': name, 'status': st, 'algo': algo, 'last_change': changed})
            files.add_json('shadow_status.json', status)
            rep.table(['用户', '状态', '算法', '最近修改'],
                      [(s['name'], s['status'], s['algo'] or '', s['last_change'] or '') for s in status if s['status'] != 'locked'])

    with rep.guard('sudoers'):
        rep.h('sudo 授权 (/etc/sudoers, /etc/sudoers.d)')
        paths = L.existing(['/etc/sudoers', '/etc/sudoers.d/*'])
        for p in paths:
            err = files.copy(p, name=p.lstrip('/'), redact_mode='text')
            rep.add('{}  {}'.format(L.ls_line(p), err or '已保存'))
        if not paths:
            rep.add('未找到 sudoers 文件')

    with rep.guard('SSH 公钥'):
        rep.h('SSH 授权公钥 (authorized_keys)')
        all_keys = []
        for user, uid, home in homes:
            if not os.access(home, os.X_OK):
                rep.add('{}: [NOPERM] 无法进入家目录'.format(home))
                continue
            for fn in ('authorized_keys', 'authorized_keys2'):
                path = os.path.join(home, '.ssh', fn)
                if not os.path.lexists(path):
                    continue
                meta = L.stat_dict(path, follow=True)
                rep.add(L.ls_line(path))
                try:
                    text, _ = L.read_text(path, max_bytes=1 * L.MB)
                except (OSError, IOError) as e:
                    rep.add('    ' + L.oserror_tag(e))
                    all_keys.append({'user': user, 'file': path, 'file_meta': meta, 'error': L.oserror_tag(e)})
                    continue
                for k in parse_authorized_keys(text):
                    k.update({'user': user, 'uid': uid, 'file': path, 'file_meta': meta})
                    all_keys.append(k)
                    rep.add('    [{}] {} {}{} {}{}'.format(
                        k['line'], k['type'], k.get('fingerprint') or '', ' {}bit'.format(k['bits']) if k.get('bits') else '',
                        k.get('comment', ''), '  选项: ' + k['options'] if k.get('options') else ''))
        files.add_json('authorized_keys.json', all_keys)
        if not all_keys:
            rep.add('未发现可读取的 authorized_keys')

    with rep.guard('~/.ssh 目录'):
        rep.h('各用户 ~/.ssh 目录（只记录文件名与权限）')
        rows = []
        for user, uid, home in homes:
            sshdir = os.path.join(home, '.ssh')
            if not os.path.isdir(sshdir):
                continue
            try:
                names = sorted(os.listdir(sshdir))
            except OSError as e:
                rep.add('{}: {}'.format(sshdir, L.oserror_tag(e)))
                continue
            for n in [None] + names:
                p = sshdir if n is None else os.path.join(sshdir, n)
                d = L.stat_dict(p)
                d['user'] = user
                rows.append(d)
                rep.add(('    ' if n else '') + L.ls_line(p))
        files.add_json('ssh_dirs.json', rows)

    with rep.guard('登录脚本'):
        rep.h('各用户登录时自动执行的脚本（已脱敏复制到 m020_users/home/...）')
        for user, uid, home in homes:
            if not os.access(home, os.X_OK):
                continue
            for rel in LOGIN_SCRIPTS:
                p = os.path.join(home, rel)
                if os.path.isfile(p):
                    err = files.copy(p, name='home' + p, max_bytes=256 * L.KB, redact_mode='cmdline')
                    rep.add('{}  {}'.format(L.ls_line(p), err or '已保存'))
            auto = os.path.join(home, '.config', 'autostart')
            for p in L.existing([os.path.join(auto, '*.desktop')]):
                err = files.copy(p, name='home' + p, max_bytes=64 * L.KB, redact_mode='cmdline')
                rep.add('{}  {}'.format(L.ls_line(p), err or '已保存'))

    with rep.guard('当前登录'):
        rep.cmd('当前登录用户', ['who', '-a'], timeout=10, max_lines=50, quiet_missing=True)

    with rep.guard('登录记录'):
        r = L.run(['last', '-F', '-w', '-n', '500'], timeout=20)
        if not r.ok:
            r = L.run(['last', '-n', '500'], timeout=20)
        rep.h('最近登录记录 (last)')
        if r.ran and r.out.strip():
            files.add('last.txt', r.out)
            rep.block('\n'.join(r.out.splitlines()[:40]))
            rep.add('    完整内容见 m020_users/last.txt')
        else:
            rep.add(r.status() if not r.ran else (r.text().strip()[:200] or '(无记录)'))
        if ctx.is_root:
            r = L.run(['lastb', '-F', '-w', '-n', '500'], timeout=20)
            if r.ran and r.out.strip():
                files.add('lastb.txt', r.out)
                rep.add('失败登录记录 (lastb) 见 m020_users/lastb.txt')
        for tool in ('lastlog2', 'lastlog'):
            r = L.run([tool], timeout=20)
            if r.ran and r.ok and r.out.strip():
                files.add(tool + '.txt', r.out)
                rep.add('各账户最后登录 ({}) 见 m020_users/{}.txt'.format(tool, tool))
                break

    files.report_skips(rep)
    return rep.text(), files.result()
