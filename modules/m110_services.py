# -*- coding: utf-8 -*-
"""系统服务与开机自动执行项：systemd 服务/定时器/socket、自定义与用户级 unit、rc.local、SysV、supervisor。

只采集事实：复制自定义 unit 文件，以及它们 ExecStart 等命令引用到的文本脚本（会被自动执行的脚本）。
"""

import glob
import os
import re

from . import _lib as L

TITLE = '系统服务与开机自动执行项'

VENDOR_DIRS = ('/lib/systemd/', '/usr/lib/systemd/')
EXEC_RE = re.compile(r'^\s*(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload)\s*=\s*[-@:+!]*(.*)$')


def _custom_units():
    out = []
    for base in ('/etc/systemd/system', '/usr/local/lib/systemd/system', '/etc/systemd/user', '/run/systemd/transient'):
        for root, dirs, fns in os.walk(base):
            dirs[:] = [d for d in dirs if not d.endswith(('.wants', '.requires'))]
            for fn in fns:
                p = os.path.join(root, fn)
                if os.path.islink(p):
                    target = os.path.realpath(p)
                    if target.startswith(VENDOR_DIRS) or target == '/dev/null':
                        continue
                if fn.endswith(('.service', '.timer', '.socket', '.path', '.conf', '.mount', '.target')):
                    out.append(p)
    return sorted(out)


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    max_b = int(ctx.opt('max_file_bytes', 1 * L.MB))
    autostart = []
    seen = {}

    def add_exec(source, kind, cmd, user=None):
        autostart.append({'source': source, 'kind': kind, 'user': user, 'command': L.redact(cmd, 'cmdline')[:2000],
                          'referenced': L.referenced_scripts(files, cmd, seen)})

    if L.is_systemd():
        with rep.guard('服务列表'):
            for argv, name in ((['systemctl', 'list-units', '--type=service', '--all', '--no-pager', '--no-legend', '--plain'], 'list-units_services.txt'),
                               (['systemctl', 'list-unit-files', '--no-pager', '--no-legend'], 'list-unit-files.txt'),
                               (['systemctl', '--failed', '--no-pager', '--no-legend', '--plain'], 'failed.txt'),
                               (['systemctl', 'list-timers', '--all', '--no-pager'], 'list-timers.txt'),
                               (['systemctl', 'list-sockets', '--all', '--no-pager'], 'list-sockets.txt')):
                r = L.run(argv, timeout=30)
                if r.ok:
                    files.add('systemctl/' + name, r.out)
            r = L.run(['systemctl', 'list-units', '--type=service', '--state=running', '--no-pager', '--no-legend', '--plain'], timeout=30)
            running = [l.split(None, 4) for l in r.out.splitlines() if l.strip()] if r.ok else []
            rep.h('运行中的服务（{} 个）'.format(len(running)))
            rep.table(['服务', '描述'], [(f[0], f[4] if len(f) > 4 else '') for f in running], max_rows=200)
            rep.cmd('systemd 定时器', ['systemctl', 'list-timers', '--all', '--no-pager'], timeout=20, max_lines=60)
            rep.cmd('systemd socket 单元', ['systemctl', 'list-sockets', '--all', '--no-pager'], timeout=20, max_lines=60)
            rep.add('    完整列表见 m110_services/systemctl/')

        with rep.guard('自定义 unit'):
            units = _custom_units()
            rep.h('管理员自定义/覆盖的 unit（/etc/systemd/system 等，已复制到 m110_services/units/）')
            for p in units:
                rep.add(L.ls_line(p))
                text = L.try_read(p, max_bytes=max_b)
                if text is None:
                    rep.add('    [NOPERM] 无法读取')
                    continue
                files.copy(p, name='units' + p, max_bytes=max_b, redact_mode='cmdline')
                user = None
                for line in text.splitlines():
                    m = re.match(r'^\s*User\s*=\s*(\S+)', line)
                    if m:
                        user = m.group(1)
                for line in text.splitlines():
                    m = EXEC_RE.match(line)
                    if m:
                        add_exec(p, m.group(1), m.group(2), user)
            if not units:
                rep.add('(无)')

        with rep.guard('用户级 unit'):
            rep.h('用户级 systemd unit 与 linger')
            for user, uid, home in L.home_dirs():
                for p in sorted(glob.glob(os.path.join(home, '.config', 'systemd', 'user', '*'))):
                    if os.path.isfile(p):
                        files.copy(p, name='user-units' + p, max_bytes=max_b, redact_mode='cmdline')
                        rep.add(L.ls_line(p))
                        for line in (L.try_read(p) or '').splitlines():
                            m = EXEC_RE.match(line)
                            if m:
                                add_exec(p, m.group(1), m.group(2), user)
            try:
                linger = sorted(os.listdir('/var/lib/systemd/linger'))
            except OSError:
                linger = []
            rep.kv('启用 linger 的用户', ', '.join(linger) or '无')

    with rep.guard('rc.local'):
        for p in ('/etc/rc.local', '/etc/rc.d/rc.local'):
            if os.path.isfile(p):
                rep.h(p)
                rep.add(L.ls_line(p))
                files.copy(p, name=p.lstrip('/'), redact_mode='cmdline')
                for line in L.strip_comments(L.try_read(p) or '').splitlines():
                    if line.strip() and line.strip() != 'exit 0':
                        add_exec(p, 'rc.local', line.strip(), 'root')
                rep.block(L.redact(L.strip_comments(L.try_read(p) or ''), 'cmdline') or '(空)', max_lines=60)

    with rep.guard('SysV'):
        if os.path.isdir('/etc/init.d'):
            names = sorted(os.listdir('/etc/init.d'))
            paths = [os.path.join('/etc/init.d', n) for n in names]
            owners = L.package_owners(paths)
            rows = [(n, owners.get(p) or ('[不属于软件包]' if owners else '?')) for n, p in zip(names, paths)]
            files.add_tsv('init.d.tsv', ['script', 'package'], rows)
            rep.h('SysV init 脚本（/etc/init.d，{} 个；脚本本身在 m140 的 /etc 归档中）'.format(len(names)))
            rep.kv('不属于软件包的脚本', ', '.join(n for n, o in rows if o == '[不属于软件包]') or '无')
        if L.which('rc-status') and not L.is_systemd():
            rep.cmd('OpenRC 服务', ['rc-status', '--all'], timeout=20, max_lines=100)

    with rep.guard('supervisor'):
        confs = L.existing(['/etc/supervisor/supervisord.conf', '/etc/supervisor/conf.d/*', '/etc/supervisord.conf',
                            '/etc/supervisord.d/*'])
        if confs:
            rep.h('supervisor 配置')
            for p in confs:
                files.copy(p, name=p.lstrip('/'), redact_mode='cmdline')
                rep.add(L.ls_line(p))
                prog, user = None, None
                for line in (L.try_read(p) or '').splitlines():
                    s = line.strip()
                    if s.startswith('[program:'):
                        prog, user = s, None
                    elif prog and re.match(r'^user\s*=', s):
                        user = s.split('=', 1)[1].strip()
                    elif prog and re.match(r'^command\s*=', s):
                        add_exec('{} {}'.format(p, prog), 'supervisor', s.split('=', 1)[1].strip(), user)

    with rep.guard('pm2'):
        for user, uid, home in L.home_dirs():
            dump = os.path.join(home, '.pm2', 'dump.pm2')
            if os.path.exists(dump):
                rep.add('{} 使用 pm2（{}，含环境变量，不复制）'.format(user, dump))

    files.add_json('autostart.json', autostart)
    rep.add('')
    rep.add('自动执行的命令及其引用的脚本（权限、属主）见 m110_services/autostart.json；文本脚本已复制到 m110_services/scripts/')
    files.report_skips(rep)
    return rep.text(), files.result()
