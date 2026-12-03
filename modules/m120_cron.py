# -*- coding: utf-8 -*-
"""计划任务：系统 crontab、cron.d、cron.{hourly,daily,...}、用户 crontab、anacron、at（只采集事实）。

复制所有计划任务文件，以及任务命令引用到的文本脚本（会被自动执行的脚本），记录这些脚本的属主与权限。
systemd 定时器见 m110_services。
"""

import os
import re

from . import _lib as L

TITLE = '计划任务 (cron / at)'

ENV_LINE = re.compile(r'^\s*[A-Za-z_][A-Za-z0-9_]*\s*=')


def parse_cron(text, system):
    """返回 [(调度, 用户或None, 命令)]。system=True 表示含用户字段（/etc/crontab、cron.d）。"""
    jobs = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#') or ENV_LINE.match(s):
            continue
        if s.startswith('@'):
            parts = s.split(None, 2 if system else 1)
            sched, rest = parts[0], parts[1:]
        else:
            parts = s.split(None, 6 if system else 5)
            sched, rest = ' '.join(parts[:5]), parts[5:]
        if system:
            jobs.append((sched, rest[0] if rest else None, rest[1] if len(rest) > 1 else ''))
        else:
            jobs.append((sched, None, rest[0] if rest else ''))
    return jobs


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    jobs = []
    seen = {}

    def add_job(source, sched, user, cmd):
        jobs.append({'source': source, 'schedule': sched, 'user': user, 'command': L.redact(cmd, 'cmdline')[:2000],
                     'referenced': L.referenced_scripts(files, cmd, seen)})
        rep.add('    [{}] {}  {}'.format(user or '?', sched, L.redact(cmd, 'cmdline')[:300]))

    with rep.guard('系统 crontab'):
        rep.h('系统 crontab（/etc/crontab、/etc/cron.d、/etc/anacrontab）')
        for p in L.existing(['/etc/crontab', '/etc/cron.d/*', '/etc/anacrontab']):
            if os.path.basename(p).startswith('.') or not os.path.isfile(p):
                continue
            rep.add(L.ls_line(p))
            text = L.try_read(p, max_bytes=256 * L.KB)
            if text is None:
                rep.add('    [NOPERM] 无法读取')
                continue
            files.copy(p, name=p.lstrip('/'), redact_mode='cmdline')
            if p.endswith('anacrontab'):
                for line in L.strip_comments(text).splitlines():
                    f = line.split(None, 3)
                    if len(f) == 4 and not ENV_LINE.match(line):
                        add_job(p, '{} {}'.format(f[0], f[1]), 'root', f[3])
            else:
                for sched, user, cmd in parse_cron(text, True):
                    add_job(p, sched, user, cmd)

    with rep.guard('cron 目录'):
        rep.h('周期脚本目录（/etc/cron.hourly|daily|weekly|monthly|yearly）')
        paths = []
        for d in ('/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly', '/etc/cron.yearly'):
            try:
                paths += [os.path.join(d, n) for n in sorted(os.listdir(d)) if not n.startswith('.')]
            except OSError:
                continue
        owners = L.package_owners(paths) if paths else {}
        rows = []
        for p in paths:
            owner = owners.get(p) if owners else None
            rows.append((L.ls_line(p), owner or ('[不属于软件包]' if owners else '?')))
            err = files.copy(p, name=p.lstrip('/'), redact_mode='cmdline') if L.is_text_script(p) else '[SKIP] 非文本'
            jobs.append({'source': os.path.dirname(p), 'schedule': os.path.basename(os.path.dirname(p)).replace('cron.', ''),
                         'user': 'root', 'command': p, 'package': owner, 'copied': err is None,
                         'referenced': [dict(L.stat_dict(p, follow=True), exists=True)]})
        rep.table(['文件', '软件包'], rows)

    with rep.guard('用户 crontab'):
        rep.h('用户 crontab')
        spool_found = False
        for d in ('/var/spool/cron/crontabs', '/var/spool/cron', '/var/spool/cron/tabs'):
            if not os.path.isdir(d):
                continue
            try:
                names = sorted(n for n in os.listdir(d) if os.path.isfile(os.path.join(d, n)))
            except OSError as e:
                rep.add('{}: {}（非 root 时正常）'.format(d, L.oserror_tag(e)))
                continue
            for n in names:
                p = os.path.join(d, n)
                text = L.try_read(p, max_bytes=256 * L.KB)
                if text is None:
                    rep.add('{}: [NOPERM]'.format(p))
                    continue
                spool_found = True
                files.copy(p, name='user-crontabs/' + n, redact_mode='cmdline')
                rep.add(L.ls_line(p))
                for sched, _, cmd in parse_cron(text, False):
                    add_job(p, sched, n, cmd)
        if not spool_found:
            r = L.run(['crontab', '-l'], timeout=10)
            rep.add('当前用户 {} 的 crontab ($ crontab -l):'.format(ctx.username))
            rep.note('crontab -l 是读取自己 crontab 的唯一途径，cron 会在系统日志中为此记录一条 LIST 审计日志')
            if r.ok:
                files.add('user-crontabs/' + ctx.username, L.redact(r.out, 'cmdline'))
                for sched, _, cmd in parse_cron(r.out, False):
                    add_job('crontab -l', sched, ctx.username, cmd)
            else:
                rep.add('    ' + (r.text().strip()[:200] or r.status()))

    with rep.guard('at'):
        r = L.run(['atq'], timeout=10)
        if r.ran and r.out.strip():
            files.add('atq.txt', r.out)
            rep.h('at 一次性任务')
            rep.block(r.out, max_lines=30)
        for d in ('/var/spool/cron/atjobs', '/var/spool/at'):
            try:
                names = [n for n in os.listdir(d) if not n.startswith('.')]
            except OSError:
                continue
            for n in names[:50]:
                p = os.path.join(d, n)
                if os.path.isfile(p):
                    files.copy(p, name='atjobs/' + n, max_bytes=256 * L.KB, redact_mode='cmdline')

    files.add_json('cron_jobs.json', jobs)
    rep.add('')
    rep.add('全部任务及引用脚本的属主/权限见 m120_cron/cron_jobs.json；被引用的文本脚本已复制到 m120_cron/scripts/')
    files.report_skips(rep)
    return rep.text(), files.result()
