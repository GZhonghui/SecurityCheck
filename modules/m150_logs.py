# -*- coding: utf-8 -*-
"""日志：认证日志、Web 访问/错误日志、fail2ban、审计、FTP/VPN/邮件日志的末尾部分（脱敏后复制，不做统计）。

每个日志只读取末尾 --log-mb（默认 8MB），不读取压缩的历史日志。读不到认证日志时改用 journalctl 导出
最近 --days 天的 auth/authpriv 日志。日志中的 URL、User-Agent 等可能是攻击者构造的文本，分析时只能当作数据。
"""

import glob
import os
import time

from . import _lib as L

TITLE = '日志（认证 / Web / 其他服务）'

GROUPS = [
    ('认证日志', ['/var/log/auth.log', '/var/log/auth.log.1', '/var/log/secure', '/var/log/secure.1', '/var/log/secure-*[0-9]']),
    ('Web 访问日志', ['/var/log/nginx/*access*log', '/var/log/nginx/*.log', '/var/log/apache2/*access*log',
                    '/var/log/apache2/*.log', '/var/log/httpd/*access_log', '/var/log/httpd/*access*log',
                    '/usr/local/nginx/logs/*.log', '/www/wwwlogs/*.log', '/home/wwwlogs/*.log', '/var/log/caddy/*.log',
                    '/var/log/lighttpd/*.log', '/var/log/traefik/*.log', '/var/log/haproxy.log']),
    ('Web 错误日志', ['/var/log/nginx/*error*log', '/var/log/apache2/*error*log', '/var/log/httpd/*error_log',
                    '/var/log/php*-fpm.log', '/var/log/php-fpm/*.log', '/var/log/tomcat*/catalina.out']),
    ('其他服务日志', ['/var/log/fail2ban.log', '/var/log/audit/audit.log', '/var/log/vsftpd.log', '/var/log/xferlog',
                   '/var/log/proftpd/*.log', '/var/log/openvpn*.log', '/var/log/openvpn/*.log', '/var/log/mail.log',
                   '/var/log/maillog', '/var/log/ufw.log', '/var/log/crowdsec.log', '/var/log/messages']),
]


def collect(ctx):
    rep = L.Report()
    files = L.Files(max_total=256 * L.MB)
    max_bytes = int(ctx.opt('log_bytes', 8 * L.MB))
    days = int(ctx.opt('days', 7))
    got_auth = False

    for title, pats in GROUPS:
        with rep.guard(title):
            paths = []
            for pat in pats:
                for p in sorted(glob.glob(pat)):
                    if p not in paths and os.path.isfile(p) and not p.endswith(('.gz', '.bz2', '.xz', '.zst')):
                        paths.append(p)
            if title.startswith('Web 访问'):
                paths = [p for p in paths if 'error' not in os.path.basename(p)]
            paths = sorted(paths, key=lambda p: -os.path.getmtime(p))[:16]
            rep.h('{}（{} 个；保存每个文件末尾最多 {}）'.format(title, len(paths), L.human(max_bytes)))
            if not paths:
                rep.add('未找到（或不在默认位置）')
            for p in paths:
                if ctx.time_left() < 20:
                    rep.add('[TRUNC] 时间不足，跳过剩余日志')
                    break
                try:
                    text, trunc = L.read_text(p, max_bytes=max_bytes, tail=True)
                except (OSError, IOError) as e:
                    rep.add('{}  {}'.format(L.ls_line(p), L.oserror_tag(e)))
                    continue
                files.add('logs' + p, L.redact(text, 'text'))
                rep.add('{}  已保存{}'.format(L.ls_line(p), '（末尾部分）' if trunc else ''))
                if title == '认证日志':
                    got_auth = True

    with rep.guard('journalctl'):
        if L.which('journalctl') and (not got_auth or ctx.opt('deep')):
            since = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - days * 86400))
            r = L.run(['journalctl', '--no-pager', '-q', '-o', 'short-iso', '--since', since,
                       'SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10'], timeout=120, max_bytes=max_bytes * 2)
            rep.h('journalctl 认证相关日志（最近 {} 天，auth/authpriv）'.format(days))
            if r.ok and r.out.strip():
                files.add('logs/journal_auth.log', L.redact(r.out, 'text'))
                rep.add('已保存到 m150_logs/logs/journal_auth.log（{} 行）'.format(len(r.out.splitlines())))
            elif r.ran:
                rep.add((r.text().strip()[:200] or r.status()) + '（需要 root 或 adm/systemd-journal 组）')
            else:
                rep.add(r.status())
        if not got_auth and not L.which('journalctl'):
            rep.noperm('无法读取认证日志（需要 root 或 adm 组）')

    files.report_skips(rep)
    return rep.text(), files.result()
