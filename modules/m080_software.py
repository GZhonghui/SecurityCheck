# -*- coding: utf-8 -*-
"""常见服务端软件的版本探测、管理面板识别、手工安装（不受包管理器管理）的软件。

只对下面白名单中的程序执行已知安全的版本参数（-v / --version 等，只打印版本后退出）；
其他程序只记录路径与修改时间，不执行。
"""

import glob
import os
import re
import stat
import zipfile

from . import _lib as L

TITLE = '服务软件版本、管理面板与手工安装软件'
# 只采集：程序自报的版本、按路径识别的面板、/usr/local 与 /opt 等目录的内容清单；不做判断。

# (显示名, [候选程序或 glob], 参数)
PROBES = [
    ('nginx', ['nginx', '/usr/local/nginx/sbin/nginx', '/www/server/nginx/sbin/nginx', '/usr/local/openresty/nginx/sbin/nginx'], ['-v']),
    ('openresty', ['openresty'], ['-v']),
    ('apache httpd', ['apache2', 'httpd', '/usr/local/apache2/bin/httpd', '/www/server/apache/bin/httpd'], ['-v']),
    ('caddy', ['caddy'], ['version']),
    ('haproxy', ['haproxy'], ['-v']),
    ('traefik', ['traefik'], ['version']),
    ('envoy', ['envoy'], ['--version']),
    ('openssl', ['openssl'], ['version']),
    ('mysqld', ['mysqld', 'mariadbd', '/usr/sbin/mysqld', '/usr/libexec/mysqld', '/www/server/mysql/bin/mysqld'], ['--version']),
    ('mysql 客户端', ['mysql', 'mariadb'], ['--version']),
    ('postgres', ['postgres', '/usr/lib/postgresql/*/bin/postgres', '/usr/pgsql-*/bin/postgres'], ['--version']),
    ('redis-server', ['redis-server', '/www/server/redis/src/redis-server'], ['--version']),
    ('valkey-server', ['valkey-server'], ['--version']),
    ('mongod', ['mongod'], ['--version']),
    ('memcached', ['memcached'], ['-V']),
    ('containerd', ['containerd'], ['--version']),
    ('runc', ['runc'], ['--version']),
    ('kubelet', ['kubelet'], ['--version']),
    ('kubectl', ['kubectl'], ['version', '--client']),
    ('k3s', ['k3s'], ['--version']),
    ('helm', ['helm'], ['version', '--short']),
    ('git', ['git'], ['--version']),
    ('curl', ['curl'], ['--version']),
    ('wget', ['wget'], ['--version']),
    ('bash', ['bash'], ['--version']),
    ('vsftpd', ['vsftpd'], ['-v']),
    ('proftpd', ['proftpd'], ['-v']),
    ('postfix', ['postconf'], ['-d', 'mail_version']),
    ('dovecot', ['dovecot'], ['--version']),
    ('bind named', ['named'], ['-v']),
    ('dnsmasq', ['dnsmasq'], ['--version']),
    ('unbound', ['unbound'], ['-V']),
    ('samba smbd', ['smbd'], ['--version']),
    ('squid', ['squid'], ['-v']),
    ('openvpn', ['openvpn'], ['--version']),
    ('wireguard-tools', ['wg'], ['--version']),
    ('xrdp', ['xrdp'], ['--version']),
    ('frps', ['frps'], ['--version']),
    ('frpc', ['frpc'], ['--version']),
    ('xray', ['xray'], ['version']),
    ('v2ray', ['v2ray'], ['version']),
    ('sing-box', ['sing-box'], ['version']),
    ('cloudflared', ['cloudflared'], ['--version']),
    ('tailscale', ['tailscale'], ['version']),
    ('zerotier-one', ['zerotier-one'], ['-v']),
    ('php-fpm', ['php-fpm', '/usr/sbin/php-fpm*', '/usr/local/php/sbin/php-fpm', '/www/server/php/*/sbin/php-fpm'], ['-n', '-v']),
    ('grafana', ['grafana-server', 'grafana'], ['-v']),
    ('prometheus', ['prometheus'], ['--version']),
    ('node_exporter', ['node_exporter'], ['--version']),
    ('minio', ['minio'], ['--version']),
    ('etcd', ['etcd'], ['--version']),
    ('consul', ['consul'], ['version']),
    ('vault', ['vault'], ['version']),
    ('nomad', ['nomad'], ['version']),
    ('rsync', ['rsync'], ['--version']),
    ('sudo（不执行，仅记录路径）', [], []),
]

PANELS = [
    ('宝塔面板 (BT)', ['/www/server/panel']), ('aaPanel', ['/www/server/panel/BTPanel']),
    ('1Panel', ['/opt/1panel', '/usr/local/bin/1panel']), ('Webmin', ['/etc/webmin', '/usr/share/webmin']),
    ('Cockpit', ['/etc/cockpit', '/usr/libexec/cockpit-ws']), ('cPanel', ['/usr/local/cpanel']),
    ('Plesk', ['/usr/local/psa']), ('ISPConfig', ['/usr/local/ispconfig']), ('Virtualmin', ['/etc/virtualmin']),
    ('CyberPanel', ['/usr/local/CyberCP']), ('AMH', ['/home/amh', '/usr/local/amh']),
    ('小皮面板 (XP)', ['/xp/panel', '/usr/local/phpstudy']), ('Portainer（容器）', []),
    ('phpMyAdmin', ['/usr/share/phpmyadmin', '/var/www/html/phpmyadmin', '/www/server/phpmyadmin']),
    ('Adminer', ['/usr/share/adminer']),
]

STD_USR_LOCAL = {'bin', 'sbin', 'etc', 'games', 'include', 'lib', 'lib64', 'libexec', 'man', 'share', 'src'}


def _resolve(cands):
    out = []
    for c in cands:
        if '*' in c:
            out += sorted(glob.glob(c))
        elif os.sep in c:
            if L.which(c):
                out.append(c)
        else:
            # PATH 中所有同名程序都列出（例如系统 openssl 与 conda 自带的 openssl）
            for d in L.SEARCH_PATH.split(os.pathsep):
                p = os.path.join(d, c)
                if os.path.isfile(p) and os.access(p, os.X_OK):
                    out.append(p)
    uniq = []
    for p in out:
        r = os.path.realpath(p)
        if os.path.isfile(r) and os.access(r, os.X_OK) and r not in [os.path.realpath(u) for u in uniq]:
            uniq.append(p)
    return uniq


def _jar_entry(path, entry, max_bytes=64 * L.KB):
    try:
        with zipfile.ZipFile(path) as z:
            with z.open(entry) as f:
                return f.read(max_bytes).decode('utf-8', 'replace')
    except Exception:
        return None


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    found_rows = []

    with rep.guard('服务软件版本'):
        rep.h('服务端软件版本（直接询问程序本身，可发现源码编译/手工安装的版本）')
        for name, cands, args in PROBES:
            if not args:
                p = L.which('sudo')
                if p:
                    found_rows.append((name.split('（')[0], p, '版本见 m060_packages'))
                continue
            for path in _resolve(cands)[:4]:
                r = L.run([path] + args, timeout=10, merge_stderr=True)
                lines = [l.strip() for l in r.out.splitlines() if l.strip()]
                if r.timed_out:
                    ver = '[ERROR] 超时'
                elif lines:
                    ver = lines[0]
                    if name in ('openssl', 'kubectl', 'containerd', 'runc', 'xray', 'v2ray', 'sing-box', 'node_exporter',
                                'prometheus', 'helm', 'mongod') and len(lines) > 1:
                        ver = ' | '.join(lines[:2])
                else:
                    ver = r.status()
                found_rows.append((name, path, ver[:160]))
        rep.table(['软件', '路径', '版本输出'], found_rows, max_rows=150)
        files.add_tsv('software_versions.tsv', ['name', 'path', 'version'], found_rows)

    with rep.guard('Java 应用'):
        rows = []
        for cat in sorted(set(glob.glob('/opt/*tomcat*/lib/catalina.jar') + glob.glob('/usr/share/tomcat*/lib/catalina.jar') +
                              glob.glob('/usr/local/*tomcat*/lib/catalina.jar') + glob.glob('/opt/*/tomcat*/lib/catalina.jar') +
                              glob.glob('/www/server/tomcat*/lib/catalina.jar'))):
            text = _jar_entry(cat, 'org/apache/catalina/util/ServerInfo.properties') or ''
            m = re.search(r'server\.info=(.+)', text)
            rows.append(('Tomcat', cat, m.group(1).strip() if m else '?'))
        for war in L.existing(['/usr/share/java/jenkins.war', '/usr/share/jenkins/jenkins.war', '/usr/lib/jenkins/jenkins.war',
                               '/opt/jenkins/jenkins.war']):
            text = _jar_entry(war, 'META-INF/MANIFEST.MF') or ''
            m = re.search(r'Jenkins-Version:\s*(\S+)', text)
            rows.append(('Jenkins', war, m.group(1) if m else '?'))
        for jar in L.existing(['/usr/share/elasticsearch/lib/elasticsearch-[0-9]*.jar', '/opt/elasticsearch*/lib/elasticsearch-[0-9]*.jar']):
            rows.append(('Elasticsearch', jar, os.path.basename(jar)[len('elasticsearch-'):-4]))
        for jar in L.existing(['/opt/*/lib/log4j-core-*.jar', '/opt/*/*/lib/log4j-core-*.jar', '/usr/share/java/log4j-core*.jar',
                               '/opt/*/libs/log4j-core-*.jar']):
            rows.append(('log4j-core', jar, os.path.basename(jar)))
        gl = L.try_read('/opt/gitlab/version-manifest.txt', max_bytes=4 * L.KB)
        if gl:
            rows.append(('GitLab', '/opt/gitlab', gl.splitlines()[0].strip()))
        wm = L.try_read('/etc/webmin/version') or L.try_read('/usr/share/webmin/version')
        if wm:
            rows.append(('Webmin', '/etc/webmin', wm.strip()))
        if rows:
            rep.h('Java 应用与其他可从文件识别版本的软件')
            rep.table(['软件', '位置', '版本'], rows)
            files.add_tsv('app_versions.tsv', ['name', 'path', 'version'], rows)

    with rep.guard('管理面板'):
        rows = []
        for name, paths in PANELS:
            hit = [p for p in paths if os.path.exists(p)]
            if hit:
                rows.append((name, ', '.join(hit)))
        rep.h('Web 管理面板 / 数据库管理工具（按安装位置识别）')
        rep.table(['面板', '位置'], rows)
        files.add_json('panels.json', [{'name': n, 'paths': w.split(', ')} for n, w in rows])

    with rep.guard('手工安装软件'):
        rep.h('手工安装的软件（不受包管理器管理，不会随系统更新自动修补）')
        for d in ('/usr/local/bin', '/usr/local/sbin'):
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            rep.add('{}（{} 项）:'.format(d, len(names)))
            rep.block('\n'.join(L.ls_line(os.path.join(d, n)) for n in names), max_lines=150)
        try:
            extra = sorted(n for n in os.listdir('/usr/local') if n not in STD_USR_LOCAL)
            if extra:
                rep.add('/usr/local 下的非标准目录:')
                rep.block('\n'.join(L.ls_line(os.path.join('/usr/local', n)) for n in extra), max_lines=60)
        except OSError:
            pass
        for base in ('/opt', '/srv', '/www/server', '/app', '/data'):
            if not os.path.isdir(base):
                continue
            lines = []
            try:
                for n in sorted(os.listdir(base)):
                    p = os.path.join(base, n)
                    lines.append(L.ls_line(p))
                    if os.path.isdir(p) and not os.path.islink(p):
                        try:
                            subs = sorted(os.listdir(p))[:15]
                            lines += ['    ' + L.ls_line(os.path.join(p, s)) for s in subs]
                        except OSError:
                            pass
            except OSError as e:
                lines.append(L.oserror_tag(e))
            rep.add('{}:'.format(base))
            rep.block('\n'.join(lines), max_lines=200)

    with rep.guard('家目录中的可执行程序'):
        rows = []
        for user, uid, home in L.home_dirs():
            for sub in ('bin', '.local/bin', 'go/bin', '.cargo/bin'):
                d = os.path.join(home, sub)
                try:
                    names = sorted(os.listdir(d))
                except OSError:
                    continue
                for n in names[:80]:
                    p = os.path.join(d, n)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode) and st.st_mode & 0o111:
                        rows.append((user, p, L.fmt_time(st.st_mtime)))
        if rows:
            rep.h('用户家目录中的可执行程序（~/bin、~/.local/bin 等）')
            rep.table(['用户', '路径', '修改时间'], rows, max_rows=150)

    return rep.text(), files.result()
