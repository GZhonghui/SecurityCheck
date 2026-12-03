# -*- coding: utf-8 -*-
"""Web 服务：nginx / Apache / Caddy / Traefik / HAProxy / PHP / Tomcat 的配置文件，TLS 证书信息，
站点根目录的文件元数据清单，以及 CMS/插件的版本声明文件与依赖锁文件（只采集，不判断）。

- 配置文件（含 include 展开的全部文件）脱敏后复制；
- 证书只读取公开部分（openssl x509），私钥只记录权限；
- 站点目录只记录元数据；为识别 CMS 与插件版本，复制少量版本声明文件的开头部分（不解析）。
"""

import glob
import os
import re
import stat

from . import _lib as L

TITLE = 'Web 服务配置、证书与站点目录'

NGINX_MAINS = ['/etc/nginx/nginx.conf', '/usr/local/nginx/conf/nginx.conf', '/usr/local/openresty/nginx/conf/nginx.conf',
               '/www/server/nginx/conf/nginx.conf', '/etc/openresty/nginx.conf', '/opt/nginx/conf/nginx.conf',
               '/usr/local/etc/nginx/nginx.conf']
APACHE_MAINS = ['/etc/apache2/apache2.conf', '/etc/httpd/conf/httpd.conf', '/usr/local/apache2/conf/httpd.conf',
                '/www/server/apache/conf/httpd.conf', '/usr/local/etc/apache24/httpd.conf']
DEFAULT_ROOTS = ['/var/www', '/usr/share/nginx/html', '/srv/www', '/srv/http', '/www/wwwroot', '/home/wwwroot',
                 '/usr/local/nginx/html', '/var/lib/tomcat*/webapps', '/opt/tomcat*/webapps']
SKIP_DIRS = {'node_modules', 'vendor', '.cache', '__pycache__', '.venv', 'venv', '.git', '.svn', '.hg'}
LOCKFILES = {'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock', 'Pipfile.lock',
             'poetry.lock', 'uv.lock', 'Cargo.lock', 'Gemfile.lock', 'go.mod', 'go.sum'}
# CMS/框架/插件的版本声明文件（相对站点目录；* 表示一层任意目录）
VERSION_FILES = [
    'wp-includes/version.php', 'core/lib/Drupal.php', 'administrator/manifests/files/joomla.xml', 'libraries/src/Version.php',
    'libraries/classes/Version.php', 'libraries/defines.inc.php', 'thinkphp/base.php', 'ThinkPHP/ThinkPHP.php',
    'vendor/topthink/framework/src/think/App.php', 'vendor/laravel/framework/src/Illuminate/Foundation/Application.php',
    'version.php', 'var/Typecho/Common.php', 'source/discuz_version.php', 'data/admin/ver.txt',
    'program/include/iniset.php', 'includes/Defines.php', 'vendor/magento/magento2-base/composer.json', 'RELEASE-DATE-*',
    'composer.json', 'package.json',
]


def _strip_hash_comment(line):
    out, q = [], None
    for ch in line:
        if q:
            if ch == q:
                q = None
        elif ch in '"\'':
            q = ch
        elif ch == '#':
            break
        out.append(ch)
    return ''.join(out)


def _expand_include(pattern, base):
    pattern = pattern.strip().strip('"\'')
    if not os.path.isabs(pattern):
        pattern = os.path.join(base, pattern)
    hits = []
    for p in sorted(glob.glob(pattern)):
        if os.path.isdir(p):
            try:
                hits += sorted(os.path.join(p, f) for f in os.listdir(p) if os.path.isfile(os.path.join(p, f)))
            except OSError:
                pass
        elif os.path.isfile(p):
            hits.append(p)
    return hits


def conf_tree(main, kind):
    """递归展开 include，返回 ([(path, text)], [无法读取的文件])。"""
    base = os.path.dirname(main)
    if kind == 'apache':
        m = re.search(r'(?m)^\s*ServerRoot\s+"?([^"\s]+)', L.try_read(main) or '')
        if m:
            base = m.group(1)
        elif main.endswith('conf/httpd.conf'):
            base = os.path.dirname(os.path.dirname(main))
    out, errs, queue, seen = [], [], [main], set()
    while queue and len(out) < 500:
        p = queue.pop(0)
        rp = os.path.realpath(p)
        if rp in seen:
            continue
        seen.add(rp)
        try:
            text, _ = L.read_text(p, max_bytes=2 * L.MB)
        except (OSError, IOError) as e:
            errs.append({'path': p, 'reason': L.oserror_tag(e)})
            continue
        out.append((p, text))
        for line in text.splitlines():
            line = _strip_hash_comment(line)
            if kind == 'nginx':  # 一行里可能有多条指令，按 ; 切分
                for st in re.findall(r'[^;{}]*;', line):
                    m = re.match(r'^include\s+([^;]+);', st.strip())
                    if m:
                        queue += _expand_include(m.group(1), base)
            else:
                m = re.match(r'^(?:Include|IncludeOptional)\s+(.+)$', line.strip(), re.I)
                if m:
                    queue += _expand_include(m.group(1), base)
    return out, errs


def cert_info(path):
    r = L.run(['openssl', 'x509', '-noout', '-subject', '-issuer', '-startdate', '-enddate', '-in', path], timeout=10)
    if not r.ok:
        return {'path': path, 'error': (r.text().strip()[:200] or r.status())}
    info = {'path': path}
    for line in r.out.splitlines():
        k, _, v = line.partition('=')
        info[k.strip()] = v.strip()
    r2 = L.run(['openssl', 'x509', '-noout', '-ext', 'subjectAltName', '-in', path], timeout=10)
    if r2.ok:
        info['san'] = ' '.join(l.strip() for l in r2.out.splitlines()[1:])[:500]
    return info


def collect(ctx):
    rep = L.Report()
    files = L.Files(max_total=96 * L.MB)
    max_b = int(ctx.opt('max_file_bytes', 1 * L.MB))
    facts = {'servers': {}, 'unreadable': [], 'roots_from_config': [], 'certs': [], 'keys': [], 'web_roots': []}
    roots, cert_paths, key_paths = [], [], []

    def save_tree(kind, main):
        confs, errs = conf_tree(main, kind)
        facts['servers'].setdefault(kind, []).append({'main': main, 'files': [p for p, _ in confs]})
        facts['unreadable'] += errs
        rep.h('{} 配置（{}，{} 个文件，已复制到 m130_web/{}/...）'.format(kind, main, len(confs), kind))
        for p, _ in confs:
            files.copy(p, name=kind + p, max_bytes=max_b)
        for e in errs:
            rep.add('{}: {}'.format(e['path'], e['reason']))
        return confs

    with rep.guard('nginx'):
        for main in [m for m in NGINX_MAINS if os.path.exists(m)]:
            for p, text in save_tree('nginx', main):
                for s in (st.strip() for raw in text.splitlines() for st in re.findall(r'[^;{}]*;', _strip_hash_comment(raw))):
                    for key, bucket in (('root', roots), ('alias', roots), ('ssl_certificate', cert_paths),
                                        ('ssl_certificate_key', key_paths)):
                        m = re.match(r'^' + key + r'\s+([^;]+);', s)
                        if m:
                            bucket.append(m.group(1).strip().strip('"\''))
            binary = L.which('nginx') or next((c for c in ('/usr/local/nginx/sbin/nginx', '/www/server/nginx/sbin/nginx') if os.path.exists(c)), None)
            if binary:
                r = L.run([binary, '-V'], timeout=10, merge_stderr=True)
                if r.ran and r.out.strip():
                    files.add('nginx-V.txt', r.out)
                    rep.add('nginx -V 已保存到 m130_web/nginx-V.txt')

    with rep.guard('apache'):
        for main in [m for m in APACHE_MAINS if os.path.exists(m)]:
            for p, text in save_tree('apache', main):
                for raw in text.splitlines():
                    s = raw.strip()
                    m = re.match(r'^(?:DocumentRoot|Alias\s+\S+)\s+"?([^"\s]+)', s, re.I)
                    if m:
                        roots.append(m.group(1))
                    m = re.match(r'^SSLCertificateFile\s+"?([^"\s]+)', s, re.I)
                    if m:
                        cert_paths.append(m.group(1))
                    m = re.match(r'^SSLCertificateKeyFile\s+"?([^"\s]+)', s, re.I)
                    if m:
                        key_paths.append(m.group(1))
            mods = sorted(os.path.basename(p)[:-5] for p in glob.glob('/etc/apache2/mods-enabled/*.load'))
            if mods:
                facts['apache_mods_enabled'] = mods
                rep.kv('已启用模块', ', '.join(mods))

    with rep.guard('其他 Web 服务器/反向代理'):
        for kind, pats in (('caddy', ['/etc/caddy/Caddyfile', '/etc/caddy/*.caddy', '/etc/caddy/conf.d/*', '/etc/caddy/sites/*']),
                           ('traefik', ['/etc/traefik/*.y*ml', '/etc/traefik/*.toml', '/etc/traefik/dynamic/*', '/etc/traefik/conf.d/*']),
                           ('haproxy', ['/etc/haproxy/haproxy.cfg', '/etc/haproxy/conf.d/*']),
                           ('lighttpd', ['/etc/lighttpd/lighttpd.conf', '/etc/lighttpd/conf-enabled/*'])):
            found = [p for p in L.existing(pats) if os.path.isfile(p)]
            if not found:
                continue
            facts['servers'].setdefault(kind, []).append({'main': found[0], 'files': found})
            rep.h('{} 配置（已复制到 m130_web/{}/...）'.format(kind, kind))
            for p in found:
                text = L.try_read(p, max_bytes=max_b) or ''
                if kind == 'haproxy':
                    text = re.sub(r'(?im)^(\s*stats\s+auth\s+\S+?:)\S+', r'\1' + L.REDACTED, text)
                    cert_paths += re.findall(r'\bcrt\s+(\S+)', text)
                if kind == 'caddy':
                    roots += re.findall(r'^\s*root\s+(?:\*\s+)?(\S+)', text, re.M)
                files.add(kind + p, L.redact(text, 'config'))
                rep.add(L.ls_line(p))

    with rep.guard('PHP'):
        inis = [p for p in L.existing(['/etc/php/*/*/php.ini', '/etc/php.ini', '/usr/local/php/etc/php.ini', '/usr/local/etc/php/php.ini',
                                       '/www/server/php/*/etc/php.ini', '/etc/php*/php.ini', '/opt/remi/php*/root/etc/php.ini',
                                       '/etc/php/*/*/conf.d/*.ini', '/etc/php.d/*.ini'])]
        pools = L.existing(['/etc/php/*/fpm/pool.d/*.conf', '/etc/php/*/fpm/php-fpm.conf', '/etc/php-fpm.d/*.conf',
                            '/etc/php-fpm.conf', '/usr/local/php/etc/php-fpm.conf', '/usr/local/php/etc/php-fpm.d/*.conf',
                            '/usr/local/etc/php-fpm.d/*.conf', '/www/server/php/*/etc/php-fpm.conf'])
        if inis or pools:
            rep.h('PHP 配置（php.ini 去注释后复制；FPM 进程池原样脱敏复制）')
            for p in inis:
                files.copy(p, name='php' + p, max_bytes=max_b, comments=False)
            for p in pools:
                files.copy(p, name='php' + p, max_bytes=max_b)
            facts['php_ini'] = inis
            facts['php_fpm'] = pools
            rep.add('php.ini {} 个，FPM 配置 {} 个'.format(len(inis), len(pools)))

    with rep.guard('Tomcat'):
        dirs = sorted(set(glob.glob('/opt/*tomcat*/conf') + glob.glob('/etc/tomcat*') + glob.glob('/usr/share/tomcat*/conf') +
                          glob.glob('/usr/local/*tomcat*/conf') + glob.glob('/opt/*/tomcat*/conf') + glob.glob('/www/server/tomcat*/conf')))
        for d in [d for d in dirs if os.path.isdir(d)]:
            rep.h('Tomcat 配置: ' + d)
            facts['servers'].setdefault('tomcat', []).append({'main': d, 'files': []})
            for fn in ('server.xml', 'tomcat-users.xml', 'context.xml', 'web.xml', 'catalina.properties'):
                p = os.path.join(d, fn)
                if os.path.exists(p):
                    err = files.copy(p, name='tomcat' + p, max_bytes=max_b, allow_secret=True)
                    facts['servers']['tomcat'][-1]['files'].append(p)
                    rep.add('{}  {}'.format(L.ls_line(p), err or '已保存'))
            for p in L.existing([os.path.join(os.path.dirname(d), 'webapps', '*')]):
                rep.add('webapp: ' + L.ls_line(p))

    with rep.guard('证书'):
        cert_paths += L.existing(['/etc/letsencrypt/live/*/cert.pem'])
        for p in dict.fromkeys(cert_paths):
            if os.path.isabs(p) and not L.is_secret_path(p):
                facts['certs'].append(cert_info(p) if os.access(p, os.R_OK) else {'path': p, 'error': '无法读取'})
        for p in dict.fromkeys(key_paths):
            facts['keys'].append(L.stat_dict(p, follow=True))
        if facts['certs']:
            rep.h('TLS 证书（只读取公开部分）')
            rep.table(['证书', '主体', '到期'], [(c['path'], c.get('subject', c.get('error', ''))[:60], c.get('notAfter', ''))
                                              for c in facts['certs']])
        if facts['keys']:
            rep.h('TLS 私钥文件（只记录权限）')
            for k in facts['keys']:
                rep.add('{} {} {}:{} {}'.format(k.get('mode', ''), k.get('path'), k.get('owner', ''), k.get('group', ''),
                                                k.get('error', '')))

    with rep.guard('站点目录'):
        facts['roots_from_config'] = sorted(set(roots))
        cand = []
        for r in roots + [p for pat in DEFAULT_ROOTS for p in glob.glob(pat)] + glob.glob('/home/*/public_html') + glob.glob('/home/*/www'):
            r = (r.rstrip('/') or '/')
            if '$' in r or not os.path.isabs(r) or r in ('/', '/usr', '/etc', '/var', '/home', '/root', '/opt', '/srv'):
                continue
            if os.path.isdir(r):
                cand.append(os.path.realpath(r))
        web_roots = []
        for r in sorted(set(cand), key=len):
            if not any(r == w or r.startswith(w + '/') for w in web_roots):
                web_roots.append(r)
        web_roots = web_roots[:30]
        rep.h('站点根目录（{} 个；文件元数据清单见 m130_web/webroots/，版本声明文件见 m130_web/cms/）'.format(len(web_roots)))
        for idx, root in enumerate(web_roots, 1):
            if ctx.time_left() < 30:
                rep.add('[TRUNC] 时间不足，跳过剩余站点目录')
                break
            rows, count, base_depth = [], 0, root.rstrip('/').count('/')
            for dirpath, dirnames, filenames in os.walk(root):
                depth = dirpath.count('/') - base_depth
                keep = []
                for d in sorted(dirnames):
                    full = os.path.join(dirpath, d)
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    rows.append(('d', stat.filemode(st.st_mode), L.user_name(st.st_uid), st.st_size, L.fmt_time(st.st_mtime), full))
                    if d not in SKIP_DIRS and not stat.S_ISLNK(st.st_mode) and depth < 7:
                        keep.append(d)
                dirnames[:] = keep
                for fn in sorted(filenames):
                    count += 1
                    full = os.path.join(dirpath, fn)
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    rows.append(('l' if stat.S_ISLNK(st.st_mode) else 'f', stat.filemode(st.st_mode), L.user_name(st.st_uid),
                                 st.st_size, L.fmt_time(st.st_mtime), full))
                    if fn in LOCKFILES and stat.S_ISREG(st.st_mode) and st.st_size < 20 * L.MB:
                        files.copy(full, name='lockfiles' + full, max_bytes=20 * L.MB, redact_mode='minimal', allow_secret=True)
                if count > 50000:
                    rows.append(('…', '', '', '', '', '[TRUNC] 文件过多，只记录前 50000 个'))
                    break
            files.add_tsv('webroots/{:02d}.tsv'.format(idx), ['type', 'mode', 'owner', 'size', 'mtime', 'path'], rows)
            facts['web_roots'].append({'root': root, 'index': '{:02d}.tsv'.format(idx), 'entries': len(rows)})
            rep.add('{}  ({} 条)'.format(L.ls_line(root), len(rows)))
            vfiles = []
            for rel in VERSION_FILES:
                vfiles += L.existing([os.path.join(root, rel), os.path.join(root, '*', rel)])
            vfiles += L.existing([os.path.join(root, '*wp-content/plugins/*/readme.txt'), os.path.join(root, 'wp-content/plugins/*/readme.txt'),
                                  os.path.join(root, '*/wp-content/plugins/*/readme.txt')])
            for pdir in L.existing([os.path.join(root, 'wp-content/plugins/*'), os.path.join(root, '*/wp-content/plugins/*')]):
                main = os.path.join(pdir, os.path.basename(pdir) + '.php')
                vfiles.append(main if os.path.isfile(main) else None)
                vfiles += sorted(glob.glob(os.path.join(pdir, '*.php')))[:3]
            vfiles += L.existing([os.path.join(root, 'wp-content/themes/*/style.css'), os.path.join(root, '*/wp-content/themes/*/style.css')])
            for v in [x for x in dict.fromkeys(vfiles) if x and os.path.isfile(x)][:600]:
                if os.path.basename(v).startswith('RELEASE-DATE-'):
                    files.add('cms' + v, '')
                else:
                    files.copy(v, name='cms' + v, max_bytes=16 * L.KB, redact_mode='config', allow_secret=True)

    files.add_json('web_facts.json', facts)
    files.report_skips(rep)
    if not facts['servers']:
        rep.h('Web 服务')
        rep.add('未在常见位置找到 nginx / Apache / Caddy / Traefik / HAProxy / Tomcat 的配置')
    return rep.text(), files.result()
