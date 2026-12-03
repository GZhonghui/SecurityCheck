# -*- coding: utf-8 -*-
"""系统软件包清单、可升级列表、软件源、自动更新配置与升级历史（只采集事实）。

- apt 命令都加上 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=，避免 root 下重建 /var/cache/apt/*.bin；
  apt list 只读本地索引，不联网；
- 不执行 dnf/yum 的 check-update/updateinfo、不执行 `pro status`（会联网或写日志）。
"""

import json
import os
import re

from . import _lib as L

TITLE = '系统软件包、更新状态与软件源'

APT_NOCACHE = ['-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=']


def _dpkg_packages():
    fmt = '${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n'
    r = L.run(['dpkg-query', '-W', '-f=' + fmt], timeout=60)
    rows = []
    if r.ok and r.out.strip():
        for line in r.out.splitlines():
            f = line.split('\t')
            if len(f) >= 6:
                rows.append(f[:6])
        return rows, None
    fmt = '${Package}\t${Version}\t${Architecture}\t${Status}\t${Source}\n'  # 旧版 dpkg
    r = L.run(['dpkg-query', '-W', '-f=' + fmt], timeout=60)
    if not r.ok:
        return [], r.status() if not r.ran else (r.text().strip()[:300] or r.status())
    for line in r.out.splitlines():
        f = line.split('\t')
        if len(f) < 5:
            continue
        st = f[3].split()
        abbrev = ('h' if st[:1] == ['hold'] else 'i') + ('i' if st[-1:] == ['installed'] else 'n') + ' '
        m = re.match(r'^(\S+)(?: \((\S+)\))?$', f[4].strip())
        sname = m.group(1) if (f[4].strip() and m) else f[0]
        sver = m.group(2) if (f[4].strip() and m and m.group(2)) else f[1]
        rows.append([f[0], f[1], f[2], abbrev, sname, sver])
    return rows, None


def _rpm_packages():
    qf = '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\tii \t%{SOURCERPM}\t%{INSTALLTIME}\n'
    r = L.run(['rpm', '-qa', '--qf', qf], timeout=90)
    if not r.ok:
        return [], r.status() if not r.ran else (r.text().strip()[:300] or r.status())
    rows = []
    for line in r.out.splitlines():
        f = line.split('\t')
        if len(f) < 6:
            continue
        ver = f[1][len('(none):'):] if f[1].startswith('(none):') else f[1]
        m = re.match(r'^(.+)-([^-]+)-([^-]+)\.src\.rpm$', f[4])
        rows.append([f[0], ver, f[2], 'ii ', m.group(1) if m else '', '{}-{}'.format(m.group(2), m.group(3)) if m else '',
                     L.fmt_time(int(f[5])) if f[5].isdigit() else ''])
    return rows, None


def _apk_packages():
    try:
        text, _ = L.read_text('/lib/apk/db/installed', max_bytes=32 * L.MB)
    except (OSError, IOError) as e:
        return [], L.oserror_tag(e)
    rows, cur = [], {}
    for line in text.splitlines() + ['']:
        if not line.strip():
            if cur.get('P'):
                rows.append([cur['P'], cur.get('V', ''), cur.get('A', ''), 'ii ', cur.get('o', cur['P']), cur.get('V', '')])
            cur = {}
        elif len(line) > 2 and line[1] == ':':
            cur[line[0]] = line[2:]
    return rows, None


def _pacman_packages():
    r = L.run(['pacman', '-Q'], timeout=60)
    if not r.ok:
        return [], r.status()
    return [[f[0], f[1], '', 'ii ', f[0], f[1]] for f in (l.split() for l in r.out.splitlines()) if len(f) == 2], None


def _apt_lists_mtime():
    newest = 0
    try:
        for n in os.listdir('/var/lib/apt/lists'):
            if n.endswith(('Release', 'InRelease')) or 'Packages' in n:
                try:
                    newest = max(newest, os.stat(os.path.join('/var/lib/apt/lists', n)).st_mtime)
                except OSError:
                    pass
    except OSError:
        pass
    stamp = '/var/lib/apt/periodic/update-success-stamp'
    if os.path.exists(stamp):
        newest = max(newest, os.stat(stamp).st_mtime)
    return newest or None


def _parse_apt_sources():
    repos = []
    for f in L.existing(['/etc/apt/sources.list', '/etc/apt/sources.list.d/*.list']):
        for line in (L.try_read(f) or '').splitlines():
            m = re.match(r'^(deb|deb-src)\s+(\[[^\]]*\]\s+)?(\S+)\s+(\S+)\s*(.*)$', line.strip())
            if m:
                repos.append({'file': f, 'type': m.group(1), 'options': (m.group(2) or '').strip(),
                              'uri': L.redact(m.group(3), 'text'), 'suite': m.group(4), 'components': m.group(5)})
    for f in L.existing(['/etc/apt/sources.list.d/*.sources']):
        for block in re.split(r'\n\s*\n', L.try_read(f) or ''):
            fields = {}
            for line in block.splitlines():
                if not line.startswith('#') and ':' in line:
                    k, v = line.split(':', 1)
                    fields[k.strip().lower()] = v.strip()
            if 'uris' not in fields:
                continue
            opts = []
            for k in ('enabled', 'trusted', 'signed-by'):
                if fields.get(k):
                    opts.append('{}={}'.format(k, fields[k].split()[0][:80]))
            for uri in fields['uris'].split():
                repos.append({'file': f, 'type': fields.get('types', 'deb'), 'options': ' '.join(opts),
                              'uri': L.redact(uri, 'text'), 'suite': fields.get('suites', ''),
                              'components': fields.get('components', '')})
    return repos


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    pm = L.package_manager()
    facts = {'package_manager': pm}
    rows = []

    with rep.guard('软件包清单'):
        rep.h('软件包清单')
        rep.kv('包管理器', pm or '未识别')
        err = None
        if pm == 'dpkg':
            rows, err = _dpkg_packages()
        elif pm == 'rpm':
            rows, err = _rpm_packages()
        elif pm == 'apk':
            rows, err = _apk_packages()
        elif pm == 'pacman':
            rows, err = _pacman_packages()
        if err:
            rep.error('读取软件包列表失败: {}'.format(err))
        installed = [r for r in rows if len(r[3]) > 1 and r[3][1] in 'iUHFWt']
        header = ['name', 'version', 'arch', 'status', 'source', 'source_version'] + (['install_time'] if pm == 'rpm' else [])
        files.add_tsv('packages.tsv', header, installed)
        facts['installed_count'] = len(installed)
        facts['held'] = [r[0] for r in rows if r[3][:1] == 'h']
        facts['not_fully_installed'] = [r[0] for r in rows if len(r[3]) > 2 and (r[3][1] in 'UHFWt' or r[3][2] != ' ')]
        rep.kv('已安装软件包数', '{}（清单见 m060_packages/packages.tsv，含源码包名）'.format(len(installed)))
        rep.kv('被 hold 的软件包', ', '.join(facts['held']) or '无')

    if pm == 'dpkg':
        with rep.guard('可升级软件包'):
            rep.h('可升级的软件包（apt list --upgradable，基于本地索引，不联网）')
            mtime = _apt_lists_mtime()
            facts['apt_lists_mtime'] = L.fmt_time(mtime) if mtime else None
            facts['apt_lists_epoch'] = mtime
            rep.kv('软件源索引最后更新', facts['apt_lists_mtime'] or '未知')
            r = L.run(['apt'] + APT_NOCACHE + ['list', '--upgradable'], timeout=90)
            upg = []
            for line in r.out.splitlines():
                m = re.match(r'^(\S+?)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: ([^\]]+)\]', line)
                if m:
                    upg.append([m.group(1), m.group(5), m.group(3), m.group(2), 'yes' if '-security' in m.group(2) else 'no'])
            if not r.ran:
                rep.add(r.status())
            files.add_tsv('upgradable.tsv', ['name', 'installed', 'candidate', 'suites', 'security'], upg)
            rep.kv('可升级', '{}（其中来自 -security 仓库 {}；清单见 upgradable.tsv）'.format(
                len(upg), sum(1 for u in upg if u[4] == 'yes')))
            cached = L.try_read('/var/lib/ubuntu-advantage/status.json', max_bytes=2 * L.MB)
            if cached:
                try:
                    data = json.loads(cached)
                    facts['ubuntu_pro'] = {'attached': data.get('attached'),
                                           'services': {s.get('name'): s.get('status') for s in data.get('services', [])}}
                except ValueError:
                    pass

        with rep.guard('apt 软件源'):
            rep.h('APT 软件源')
            repos = _parse_apt_sources()
            files.add_json('apt_sources.json', repos)
            rep.table(['类型', '地址', '套件', '组件', '选项'],
                      [(x['type'], x['uri'], x['suite'], x['components'], x['options']) for x in repos], max_rows=80)
            for f in L.existing(['/etc/apt/sources.list', '/etc/apt/sources.list.d/*', '/etc/apt/apt.conf.d/*',
                                 '/etc/apt/preferences', '/etc/apt/preferences.d/*']):
                files.copy(f, name=f.lstrip('/'), redact_mode='text')
            keyrings = {}
            for d in ('/etc/apt/trusted.gpg.d', '/etc/apt/keyrings', '/usr/share/keyrings'):
                try:
                    keyrings[d] = sorted(os.listdir(d))
                except OSError:
                    pass
            facts['apt_keyrings'] = keyrings
            facts['apt_legacy_trusted_gpg'] = os.path.exists('/etc/apt/trusted.gpg')
            facts['apt_auth_files'] = L.existing(['/etc/apt/auth.conf', '/etc/apt/auth.conf.d/*'])
            for d, names in keyrings.items():
                rep.kv('密钥目录 ' + d, ', '.join(names) or '(空)')

        with rep.guard('自动更新'):
            rep.h('自动安全更新')
            facts['unattended_upgrades_installed'] = any(r[0] == 'unattended-upgrades' for r in rows)
            rep.kv('unattended-upgrades 已安装', 'yes' if facts['unattended_upgrades_installed'] else 'no')
            rep.block(L.strip_comments(L.try_read('/etc/apt/apt.conf.d/20auto-upgrades') or '', chars='#/') or '(无 20auto-upgrades)')
            if L.is_systemd():
                r = L.run(['systemctl', 'list-timers', '--all', '--no-pager', 'apt-daily.timer', 'apt-daily-upgrade.timer'], timeout=10)
                if r.ok:
                    rep.block(r.out, max_lines=10)
            for log, name in (('/var/log/unattended-upgrades/unattended-upgrades.log', 'unattended-upgrades.log'),
                              ('/var/log/apt/history.log', 'apt-history.log')):
                if os.path.exists(log):
                    try:
                        text, _ = L.read_text(log, max_bytes=1 * L.MB, tail=True)
                        files.add('logs/' + name, L.redact(text, 'cmdline'))
                        rep.add('{} 末尾 1MB 已保存到 m060_packages/logs/{}'.format(log, name))
                    except (OSError, IOError) as e:
                        rep.add('{}: {}'.format(log, L.oserror_tag(e)))

    elif pm == 'rpm':
        with rep.guard('yum/dnf 软件源'):
            rep.h('YUM/DNF 软件源与自动更新配置')
            rep.note('不执行 dnf/yum check-update（会联网刷新元数据或写日志）')
            for f in L.existing(['/etc/yum.repos.d/*.repo', '/etc/dnf/dnf.conf', '/etc/yum.conf', '/etc/dnf/automatic.conf',
                                 '/etc/yum/yum-cron.conf']):
                files.copy(f, name=f.lstrip('/'))
                rep.add(L.ls_line(f))
            states = {}
            for unit in ('dnf-automatic.timer', 'dnf-automatic-install.timer', 'yum-cron.service'):
                r = L.run(['systemctl', 'is-enabled', unit], timeout=10)
                if r.ran and r.out.strip() and 'not-found' not in r.out:
                    states[unit] = r.out.strip()
                    rep.kv(unit, r.out.strip())
            facts['auto_update_units'] = states
            for log in ('/var/log/dnf.rpm.log', '/var/log/yum.log'):
                if os.path.exists(log):
                    try:
                        text, _ = L.read_text(log, max_bytes=1 * L.MB, tail=True)
                        files.add('logs/' + os.path.basename(log), text)
                    except (OSError, IOError):
                        pass
    elif pm == 'apk':
        files.copy('/etc/apk/repositories', name='etc/apk/repositories', redact_mode='text')
        rep.file('APK 软件源', '/etc/apk/repositories', redact_mode='text')

    with rep.guard('snap/flatpak'):
        if L.which('snap'):
            r = L.run(['snap', 'list'], timeout=20)
            if r.ok:
                files.add('snap_list.txt', r.out)
                rep.h('snap 软件包')
                rep.block(r.out, max_lines=60)
        if L.which('flatpak'):
            r = L.run(['flatpak', 'list', '--columns=application,version,origin'], timeout=20)
            if r.ok and r.out.strip():
                files.add('flatpak_list.txt', r.out)

    if ctx.opt('deep'):
        with rep.guard('完整性校验'):
            rep.h('软件包文件完整性校验（--deep）')
            budget = max(30, int(ctx.time_left()) - 20)
            r = None
            if pm == 'dpkg':
                r = L.run(['dpkg', '--verify'], timeout=budget)
            elif pm == 'rpm':
                r = L.run(['rpm', '-Va', '--nomtime'], timeout=budget)
            if r is None:
                rep.add('当前包管理器不支持')
            elif r.timed_out:
                rep.error('校验超时（{} 秒）'.format(budget))
            else:
                files.add('package_verify.txt', r.out)
                rep.add('输出 {} 行，见 m060_packages/package_verify.txt'.format(len(r.out.splitlines())))
                if not ctx.is_root:
                    rep.noperm('非 root 时部分文件无法校验')

    files.add_json('pkg_facts.json', facts)
    files.report_skips(rep)
    return rep.text(), files.result()
