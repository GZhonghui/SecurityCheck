# -*- coding: utf-8 -*-
"""语言运行时：Python / Node.js 及其全局包、包管理器镜像源，以及其他运行时的版本。

为保证“无副作用”：
- Python 解释器以 -S -E -B 启动（不加载 site 与 .pth，不写字节码），包列表靠扫描 *.dist-info / *.egg-info；
- 不运行 npm/yarn/pnpm（npm 会写 ~/.npm/_logs 并可能联网检查更新），全局包直接读 package.json；
- java 加 -XX:-UsePerfData，避免在 /tmp 生成 hsperfdata 文件；
- 不执行 rustup 代理的 rustc/cargo（缺少工具链时会自动下载安装）。
"""

import glob
import json
import os
import re

from . import _lib as L

TITLE = '语言运行时、全局包与镜像源'

PY_PROBE = ('import sys, json; print(json.dumps({"version": sys.version.split()[0], "prefix": sys.prefix, '
            '"base_prefix": getattr(sys, "base_prefix", sys.prefix), "path": sys.path, '
            '"vi": list(sys.version_info[:2])}))')


def _find_pythons():
    cands = []
    for d in L.SEARCH_PATH.split(os.pathsep):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            if re.match(r'^python(\d(\.\d+)?)?$', n):
                cands.append(os.path.join(d, n))
    patterns = ['/opt/*/bin/python3', '/opt/*/envs/*/bin/python3', '/usr/local/*/bin/python3']
    for user, uid, home in L.home_dirs():
        for base in ('miniconda3', 'anaconda3', 'miniforge3', 'mambaforge', '.conda', 'micromamba', '.local/share/mamba'):
            patterns += [os.path.join(home, base, 'bin', 'python3'), os.path.join(home, base, 'envs', '*', 'bin', 'python3')]
        patterns += [os.path.join(home, '.pyenv', 'versions', '*', 'bin', 'python3'),
                     os.path.join(home, '.pyenv', 'versions', '*', 'bin', 'python'),
                     os.path.join(home, '.local', 'pipx', 'venvs', '*', 'bin', 'python3'),
                     os.path.join(home, '.local', 'share', 'pipx', 'venvs', '*', 'bin', 'python3'),
                     os.path.join(home, '.local', 'share', 'uv', 'python', '*', 'bin', 'python3'),
                     os.path.join(home, '.local', 'share', 'uv', 'tools', '*', 'bin', 'python3')]
        envs_txt = L.try_read(os.path.join(home, '.conda', 'environments.txt')) or ''
        for line in envs_txt.splitlines():
            if line.strip().startswith('/'):
                patterns.append(os.path.join(line.strip(), 'bin', 'python3'))
    for p in patterns:
        cands.extend(glob.glob(p))
    seen = {}
    for c in cands:
        try:
            real = os.path.realpath(c)
        except OSError:
            continue
        if os.path.isfile(real) and os.access(real, os.X_OK) and real not in seen:
            seen[real] = c
    return list(seen.items())[:60]


def _site_dirs(info):
    dirs = []
    for p in info.get('path', []):
        if p and os.path.isdir(p) and p.rstrip('/').endswith(('site-packages', 'dist-packages')):
            dirs.append(p)
    vi = info.get('vi') or [0, 0]
    ver = '{}.{}'.format(vi[0], vi[1])
    for prefix in {info.get('prefix'), info.get('base_prefix')}:
        if not prefix:
            continue
        for pat in ('lib/python{}/site-packages', 'lib64/python{}/site-packages', 'local/lib/python{}/dist-packages',
                    'lib/python{}/dist-packages', 'lib/python3/dist-packages', 'local/lib/python3/dist-packages'):
            d = os.path.join(prefix, pat.format(ver))
            if os.path.isdir(d):
                dirs.append(d)
    if info.get('prefix') in ('/usr', '/usr/local'):
        for user, uid, home in L.home_dirs():
            d = os.path.join(home, '.local', 'lib', 'python' + ver, 'site-packages')
            if os.path.isdir(d):
                dirs.append(d)
    out = []
    for d in dirs:
        r = os.path.realpath(d)
        if r not in out:
            out.append(r)
    return out


def _scan_site(d):
    pkgs = []
    try:
        names = os.listdir(d)
    except OSError:
        return pkgs, True
    for n in names:
        if n.endswith('.dist-info'):
            base = n[:-len('.dist-info')]
            name, _, ver = base.rpartition('-')
            if name:
                pkgs.append((name, ver))
        elif n.endswith('.egg-info'):
            base = n[:-len('.egg-info')]
            parts = base.split('-')
            if len(parts) >= 2:
                pkgs.append((parts[0], parts[1]))
            else:
                meta = L.try_read(os.path.join(d, n, 'PKG-INFO'), max_bytes=8 * L.KB) or L.try_read(os.path.join(d, n), max_bytes=8 * L.KB) or ''
                m = re.search(r'^Version:\s*(\S+)', meta, re.M)
                pkgs.append((parts[0], m.group(1) if m else ''))
    return pkgs, False


def _global_node_dirs():
    dirs = ['/usr/lib/node_modules', '/usr/local/lib/node_modules', '/usr/lib64/node_modules', '/opt/node/lib/node_modules']
    npmrcs = ['/etc/npmrc', '/usr/etc/npmrc', '/usr/local/etc/npmrc']
    for user, uid, home in L.home_dirs():
        dirs += glob.glob(os.path.join(home, '.nvm', 'versions', 'node', '*', 'lib', 'node_modules'))
        dirs += glob.glob(os.path.join(home, '.local', 'share', 'fnm', 'node-versions', '*', 'installation', 'lib', 'node_modules'))
        dirs += glob.glob(os.path.join(home, '.volta', 'tools', 'image', 'packages', '*', 'lib', 'node_modules'))
        dirs += [os.path.join(home, x, 'lib', 'node_modules') for x in ('.npm-global', '.npm-packages', '.local', '.node')]
        dirs += glob.glob(os.path.join(home, '.local', 'share', 'pnpm', 'global', '*', 'node_modules'))
        dirs.append(os.path.join(home, '.config', 'yarn', 'global', 'node_modules'))
        npmrcs.append(os.path.join(home, '.npmrc'))
    for rc in npmrcs:
        text = L.try_read(rc) or ''
        m = re.search(r'^\s*prefix\s*=\s*(\S+)', text, re.M)
        if m:
            dirs.append(os.path.join(os.path.expanduser(m.group(1)), 'lib', 'node_modules'))
    out = []
    for d in dirs:
        if os.path.isdir(d):
            r = os.path.realpath(d)
            if r not in out:
                out.append(r)
    return out


def _scan_node_modules(d):
    pkgs = []
    yarn_top = None
    if d.rstrip('/').endswith(os.path.join('yarn', 'global', 'node_modules')):
        pj = L.try_read(os.path.join(os.path.dirname(d), 'package.json')) or '{}'
        try:
            yarn_top = set(json.loads(pj).get('dependencies', {}))
        except ValueError:
            yarn_top = set()
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return pkgs
    full = []
    for n in names:
        if n.startswith('.'):
            continue
        if n.startswith('@'):
            try:
                full += [n + '/' + s for s in sorted(os.listdir(os.path.join(d, n)))]
            except OSError:
                pass
        else:
            full.append(n)
    for n in full:
        if yarn_top is not None and n not in yarn_top:
            continue
        text = L.try_read(os.path.join(d, n, 'package.json'), max_bytes=512 * L.KB)
        ver = ''
        if text:
            try:
                ver = json.loads(text).get('version', '')
            except ValueError:
                m = re.search(r'"version"\s*:\s*"([^"]+)"', text)
                ver = m.group(1) if m else ''
        pkgs.append((n, ver))
    return pkgs


def collect(ctx):
    rep = L.Report()
    files = L.Files()

    # ---------------- Python ----------------
    with rep.guard('Python'):
        rep.h('Python 解释器与包')
        py_rows = []
        pkg_rows = []
        seen_sites = set()
        for real, found in _find_pythons():
            r = L.run([real, '-S', '-E', '-B', '-c', PY_PROBE], timeout=15)
            if not r.ok:
                py_rows.append((found, '?', '-', r.status() if not r.ran else 'rc={}'.format(r.rc)))
                continue
            try:
                info = json.loads(r.out.strip().splitlines()[-1])
            except (ValueError, IndexError):
                continue
            count = 0
            for d in _site_dirs(info):
                if d in seen_sites:
                    continue
                seen_sites.add(d)
                pkgs, err = _scan_site(d)
                for name, ver in pkgs:
                    pkg_rows.append((real, info['version'], d, name, ver))
                count += len(pkgs)
            py_rows.append((found if found == real else '{} -> {}'.format(found, real), info['version'], info.get('prefix'), count))
        rep.table(['解释器', '版本', 'prefix', '新发现包数'], py_rows, max_rows=60)
        files.add_tsv('python_packages.tsv', ['interpreter', 'python_version', 'site_dir', 'name', 'version'], pkg_rows)
        rep.add('    各 site-packages 中的包见 m070_runtimes/python_packages.tsv（同一目录只统计一次）')

    with rep.guard('pip 配置'):
        rep.h('pip / conda / uv 镜像源配置')
        cfgs = ['/etc/pip.conf', '/etc/xdg/pip/pip.conf', '/etc/uv/uv.toml', '/opt/conda/.condarc', '/etc/conda/.condarc']
        for user, uid, home in L.home_dirs():
            cfgs += [os.path.join(home, p) for p in ('.pip/pip.conf', '.config/pip/pip.conf', '.condarc',
                                                      '.config/uv/uv.toml', '.pypirc', '.config/pypoetry/config.toml')]
        found = False
        for c in cfgs:
            if not os.path.exists(c):
                continue
            found = True
            if c.endswith('.pypirc'):
                rep.add('存在 {}（PyPI 上传凭据文件，未读取内容）  {}'.format(c, L.ls_line(c)))
                continue
            text = L.try_read(c)
            if text is None:
                rep.add('{}: [NOPERM] 无权限读取'.format(c))
                continue
            text = L.redact(L.strip_comments(text), 'config')
            rep.add('{}:'.format(c))
            rep.block(text, max_lines=30)
            files.add('config/' + c.lstrip('/'), text)
        for k in ('PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'UV_INDEX_URL', 'CONDA_CHANNELS'):
            if os.environ.get(k):
                rep.kv('环境变量 ' + k, L.redact(os.environ[k], 'text'))
                found = True
        if not found:
            rep.add('未发现自定义配置（使用官方 PyPI）')

    # ---------------- Node.js ----------------
    with rep.guard('Node.js'):
        rep.h('Node.js')
        node = L.which('node') or L.which('nodejs')
        rep.kv('node', '{} ({})'.format(L.first_line([node, '--version']) or '?', node) if node else '未安装')
        for user, uid, home in L.home_dirs():
            vers = sorted(os.path.basename(p) for p in glob.glob(os.path.join(home, '.nvm', 'versions', 'node', '*')))
            if vers:
                rep.kv('nvm ({})'.format(user), ', '.join(vers))
        node_rows = []
        for d in _global_node_dirs():
            pkgs = _scan_node_modules(d)
            for name, ver in pkgs:
                node_rows.append((d, name, ver))
            rep.add('全局包目录 {}: {} 个'.format(d, len(pkgs)))
            rep.block(', '.join('{}@{}'.format(n, v) for n, v in pkgs), max_lines=10)
        files.add_tsv('npm_global_packages.tsv', ['dir', 'name', 'version'], node_rows)

    with rep.guard('npm 配置'):
        rep.h('npm / yarn / pnpm 镜像源配置')
        rcs = ['/etc/npmrc', '/usr/etc/npmrc', '/usr/local/etc/npmrc']
        for d in _global_node_dirs():
            rcs.append(os.path.join(os.path.dirname(os.path.dirname(d)), 'etc', 'npmrc'))
        for user, uid, home in L.home_dirs():
            rcs += [os.path.join(home, p) for p in ('.npmrc', '.yarnrc', '.yarnrc.yml', '.config/pnpm/rc')]
        found = False
        for c in dict.fromkeys(rcs):
            if not os.path.isfile(c):
                continue
            found = True
            text = L.try_read(c)
            if text is None:
                rep.add('{}: [NOPERM] 无权限读取'.format(c))
                continue
            text = L.redact(L.strip_comments(text), 'config')
            rep.add('{}:'.format(c))
            rep.block(text, max_lines=30)
            files.add('config/' + c.lstrip('/'), text)
        if not found:
            rep.add('未发现自定义配置（使用官方 npm registry）')

    # ---------------- 其他运行时 ----------------
    with rep.guard('其他运行时'):
        rep.h('其他语言运行时')
        rows = []
        probes = [
            ('go', ['go', 'version'], {'GOTOOLCHAIN': 'local', 'GOFLAGS': ''}),
            ('java', ['java', '-XX:-UsePerfData', '-version'], None),
            ('php', ['php', '-n', '-v'], None),
            ('ruby', ['ruby', '-v'], None),
            ('perl', ['perl', '-v'], None),
            ('bun', ['bun', '--version'], None),
            ('deno', ['deno', '--version'], {'DENO_NO_UPDATE_CHECK': '1'}),
            ('erlang', None, None), ('elixir', None, None),
        ]
        for name, argv, env in probes:
            path = L.which(argv[0] if argv else name)
            if not path:
                continue
            ver = '-'
            if argv:
                r = L.run([path] + argv[1:], timeout=15, merge_stderr=True, env=env)
                lines = [l.strip() for l in r.out.splitlines() if l.strip()]
                if name == 'perl':
                    lines = [l for l in lines if 'version' in l][:1] or lines
                ver = lines[0][:120] if lines else r.status()
            rows.append((name, path, ver))
        for user, uid, home in L.home_dirs():
            tcs = [os.path.basename(p) for p in glob.glob(os.path.join(home, '.rustup', 'toolchains', '*'))]
            if tcs:
                rows.append(('rust (rustup, {})'.format(user), os.path.join(home, '.rustup'), ', '.join(tcs)))
        rustc = L.which('rustc')
        if rustc and '.cargo' not in rustc:
            rows.append(('rustc', rustc, L.first_line([rustc, '--version']) or '?'))
        for base in ('/usr/share/dotnet', '/usr/lib/dotnet', '/opt/dotnet'):
            rts = [os.path.basename(p) for p in glob.glob(os.path.join(base, 'shared', 'Microsoft.*', '*'))]
            if rts:
                rows.append(('dotnet', base, ', '.join(sorted(set(rts)))))
        jvms = sorted(os.path.basename(p) for p in glob.glob('/usr/lib/jvm/*') if not os.path.islink(p))
        if jvms:
            rows.append(('JDK/JRE (/usr/lib/jvm)', '/usr/lib/jvm', ', '.join(jvms)))
        for tool in ('composer', 'gem', 'cargo', 'pipx', 'uv', 'poetry', 'pnpm', 'yarn', 'conda', 'mamba'):
            p = L.which(tool)
            if p:
                rows.append((tool, p, '(未执行，仅记录路径)'))
        rep.table(['运行时/工具', '路径', '版本'], rows, max_rows=80)

    return rep.text(), files.result()
