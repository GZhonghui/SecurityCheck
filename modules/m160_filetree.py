# -*- coding: utf-8 -*-
"""文件树（带过滤，只记录元数据）+ 依赖锁文件原文（供分析端比对第三方依赖的漏洞）。

- 只读取元数据；唯一复制内容的是依赖锁文件（package-lock.json、composer.lock 等，由分析端解析）；
- 不跟随符号链接；不进入网络文件系统与伪文件系统；跳过 .git、node_modules、虚拟环境、缓存等目录；
- 有条目上限（--tree-max-entries）、深度上限（--tree-depth）与时间预算。只采集，不判断。
"""

import os
import re
import stat

from . import _lib as L

TITLE = '文件树与依赖锁文件'

DEFAULT_ROOTS = ['/home', '/root', '/opt', '/srv', '/var/www', '/usr/local', '/tmp', '/var/tmp', '/dev/shm',
                 '/data', '/www', '/app', '/var/opt', '/mnt']
TEMP_ROOTS = ('/tmp', '/var/tmp', '/dev/shm')
SKIP_NAMES = {'.git', '.svn', '.hg', 'node_modules', '__pycache__', '.cache', '.npm', '.yarn', '.pnpm-store', '.venv',
              'venv', 'site-packages', 'dist-packages', '.tox', '.mypy_cache', '.pytest_cache', '.ruff_cache', '.gradle',
              '.m2', '.rustup', '.cargo', '.vscode-server', '.vscode-server-insiders', '.cursor-server', 'bower_components',
              '.next', '.nuxt', '.terraform', 'lost+found', '.Trash', '.nvm', '.pyenv', '.sdkman', '.conda', 'pkgs',
              'snap', '.ccache', '.bun', '.deno', '.dotnet', '.nuget', '.vagrant.d', '.android', 'miniconda3', 'anaconda3',
              'miniforge3', 'mambaforge', 'go-build'}
LOCKFILES = {'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock', 'Pipfile.lock',
             'poetry.lock', 'uv.lock', 'Cargo.lock', 'Gemfile.lock', 'go.mod'}
REQ_RE = re.compile(r'^requirements[\w.-]*\.txt$')


def collect(ctx):
    rep = L.Report()
    files = L.Files(max_total=128 * L.MB)
    roots = ctx.opt('tree_roots') or DEFAULT_ROOTS
    max_depth = int(ctx.opt('tree_depth', 6))
    max_entries = int(ctx.opt('tree_max_entries', 100000))
    mount_list = L.mounts()
    tree, lockfiles, skipped_mounts = [], [], []
    total, stopped, seen_real = 0, None, set()

    def row(kind, path, st, note=''):
        tree.append((kind, stat.filemode(st.st_mode), L.user_name(st.st_uid), L.group_name(st.st_gid), st.st_size,
                     L.fmt_time(st.st_mtime), path, note))

    for root in roots:
        if stopped:
            break
        try:
            if not os.path.isdir(root) or os.path.islink(root):
                continue
            real = os.path.realpath(root)
            if real in seen_real:
                continue
            seen_real.add(real)
            fstype = L.fstype_of(root, mount_list)
            if fstype in L.NETWORK_FS or (fstype in L.PSEUDO_FS and root not in TEMP_ROOTS):
                skipped_mounts.append('{} ({})'.format(root, fstype))
                continue
            stack = [(root, 0, os.lstat(root).st_dev)]
        except OSError:
            continue
        while stack:
            if total >= max_entries:
                stopped = '达到条目上限 {}'.format(max_entries)
                break
            if ctx.time_left() < 25:
                stopped = '时间预算用完'
                break
            d, depth, dev = stack.pop()
            try:
                entries = sorted(os.listdir(d))
            except OSError as e:
                tree.append(('d', '?', '', '', '', '', d, L.oserror_tag(e)))
                continue
            nfiles = 0
            for name in entries:
                p = os.path.join(d, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                total += 1
                if stat.S_ISLNK(st.st_mode):
                    try:
                        row('l', p, st, '-> ' + os.readlink(p))
                    except OSError:
                        row('l', p, st)
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if name in SKIP_NAMES or p.startswith(L.SKIP_STORAGE) or os.path.exists(os.path.join(p, 'pyvenv.cfg')):
                        row('d', p, st, '[未展开]')
                        continue
                    if st.st_dev != dev:
                        ft = L.fstype_of(p, mount_list)
                        if ft in L.NETWORK_FS or ft in L.PSEUDO_FS:
                            skipped_mounts.append('{} ({})'.format(p, ft))
                            row('d', p, st, '[挂载点 {}，未展开]'.format(ft))
                            continue
                    row('d', p, st, '' if depth + 1 < max_depth else '[超过深度，未展开]')
                    if depth + 1 < max_depth:
                        stack.append((p, depth + 1, st.st_dev))
                    continue
                if not stat.S_ISREG(st.st_mode):
                    row('o', p, st)
                    continue
                nfiles += 1
                if nfiles <= 3000:
                    row('f', p, st)
                if (name in LOCKFILES or REQ_RE.match(name)) and st.st_size < 20 * L.MB and len(lockfiles) < 300:
                    err = files.copy(p, name='lockfiles' + p, max_bytes=20 * L.MB, redact_mode='minimal', allow_secret=True)
                    lockfiles.append((p, st.st_size, err or 'copied'))
            if nfiles > 3000:
                tree.append(('…', '', '', '', '', '', d, '[TRUNC] 该目录有 {} 个文件，只记录前 3000 个'.format(nfiles)))

    files.add_tsv('tree.tsv', ['type', 'mode', 'owner', 'group', 'size', 'mtime', 'path', 'note'], tree)
    files.add_tsv('lockfiles.tsv', ['path', 'size', 'status'], lockfiles)
    rep.h('文件树（m160_filetree/tree.tsv）')
    rep.kv('根目录', ', '.join(r for r in roots if os.path.isdir(r)))
    rep.kv('记录条目', '{}（深度上限 {}）'.format(len(tree), max_depth))
    rep.kv('未展开的目录', '.git、node_modules、虚拟环境、各类缓存等（tree.tsv 中标为 [未展开]）')
    if skipped_mounts:
        rep.kv('跳过的挂载点（网络/伪文件系统）', ', '.join(skipped_mounts[:20]))
    if stopped:
        rep.add('[TRUNC] 扫描提前结束: {}'.format(stopped))
    if not ctx.is_root:
        rep.noperm('非 root：无权限的目录无法遍历（tree.tsv 中标为 [NOPERM]）')
    rep.h('依赖锁文件（{} 个，原文复制到 m160_filetree/lockfiles/...，由分析端解析）'.format(len(lockfiles)))
    rep.table(['路径', '大小', '状态'], lockfiles, max_rows=100)
    if files.skipped:
        rep.add('[TRUNC] 部分文件因总量超限未保存: {}'.format(', '.join(files.skipped[:20])))
    return rep.text(), files.result()
