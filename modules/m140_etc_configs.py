# -*- coding: utf-8 -*-
"""/etc 完整归档：/etc 下所有可读的文本文件（保留注释）脱敏后复制，并记录每个条目的元数据与处理方式。

不复制：疑似密码/密钥文件（shadow、私钥、*.key、*secret*、htpasswd 等，见 _lib.is_secret_path）、
二进制文件、少量体积大且与安全无关的文件（CA 证书包、ssh/moduli 等）。只采集，不判断。
"""

import os
import stat

from . import _lib as L

TITLE = '/etc 配置归档'

NOISE_PREFIX = ('/etc/ssl/certs/', '/etc/X11/fonts/', '/etc/fonts/', '/etc/alternatives/', '/etc/brltty/',
                '/etc/selinux/targeted/policy/', '/etc/apparmor.d/cache/', '/etc/pki/ca-trust/extracted/',
                '/etc/pki/tls/certs/ca-bundle', '/etc/vmware-tools/vgauth/schemas/', '/etc/udev/hwdb.d/')
MINIMAL_REDACT = {'/etc/services', '/etc/protocols', '/etc/rpc', '/etc/ethertypes'}
NOISE_FILES = {'/etc/ssh/moduli', '/etc/mime.types', '/etc/ld.so.cache', '/etc/udev/hwdb.bin', '/etc/aliases.db',
               '/etc/ca-certificates.crt'}


def collect(ctx):
    rep = L.Report()
    files = L.Files(max_total=192 * L.MB)
    max_b = int(ctx.opt('max_file_bytes', 1 * L.MB))
    rows = []
    stats = {'copied': 0, 'secret': 0, 'binary': 0, 'noise': 0, 'noperm': 0, 'other': 0, 'truncated': 0}
    stopped = None

    def onerror(e):
        rows.append(('d', '?', '', '', '', '', getattr(e, 'filename', '?'), '', L.oserror_tag(e)))

    with rep.guard('/etc 归档'):
        for dirpath, dirnames, filenames in os.walk('/etc', onerror=onerror):
            dirnames.sort()
            for name in sorted(dirnames) + sorted(filenames):
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                kind = 'd' if stat.S_ISDIR(st.st_mode) else 'l' if stat.S_ISLNK(st.st_mode) else 'f' if stat.S_ISREG(st.st_mode) else 'o'
                target = ''
                if kind == 'l':
                    try:
                        target = os.readlink(p)
                    except OSError:
                        pass
                action = ''
                if kind == 'f':
                    if ctx.time_left() < 15:
                        stopped = '时间预算用完，后续文件未复制'
                        action = 'not-copied-timeout'
                    elif p in NOISE_FILES or p.startswith(NOISE_PREFIX):
                        action = 'skip-noise'
                        stats['noise'] += 1
                    else:
                        mode = 'text' if p.startswith('/etc/pam.d/') else 'minimal' if p in MINIMAL_REDACT else 'config'
                        err = files.copy(p, name=p.lstrip('/'), max_bytes=max_b, redact_mode=mode)
                        if err is None:
                            action = 'copied' + ('-truncated' if st.st_size > max_b else '')
                            stats['copied'] += 1
                            stats['truncated'] += 1 if st.st_size > max_b else 0
                        elif '疑似密码' in err:
                            action = 'skip-secret'
                            stats['secret'] += 1
                        elif '二进制' in err:
                            action = 'skip-binary'
                            stats['binary'] += 1
                        elif 'NOPERM' in err:
                            action = 'noperm'
                            stats['noperm'] += 1
                        else:
                            action = err[:60]
                            stats['other'] += 1
                rows.append((kind, stat.filemode(st.st_mode), L.user_name(st.st_uid), L.group_name(st.st_gid), st.st_size,
                             L.fmt_time(st.st_mtime), p, target, action))

    files.add_tsv('etc_listing.tsv', ['type', 'mode', 'owner', 'group', 'size', 'mtime', 'path', 'link_target', 'archive'], rows)
    rep.h('/etc 归档（文件保存在 m140_etc_configs/etc/...，保留注释，已脱敏）')
    rep.kv('条目总数', len(rows))
    rep.kv('已复制', '{}（其中超过 {} 只保存开头的 {} 个）'.format(stats['copied'], L.human(max_b), stats['truncated']))
    rep.kv('疑似密码/密钥文件（未复制）', stats['secret'])
    rep.kv('二进制文件（未复制）', stats['binary'])
    rep.kv('无权限读取', stats['noperm'])
    rep.kv('与安全无关的大文件（未复制）', '{}（CA 证书包、ssh/moduli、字体配置等）'.format(stats['noise']))
    if stats['other']:
        rep.kv('其他未复制', stats['other'])
    if stopped:
        rep.add('[TRUNC] ' + stopped)
    rep.add('    每个条目的权限、属主、修改时间与处理方式见 m140_etc_configs/etc_listing.tsv')
    if files.skipped:
        rep.add('[TRUNC] 模块文件总量超限，以下文件未保存: {}'.format(', '.join(files.skipped[:20])))
    files.report_skips(rep)
    return rep.text(), files.result()
