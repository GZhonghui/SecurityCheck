# -*- coding: utf-8 -*-
"""SUID/SGID 程序与文件 capabilities 清单（含所属软件包），只采集，不判断。

默认扫描系统程序目录；--deep 时扫描整个本地根文件系统（跳过网络与伪文件系统）。
"""

import os
import stat
import struct

from . import _lib as L

TITLE = 'SUID/SGID 与文件 capabilities'

DEFAULT_DIRS = ['/usr/bin', '/usr/sbin', '/bin', '/sbin', '/usr/lib', '/usr/lib64', '/usr/libexec', '/lib', '/lib64',
                '/usr/local', '/opt', '/usr/games']
SKIP_TOP = ('/proc', '/sys', '/dev', '/run') + L.SKIP_STORAGE
CAP_NAMES = ['chown', 'dac_override', 'dac_read_search', 'fowner', 'fsetid', 'kill', 'setgid', 'setuid', 'setpcap',
             'linux_immutable', 'net_bind_service', 'net_broadcast', 'net_admin', 'net_raw', 'ipc_lock', 'ipc_owner',
             'sys_module', 'sys_rawio', 'sys_chroot', 'sys_ptrace', 'sys_pacct', 'sys_admin', 'sys_boot', 'sys_nice',
             'sys_resource', 'sys_time', 'sys_tty_config', 'mknod', 'lease', 'audit_write', 'audit_control', 'setfcap',
             'mac_override', 'mac_admin', 'syslog', 'wake_alarm', 'block_suspend', 'audit_read', 'perfmon', 'bpf',
             'checkpoint_restore']


def decode_caps(raw):
    """解析 security.capability 扩展属性（格式转换）。"""
    if len(raw) < 12:
        return [], False
    magic = struct.unpack('<I', raw[:4])[0]
    lo = struct.unpack('<I', raw[4:8])[0]
    hi = struct.unpack('<I', raw[12:16])[0] if len(raw) >= 16 else 0
    bits = lo | (hi << 32)
    return [CAP_NAMES[i] if i < len(CAP_NAMES) else 'cap{}'.format(i) for i in range(64) if bits >> i & 1], bool(magic & 1)


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    deep = bool(ctx.opt('deep'))
    mount_list = L.mounts()
    found, caps, seen = [], [], set()
    stopped = None
    has_xattr = hasattr(os, 'getxattr')

    for top in (['/'] if deep else DEFAULT_DIRS):
        try:
            if not os.path.isdir(top) or os.path.islink(top) or os.path.realpath(top) in seen:
                continue
            seen.add(os.path.realpath(top))
            top_dev = os.lstat(top).st_dev
        except OSError:
            continue
        for dirpath, dirnames, filenames in os.walk(top):
            if ctx.time_left() < 20:
                stopped = '时间预算用完'
                break
            keep = []
            for dname in dirnames:
                p = os.path.join(dirpath, dname)
                if p in SKIP_TOP:
                    continue
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_dev != top_dev:
                    ft = L.fstype_of(p, mount_list)
                    if not deep or ft in L.NETWORK_FS or ft in L.PSEUDO_FS:
                        continue
                keep.append(dname)
            dirnames[:] = keep
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    found.append((p, st))
                if has_xattr:
                    try:
                        raw = os.getxattr(p, 'security.capability', follow_symlinks=False)
                    except OSError:
                        continue
                    caps.append((p, decode_caps(raw)))
        if stopped:
            break

    owners = L.package_owners([p for p, _ in found] + [p for p, _ in caps])
    rows = []
    for p, st in sorted(found):
        kind = ('SUID' if st.st_mode & stat.S_ISUID else '') + ('SGID' if st.st_mode & stat.S_ISGID else '')
        rows.append((kind, L.user_name(st.st_uid), L.group_name(st.st_gid), stat.filemode(st.st_mode),
                     (owners.get(p) or '[不属于软件包]') if owners else '?', L.fmt_time(st.st_mtime), p))
    crow = [(','.join('cap_' + n for n in names) + ('=ep' if eff else '=p'),
             (owners.get(p) or '[不属于软件包]') if owners else '?', p) for p, (names, eff) in sorted(caps)]
    files.add_tsv('suid_sgid.tsv', ['type', 'owner', 'group', 'mode', 'package', 'mtime', 'path'], rows)
    files.add_tsv('file_caps.tsv', ['caps', 'package', 'path'], crow)
    rep.h('SUID/SGID 程序（扫描范围: {}{}）'.format('整个本地根文件系统' if deep else ', '.join(DEFAULT_DIRS),
                                             '；[TRUNC] ' + stopped if stopped else ''))
    rep.table(['类型', '属主', '组', '权限', '软件包', '修改时间', '路径'], rows, max_rows=200)
    rep.h('具有 capabilities 的文件')
    rep.table(['capabilities', '软件包', '路径'], crow, max_rows=100)
    return rep.text(), files.result()
