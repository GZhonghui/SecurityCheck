# -*- coding: utf-8 -*-
"""进程：多次快照（主动等待 --interval 秒）+ 最后一次快照中每个进程的详细信息（只采集事实）。

全部直接读取 /proc。非 root 时，其他用户进程的 exe/cwd/fd/maps 不可读，相应字段为空。
命令行参数会脱敏（--password=xxx、URL 中的密码等）。
"""

import collections
import os
import re
import time

from . import _lib as L

TITLE = '进程快照与详情'

CONTAINER_RE = re.compile(r'(docker[-/]|containerd|kubepods|libpod|lxc|crio-|machine\.slice)')
CLK_TCK = os.sysconf('SC_CLK_TCK') if hasattr(os, 'sysconf') else 100
PAGE = os.sysconf('SC_PAGE_SIZE') if hasattr(os, 'sysconf') else 4096


def _boot_time():
    m = re.search(r'^btime\s+(\d+)', L.try_read('/proc/stat') or '', re.M)
    return int(m.group(1)) if m else None


def read_proc(pid):
    d = '/proc/{}'.format(pid)
    st = L.try_read(d + '/stat', max_bytes=8 * L.KB)
    if not st or ')' not in st:
        return None
    rp = st.rfind(')')
    f = st[rp + 2:].split()
    if len(f) < 22:
        return None
    m = re.search(r'^Uid:\s+(\d+)\s+(\d+)', L.try_read(d + '/status', max_bytes=16 * L.KB) or '', re.M)
    raw = L.try_read(d + '/cmdline', max_bytes=64 * L.KB) or ''
    try:
        return {'pid': int(pid), 'comm': st[st.find('(') + 1:rp], 'state': f[0], 'ppid': int(f[1]),
                'uid': int(m.group(1)) if m else -1, 'euid': int(m.group(2)) if m else -1,
                'ticks': int(f[11]) + int(f[12]), 'threads': int(f[17]), 'start_ticks': int(f[19]),
                'rss_kb': int(f[21]) * PAGE // 1024, 'argv': [a for a in raw.split('\x00') if a != '']}
    except ValueError:
        return None


def snapshot():
    snap = {}
    try:
        pids = os.listdir('/proc')
    except OSError:
        return snap
    for pid in pids:
        if pid.isdigit():
            p = read_proc(pid)
            if p:
                snap[p['pid']] = p
    return snap


def listening_inodes():
    inodes = {}
    for proto, listen in (('tcp', '0A'), ('tcp6', '0A'), ('udp', '07'), ('udp6', '07')):
        for line in (L.try_read('/proc/net/' + proto, max_bytes=8 * L.MB) or '').splitlines()[1:]:
            f = line.split()
            if len(f) >= 10 and f[3] == listen and ':' in f[1]:
                if proto.startswith('udp') and f[2].split(':')[-1] != '0000':
                    continue
                addr, port = f[1].split(':')
                inodes[f[9]] = {'proto': proto, 'addr_hex': addr, 'port': int(port, 16)}
    return inodes


def details(pid, linodes):
    d = '/proc/{}'.format(pid)
    out = {}
    for k in ('exe', 'cwd', 'root'):
        try:
            out[k] = os.readlink(os.path.join(d, k))
        except OSError:
            out[k] = None
    cg = (L.try_read(d + '/cgroup', max_bytes=16 * L.KB) or '').strip().splitlines()
    out['cgroup'] = cg[-1] if cg else None
    out['in_container'] = bool(out['cgroup'] and CONTAINER_RE.search(out['cgroup']))
    socks = []
    try:
        for fd in os.listdir(d + '/fd'):
            try:
                t = os.readlink(os.path.join(d, 'fd', fd))
            except OSError:
                continue
            if t.startswith('socket:[') and t[8:-1] in linodes:
                socks.append(linodes[t[8:-1]])
        out['fd_readable'] = True
    except OSError:
        out['fd_readable'] = False
    out['listening'] = socks
    libs = set()
    try:
        data, _, _ = L.read_bytes(d + '/maps', max_bytes=4 * L.MB)
        for line in data.decode('utf-8', 'replace').splitlines():
            if line.endswith('(deleted)') and '.so' in line:
                path = line.split(None, 5)[-1].replace(' (deleted)', '')
                if not path.startswith(('/memfd:', '/dev/shm', '/SYSV')):
                    libs.add(path)
        out['maps_readable'] = True
    except (OSError, IOError):
        out['maps_readable'] = False
    out['deleted_libs'] = sorted(libs)
    return out


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    n = max(1, int(ctx.opt('snapshots', 3)))
    interval = float(ctx.opt('interval', 2.0))
    boot = _boot_time()
    snaps, times, cpu = [], [], {}

    def start_of(p):
        return L.fmt_time(boot + p['start_ticks'] / float(CLK_TCK)) if boot else None

    with rep.guard('快照'):
        for i in range(n):
            if i:
                time.sleep(interval)
            times.append(time.time())
            snaps.append(snapshot())
        for i, s in enumerate(snaps, 1):
            files.add_tsv('snapshot_{}.tsv'.format(i), ['pid', 'ppid', 'user', 'state', 'cpu_ticks', 'rss_kb', 'threads', 'start',
                                                         'comm', 'cmdline'],
                          [(p['pid'], p['ppid'], L.user_name(p['uid']), p['state'], p['ticks'], p['rss_kb'], p['threads'],
                            start_of(p), p['comm'], L.redact_argv(p['argv'])[:1000]) for _, p in sorted(s.items())])
        last = snaps[-1] if snaps else {}
        rep.h('概况')
        rep.kv('快照', '{} 次，间隔 {}s（m100_processes/snapshot_N.tsv）'.format(n, interval))
        rep.kv('进程总数（最后一次）', len(last))
        rep.kv('按用户', ', '.join('{} {}'.format(u, c) for u, c in
                                collections.Counter(L.user_name(p['uid']) for p in last.values()).most_common()))
        if not ctx.is_root:
            rep.noperm('非 root：其他用户进程的可执行文件路径、工作目录、打开的端口与内存映射不可读')
        if len(snaps) >= 2 and times[-1] > times[0]:
            for pid, p in last.items():
                q = snaps[0].get(pid)
                if q and q['start_ticks'] == p['start_ticks']:
                    cpu[pid] = (p['ticks'] - q['ticks']) / float(CLK_TCK) / (times[-1] - times[0]) * 100
            rep.h('快照期间 CPU 占用最高的进程')
            rep.table(['PID', 'CPU%', '用户', '命令'],
                      [(pid, '{:.1f}'.format(c), L.user_name(last[pid]['uid']),
                        (L.redact_argv(last[pid]['argv']) or last[pid]['comm'])[:120])
                       for pid, c in sorted(cpu.items(), key=lambda x: -x[1])[:15]])
        rep.h('内存占用最高的进程')
        rep.table(['PID', 'RSS', '用户', '命令'],
                  [(p['pid'], L.human(p['rss_kb'] * 1024), L.user_name(p['uid']), (L.redact_argv(p['argv']) or p['comm'])[:120])
                   for p in sorted(last.values(), key=lambda p: -p['rss_kb'])[:10]])
        if len(snaps) >= 2:
            transient = collections.OrderedDict()
            for s in snaps:
                for pid, p in s.items():
                    if pid not in transient and not all(pid in t for t in snaps):
                        transient[pid] = p
            if transient:
                rep.h('并非每次快照都存在的进程（短暂进程）')
                rep.table(['PID', 'PPID', '用户', '命令'],
                          [(p['pid'], p['ppid'], L.user_name(p['uid']), (L.redact_argv(p['argv']) or p['comm'])[:140])
                           for p in list(transient.values())[:60]])

    with rep.guard('进程详情'):
        linodes = listening_inodes()
        det = {}
        for pid, p in (snaps[-1] if snaps else {}).items():
            if ctx.time_left() < 20:
                rep.add('[TRUNC] 时间不足，进程详情未全部采集')
                break
            dd = details(pid, linodes)
            dd.update({'pid': pid, 'ppid': p['ppid'], 'user': L.user_name(p['uid']), 'uid': p['uid'], 'euid': p['euid'],
                       'comm': p['comm'], 'cmdline': L.redact_argv(p['argv'])[:2000], 'threads': p['threads'],
                       'rss_kb': p['rss_kb'], 'start': start_of(p), 'cpu_percent': round(cpu.get(pid, 0.0), 2)})
            det[pid] = dd
        exes = sorted({(d['exe'] or '').replace(' (deleted)', '') for d in det.values()
                       if d['exe'] and not d['in_container'] and not d['exe'].endswith(' (deleted)')})
        owners = L.package_owners(exes) if exes else {}
        for d in det.values():
            exe = (d['exe'] or '').replace(' (deleted)', '')
            d['package_checked'] = bool(owners) and exe in owners
            d['package'] = owners.get(exe) if d['package_checked'] else None
        files.add_json('process_details.json', [det[k] for k in sorted(det)])
        rep.h('监听网络端口的进程（可读取 fd 的进程）')
        rep.table(['PID', '用户', '进程', '端口', '可执行文件', '软件包', '容器'],
                  [(d['pid'], d['user'], d['comm'], ' '.join('{}:{}'.format(s['proto'], s['port']) for s in d['listening']),
                    d['exe'] or '?', d.get('package') or '', 'Y' if d['in_container'] else '')
                   for d in sorted(det.values(), key=lambda x: x['pid']) if d['listening']], max_rows=150)
        rep.add('    每个进程的 exe/cwd/cgroup/监听端口/已删除的库/所属软件包见 m100_processes/process_details.json')

    with rep.guard('ps'):
        r = L.run(['ps', '-eo', 'user,pid,ppid,pcpu,pmem,stat,lstart,args', '--sort=-pcpu'], timeout=20)
        if r.ok:
            files.add('ps_eo.txt', '\n'.join(L.redact(l, 'cmdline') for l in r.out.splitlines()) + '\n')

    files.report_skips(rep)
    return rep.text(), files.result()
