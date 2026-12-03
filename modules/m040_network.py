# -*- coding: utf-8 -*-
"""网络：监听端口、已建立连接、网卡、路由、DNS（只采集事实；暴露面判断由分析端完成）。"""

import os
import re
import socket
import struct

from . import _lib as L

TITLE = '网络、监听端口与连接'

SS_ADDR_RE = re.compile(r'^(.*):(\d+|\*)$')


def parse_proc_field(s):
    names = re.findall(r'\("([^"]+)",pid=(\d+)', s)
    return sorted(set(n for n, _ in names)), sorted(set(int(p) for _, p in names))


def parse_ss(text):
    """把 ss 输出整理成字典列表（兼容有无 Netid/State 列与表头）。"""
    rows = []
    for line in text.splitlines():
        t = line.split()
        if not t or t[0] in ('Netid', 'State', 'Recv-Q'):
            continue
        i, netid, state = 0, None, None
        if t[0] in ('tcp', 'udp', 'raw', 'sctp', 'tcp6', 'udp6', 'mptcp'):
            netid, i = t[0], 1
        if i < len(t) and not t[i].isdigit():
            state = t[i]
            i += 1
        if len(t) < i + 4:
            continue
        ml, mp = SS_ADDR_RE.match(t[i + 2]), SS_ADDR_RE.match(t[i + 3])
        if not ml or not mp:
            continue
        names, pids = parse_proc_field(' '.join(t[i + 4:]))
        rows.append({'proto': netid, 'state': state, 'addr': ml.group(1), 'port': ml.group(2),
                     'peer_addr': mp.group(1), 'peer_port': mp.group(2), 'process': names, 'pids': pids})
    return rows


def _hex_ip(h):
    if len(h) == 8:
        return socket.inet_ntop(socket.AF_INET, struct.pack('<I', int(h, 16)))
    return socket.inet_ntop(socket.AF_INET6, b''.join(struct.pack('<I', int(h[i:i + 8], 16)) for i in range(0, 32, 8)))


def proc_net_listeners():
    """没有 ss/netstat 时的回退：解析 /proc/net/{tcp,tcp6,udp,udp6}，尽量把 inode 映射到进程。"""
    inode_map = {}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            fds = os.listdir('/proc/{}/fd'.format(pid))
        except OSError:
            continue
        comm = (L.try_read('/proc/{}/comm'.format(pid)) or '?').strip()
        for fd in fds:
            try:
                target = os.readlink('/proc/{}/fd/{}'.format(pid, fd))
            except OSError:
                continue
            if target.startswith('socket:['):
                inode_map[target[8:-1]] = (comm, int(pid))
    rows = []
    for proto, listen in (('tcp', '0A'), ('tcp6', '0A'), ('udp', '07'), ('udp6', '07')):
        for line in (L.try_read('/proc/net/' + proto, max_bytes=8 * L.MB) or '').splitlines()[1:]:
            f = line.split()
            if len(f) < 10 or f[3] != listen or ':' not in f[1]:
                continue
            if proto.startswith('udp') and f[2].split(':')[-1] != '0000':
                continue
            laddr, lport = f[1].split(':')
            owner = inode_map.get(f[9])
            try:
                addr = _hex_ip(laddr)
            except (ValueError, OSError):
                continue
            rows.append({'proto': proto.rstrip('6'), 'state': 'LISTEN' if proto.startswith('tcp') else 'UNCONN',
                         'addr': addr, 'port': str(int(lport, 16)), 'peer_addr': '*', 'peer_port': '*',
                         'process': [owner[0]] if owner else [], 'pids': [owner[1]] if owner else []})
    return rows


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    listeners = []

    with rep.guard('监听端口'):
        source = None
        r = L.run(['ss', '-tulpnw'], timeout=20)
        if not r.ok:
            r = L.run(['ss', '-tulpn'], timeout=20)
        if r.ok:
            source = 'ss -tulpn'
            files.add('ss_listen.txt', r.out)
            listeners = [x for x in parse_ss(r.out) if x['state'] in (None, 'LISTEN', 'UNCONN')]
        else:
            r = L.run(['netstat', '-tulpnW'], timeout=20)
            if not r.ok:
                r = L.run(['netstat', '-tulpn'], timeout=20)
            if r.ran and r.out.strip():
                source = 'netstat -tulpn'
                files.add('netstat_listen.txt', r.out)
                for line in r.out.splitlines():
                    f = line.split()
                    if len(f) < 4 or f[0] not in ('tcp', 'tcp6', 'udp', 'udp6'):
                        continue
                    if f[0].startswith('tcp') and 'LISTEN' not in f:
                        continue
                    m = SS_ADDR_RE.match(f[3])
                    pid, _, name = (f[-1] if '/' in f[-1] else '').partition('/')
                    listeners.append({'proto': f[0].rstrip('6'), 'state': 'LISTEN', 'addr': m.group(1) if m else f[3],
                                      'port': m.group(2) if m else '?', 'peer_addr': '*', 'peer_port': '*',
                                      'process': [name] if name else [], 'pids': [int(pid)] if pid.isdigit() else []})
            elif os.path.exists('/proc/net/tcp'):
                source = '/proc/net（没有 ss/netstat）'
                listeners = proc_net_listeners()
        seen, uniq = set(), []
        for x in listeners:
            key = (x['proto'], x['addr'], x['port'])
            if key not in seen:
                seen.add(key)
                uniq.append(x)
        listeners = sorted(uniq, key=lambda x: (x['proto'] or '', int(x['port']) if str(x['port']).isdigit() else 0))
        files.add_json('listening.json', listeners)
        rep.h('监听端口（来源: {}）'.format(source or '无法获取'))
        rep.table(['协议', '本地地址', '端口', '进程', 'PID'],
                  [(x['proto'] or '?', x['addr'], x['port'], ','.join(x['process']) or '?',
                    ','.join(str(p) for p in x['pids'][:5])) for x in listeners], max_rows=300)
        if listeners and not ctx.is_root:
            rep.noperm('非 root 只能看到自己用户进程的端口归属（其他显示为 ?）')

    with rep.guard('网卡'):
        rep.h('网卡与地址')
        r = L.run(['ip', '-br', 'addr'], timeout=10)
        if not r.ok:
            r = L.run(['ip', 'addr'], timeout=10)
        if not r.ok:
            r = L.run(['ifconfig', '-a'], timeout=10)
        rep.block(r.out if r.ok else r.status(), max_lines=80)
        if r.ok:
            files.add('ip_addr.txt', r.out)
        for argv, name in ((['ip', 'link'], 'ip_link.txt'), (['ip', 'route'], 'ip_route.txt'),
                           (['ip', '-6', 'route'], 'ip6_route.txt')):
            rr = L.run(argv, timeout=10)
            if rr.ok:
                files.add(name, rr.out)
        rep.cmd('IPv4 路由', ['ip', 'route'], timeout=10, max_lines=60, quiet_missing=True)

    with rep.guard('DNS 与 hosts'):
        for f in ('/etc/resolv.conf', '/etc/hosts', '/etc/nsswitch.conf', '/etc/host.conf'):
            if os.path.exists(f):
                files.copy(f, name='etc/' + os.path.basename(f), redact_mode=None)
        rep.file('DNS 解析配置', '/etc/resolv.conf', redact_mode=None)

    with rep.guard('TCP 连接'):
        r = L.run(['ss', '-tanp'], timeout=20)
        if r.ok:
            files.add('ss_tcp_all.txt', r.out)
            conns = [x for x in parse_ss(r.out) if (x['state'] or '').upper().startswith('ESTAB')]
            files.add_json('established.json', conns)
        else:
            r = L.run(['netstat', '-tanp'], timeout=20)
            conns = None
            if r.ran and r.out.strip():
                files.add('netstat_tcp_all.txt', r.out)
        rep.h('TCP 连接')
        rep.kv('已建立的连接数', len(conns) if conns is not None else '见 netstat_tcp_all.txt / 无法获取')
        rep.add('    原始输出见 m040_network/ss_tcp_all.txt（结构化: established.json）')

    files.report_skips(rep)
    return rep.text(), files.result()
