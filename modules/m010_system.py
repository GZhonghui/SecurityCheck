# -*- coding: utf-8 -*-
"""系统版本、内核、重启标记、CPU 漏洞缓解状态、内核参数、LSM 状态（只采集事实）。"""

import glob
import os
import platform
import re
import socket
import sys
import time

from . import _lib as L

TITLE = '系统版本与基础信息'

SYSCTLS = [
    'kernel.randomize_va_space', 'kernel.kptr_restrict', 'kernel.dmesg_restrict', 'kernel.unprivileged_bpf_disabled',
    'kernel.unprivileged_userns_clone', 'kernel.apparmor_restrict_unprivileged_userns', 'kernel.yama.ptrace_scope',
    'kernel.kexec_load_disabled', 'kernel.sysrq', 'kernel.tainted', 'fs.protected_symlinks', 'fs.protected_hardlinks',
    'fs.protected_fifos', 'fs.protected_regular', 'fs.suid_dumpable', 'net.ipv4.ip_forward',
    'net.ipv6.conf.all.forwarding', 'net.ipv4.tcp_syncookies', 'net.ipv4.conf.all.accept_redirects',
    'net.ipv4.conf.all.send_redirects', 'net.ipv4.conf.all.accept_source_route', 'net.ipv4.conf.all.rp_filter',
    'net.ipv4.conf.all.log_martians', 'net.ipv4.icmp_echo_ignore_broadcasts', 'net.ipv6.conf.all.accept_ra',
    'net.ipv6.conf.all.disable_ipv6',
]


def _sysctl(name):
    v = L.try_read('/proc/sys/' + name.replace('.', '/'))
    return v.strip() if v is not None else None


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    osr = L.os_release()
    uname = os.uname()
    facts = {'hostname': socket.gethostname(), 'os_release': osr, 'kernel_release': uname.release,
             'kernel_version': uname.version, 'machine': uname.machine,
             'collected_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'is_root': ctx.is_root,
             'package_manager': L.package_manager()}

    with rep.guard('基本信息'):
        rep.h('基本信息')
        rep.kv('主机名', facts['hostname'])
        rep.kv('发行版', osr.get('PRETTY_NAME') or '(无法识别：没有 /etc/os-release)')
        rep.kv('ID / VERSION_ID / 代号', '{} / {} / {}'.format(
            osr.get('ID'), osr.get('VERSION_ID'), osr.get('VERSION_CODENAME') or osr.get('UBUNTU_CODENAME')))
        rep.kv('内核', '{} {} {}'.format(uname.sysname, uname.release, uname.version))
        rep.kv('架构', uname.machine)
        rep.kv('当前时间', time.strftime('%Y-%m-%d %H:%M:%S %z'))
        up = L.try_read('/proc/uptime')
        if up:
            secs = float(up.split()[0])
            facts['uptime_days'] = round(secs / 86400, 2)
            rep.kv('已运行', '{:.1f} 天（启动于 {}）'.format(secs / 86400, L.fmt_time(time.time() - secs)))
        rep.kv('负载', (L.try_read('/proc/loadavg') or '-').strip())
        cpu = L.try_read('/proc/cpuinfo', max_bytes=2 * L.MB) or ''
        models = re.findall(r'^model name\s*:\s*(.+)$', cpu, re.M)
        rep.kv('CPU', '{} x {}'.format(len(models), models[0]) if models else '-')
        m = re.search(r'^MemTotal:\s*(\d+) kB', L.try_read('/proc/meminfo') or '', re.M)
        rep.kv('内存', L.human(int(m.group(1)) * 1024) if m else '-')
        for f in L.existing(['/etc/os-release', '/usr/lib/os-release', '/etc/lsb-release', '/etc/debian_version',
                             '/etc/redhat-release', '/etc/alpine-release', '/etc/system-release']):
            files.copy(f, name=f.lstrip('/'), redact_mode=None)

    with rep.guard('虚拟化/容器'):
        rep.h('虚拟化与容器环境')
        facts['virt'] = L.first_line(['systemd-detect-virt'])
        facts['container'] = L.first_line(['systemd-detect-virt', '--container'])
        facts['in_container_marker'] = os.path.exists('/.dockerenv') or os.path.exists('/run/.containerenv')
        rep.kv('systemd-detect-virt', facts['virt'])
        rep.kv('systemd-detect-virt --container', facts['container'])
        rep.kv('/.dockerenv 或 /run/.containerenv', '存在' if facts['in_container_marker'] else '不存在')
        rep.kv('PID 1 cgroup', ' | '.join((L.try_read('/proc/1/cgroup') or '').strip().splitlines()[:3]) or '-')

    with rep.guard('时间同步'):
        r = L.run(['timedatectl', 'show'], timeout=10)
        rep.h('时间与 NTP 同步')
        if r.ok:
            rep.block('\n'.join(l for l in r.out.splitlines()
                                if l.split('=')[0] in ('Timezone', 'NTP', 'NTPSynchronized', 'LocalRTC', 'CanNTP')))
        else:
            rep.add(r.status() if not r.ran else (r.text().strip()[:200] or r.status()))

    with rep.guard('磁盘'):
        rep.cmd('本地文件系统使用情况', ['df', '-hPTl'], timeout=15, max_lines=60)

    with rep.guard('内核与重启'):
        rep.h('内核与重启标记')
        boot = sorted(os.path.basename(p)[len('vmlinuz-'):] for p in glob.glob('/boot/vmlinuz-*'))
        facts['boot_kernels'] = boot
        rep.kv('运行中的内核', uname.release)
        rep.kv('/boot 中的内核', ', '.join(boot) or '-')
        flag_file = next((p for p in ('/var/run/reboot-required', '/run/reboot-required') if os.path.exists(p)), None)
        pkgs = (L.try_read(flag_file + '.pkgs') or '').split() if flag_file else []
        facts['reboot_required'] = bool(flag_file)
        facts['reboot_required_pkgs'] = sorted(set(pkgs))
        rep.kv('reboot-required 标记', '存在（{}）'.format(', '.join(sorted(set(pkgs))) or '未列出包') if flag_file else '不存在')
        rep.kv('内核启动参数', L.redact((L.try_read('/proc/cmdline') or '').strip(), 'cmdline'))
        lockdown = L.try_read('/sys/kernel/security/lockdown')
        facts['lockdown'] = lockdown.strip() if lockdown else None
        rep.kv('内核 lockdown', facts['lockdown'])

    with rep.guard('CPU 漏洞缓解'):
        rep.h('CPU 硬件漏洞缓解状态')
        vul = {}
        for p in sorted(glob.glob('/sys/devices/system/cpu/vulnerabilities/*')):
            vul[os.path.basename(p)] = (L.try_read(p) or '').strip()
        facts['cpu_vulnerabilities'] = vul
        rep.table(['项目', '状态'], sorted(vul.items()))

    with rep.guard('内核参数'):
        rep.h('内核参数 (sysctl)')
        vals = {}
        for name in SYSCTLS:
            v = _sysctl(name)
            if v is not None:
                vals[name] = v
        facts['sysctl'] = vals
        rep.table(['参数', '当前值'], sorted(vals.items()))
        for f in L.existing(['/etc/sysctl.conf', '/etc/sysctl.d/*.conf']):
            files.copy(f, name=f.lstrip('/'))

    with rep.guard('LSM'):
        rep.h('强制访问控制 (LSM / AppArmor / SELinux)')
        lsm = L.try_read('/sys/kernel/security/lsm')
        aa = L.try_read('/sys/module/apparmor/parameters/enabled')
        facts['lsm'] = lsm.strip() if lsm else None
        facts['apparmor_enabled'] = aa.strip() if aa else None
        rep.kv('启用的 LSM', facts['lsm'] or '[NOPERM] 或不可用')
        rep.kv('AppArmor', facts['apparmor_enabled'] or '未加载')
        profiles = L.try_read('/sys/kernel/security/apparmor/profiles', max_bytes=2 * L.MB)
        if profiles is not None:
            modes = {}
            for line in profiles.splitlines():
                mm = re.search(r'\((\w+)\)\s*$', line)
                if mm:
                    modes[mm.group(1)] = modes.get(mm.group(1), 0) + 1
            facts['apparmor_profiles'] = modes
            rep.kv('AppArmor 配置文件', ', '.join('{} {}'.format(k, v) for k, v in sorted(modes.items())) or '0')
        elif aa:
            rep.noperm('无法读取 AppArmor 配置文件列表')
        facts['selinux'] = L.first_line(['getenforce'])
        if facts['selinux']:
            rep.kv('SELinux (getenforce)', facts['selinux'])

    with rep.guard('内核模块'):
        mods = L.try_read('/proc/modules', max_bytes=2 * L.MB)
        if mods is not None:
            files.add('proc_modules.txt', mods)
            rep.h('已加载内核模块')
            rep.kv('数量', '{}（列表见 m010_system/proc_modules.txt）'.format(len(mods.splitlines())))

    with rep.guard('采集环境'):
        rep.h('采集环境')
        rep.kv('采集用 Python', '{} ({})'.format(platform.python_version(), os.path.realpath(sys.executable)))
        rep.kv('采集用户', '{} (uid={})'.format(ctx.username, ctx.uid))

    files.add_json('facts.json', facts)
    return rep.text(), files.result()
