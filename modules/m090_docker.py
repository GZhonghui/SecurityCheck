# -*- coding: utf-8 -*-
"""Docker / Podman / Kubernetes 的事实信息：socket 权限、守护进程配置与启动参数、版本、容器、镜像、compose 文件。

- 只连接本机 unix socket（显式设置 DOCKER_HOST），避免 docker context 指向远程主机而联网；
- 只执行只读的 docker 子命令（version / info / ps / inspect / images / network ls）；
- 容器环境变量只保留无害变量（版本号、路径等）的值，其余替换为 <REDACTED>；启动参数、标签同样脱敏；
- 不做风险判断。
"""

import glob
import json
import os
import re
import stat

from . import _lib as L

TITLE = 'Docker 与容器'

SECRET_LABEL = re.compile(r'(?i)(pass|secret|token|key|auth|credential|users)')


def _docker_socks():
    cands = ['/var/run/docker.sock', '/run/docker.sock']
    if os.environ.get('XDG_RUNTIME_DIR'):
        cands.append(os.path.join(os.environ['XDG_RUNTIME_DIR'], 'docker.sock'))
    cands += glob.glob('/run/user/*/docker.sock')
    out = []
    for c in cands:
        try:
            if stat.S_ISSOCK(os.stat(c).st_mode) and os.path.realpath(c) not in [os.path.realpath(x) for x in out]:
                out.append(c)
        except OSError:
            continue
    return out


def _sanitize_inspect(c):
    cfg = c.get('Config') or {}
    if 'Env' in cfg:
        cfg['Env'] = L.redact_env_list(cfg.get('Env'))
    for k in ('Cmd', 'Entrypoint'):
        if isinstance(cfg.get(k), list):
            cfg[k] = [L.redact(x, 'cmdline') for x in cfg[k]]
    if isinstance(c.get('Args'), list):
        c['Args'] = [L.redact(x, 'cmdline') for x in c['Args']]
    if c.get('Path'):
        c['Path'] = L.redact(c['Path'], 'cmdline')
    labels = cfg.get('Labels') or {}
    for k in list(labels):
        v = labels[k] or ''
        labels[k] = L.REDACTED if (SECRET_LABEL.search(k) and v and not v.startswith('/')) else L.redact(v, 'text')
    hc = c.get('HostConfig') or {}
    if isinstance(hc.get('Binds'), list):
        hc['Binds'] = [L.redact(b, 'text') for b in hc['Binds']]
    return c


def _summary(c):
    cfg = c.get('Config') or {}
    hc = c.get('HostConfig') or {}
    labels = cfg.get('Labels') or {}
    pubs = []
    for cport, binds in (((c.get('NetworkSettings') or {}).get('Ports')) or {}).items():
        for b in binds or []:
            pubs.append({'host_ip': b.get('HostIp') or '0.0.0.0', 'host_port': b.get('HostPort'), 'container_port': cport})
    return {
        'name': (c.get('Name') or '').lstrip('/'), 'image': cfg.get('Image'), 'image_id': c.get('Image'),
        'state': (c.get('State') or {}).get('Status'), 'started': (c.get('State') or {}).get('StartedAt'),
        'privileged': hc.get('Privileged'), 'network_mode': hc.get('NetworkMode'), 'pid_mode': hc.get('PidMode'),
        'ipc_mode': hc.get('IpcMode'), 'userns_mode': hc.get('UsernsMode'), 'user': cfg.get('User') or '',
        'cap_add': hc.get('CapAdd') or [], 'cap_drop': hc.get('CapDrop') or [], 'security_opt': hc.get('SecurityOpt') or [],
        'readonly_rootfs': hc.get('ReadonlyRootfs'), 'published': pubs,
        'mounts': [{'src': m.get('Source'), 'dst': m.get('Destination'), 'rw': m.get('RW'), 'type': m.get('Type')}
                   for m in c.get('Mounts') or []],
        'devices': [d.get('PathOnHost') for d in hc.get('Devices') or []],
        'restart': (hc.get('RestartPolicy') or {}).get('Name'),
        'compose_project': labels.get('com.docker.compose.project'),
        'compose_files': labels.get('com.docker.compose.project.config_files'),
        'compose_dir': labels.get('com.docker.compose.project.working_dir'),
    }


def collect(ctx):
    rep = L.Report()
    files = L.Files()
    socks = _docker_socks()
    facts = {'sockets': [L.stat_dict(s) for s in socks], 'components': {}, 'dockerd_cmdlines': [], 'unit_exec': []}

    with rep.guard('组件'):
        rep.h('组件')
        for tool in ('docker', 'dockerd', 'podman', 'containerd', 'ctr', 'nerdctl', 'crictl', 'kubelet', 'kubectl', 'k3s',
                     'microk8s', 'lxc', 'incus'):
            p = L.which(tool)
            if p:
                facts['components'][tool] = p
                rep.kv(tool, p)
        if not facts['components'] and not socks:
            rep.add('未发现 Docker / Podman / Kubernetes 相关组件')
        for s in socks:
            rep.add('socket: ' + L.ls_line(s))

    with rep.guard('daemon 配置'):
        for f in L.existing(['/etc/docker/daemon.json', '/etc/default/docker', '/etc/sysconfig/docker',
                             '/etc/containerd/config.toml', '/etc/containers/registries.conf', '/etc/containers/policy.json']):
            err = files.copy(f, name=f.lstrip('/'))
            rep.add('{}  {}'.format(L.ls_line(f), err or '已保存'))
        for f in L.existing(['/lib/systemd/system/docker.service', '/usr/lib/systemd/system/docker.service',
                             '/etc/systemd/system/docker.service', '/etc/systemd/system/docker.service.d/*.conf',
                             '/lib/systemd/system/docker.socket', '/usr/lib/systemd/system/docker.socket']):
            text = L.try_read(f) or ''
            for line in text.splitlines():
                if re.match(r'^\s*(ExecStart|ListenStream)\s*=', line):
                    facts['unit_exec'].append({'file': f, 'line': L.redact(line.strip(), 'cmdline')})
        for pid in os.listdir('/proc'):
            if pid.isdigit() and (L.try_read('/proc/{}/comm'.format(pid)) or '').strip() == 'dockerd':
                cmd = (L.try_read('/proc/{}/cmdline'.format(pid)) or '').replace('\x00', ' ').strip()
                facts['dockerd_cmdlines'].append(L.redact(cmd, 'cmdline'))
        if facts['dockerd_cmdlines']:
            rep.kv('dockerd 进程参数', ' | '.join(facts['dockerd_cmdlines']))
        for u in facts['unit_exec']:
            rep.add('{}: {}'.format(u['file'], u['line']))

    containers = []
    if facts['components'].get('docker') and socks:
        env = {'DOCKER_HOST': 'unix://' + socks[0], 'DOCKER_CLI_HINTS': 'false'}
        r = L.run(['docker', 'version', '--format', '{{json .}}'], timeout=30, env=env)
        if not r.ok:
            rep.h('Docker 守护进程')
            facts['docker_access'] = 'noperm' if r.looks_noperm() else 'error'
            if r.looks_noperm():
                rep.noperm('当前用户无权访问 {}（需要 root 或 docker 组），未能列出容器'.format(socks[0]))
            else:
                rep.add(r.status() if not r.ran else (r.text().strip()[:500] or r.status()))
        else:
            facts['docker_access'] = 'ok'
            with rep.guard('docker version/info'):
                rep.h('Docker 守护进程')
                try:
                    ver = json.loads(r.out)
                except ValueError:
                    ver = {}
                files.add_json('docker_version.json', ver)
                srv = ver.get('Server') or {}
                comps = {c.get('Name'): c.get('Version') for c in srv.get('Components', []) or []}
                rep.kv('Engine / API', '{} / {}'.format(srv.get('Version'), srv.get('ApiVersion')))
                rep.kv('containerd / runc', '{} / {}'.format(comps.get('containerd'), comps.get('runc')))
                ri = L.run(['docker', 'info', '--format', '{{json .}}'], timeout=30, env=env)
                if ri.ok:
                    try:
                        info = json.loads(ri.out)
                    except ValueError:
                        info = {}
                    files.add_json('docker_info.json', info)
                    rep.kv('容器（运行/总数）', '{}/{}'.format(info.get('ContainersRunning'), info.get('Containers')))
                    rep.kv('安全选项', ', '.join(info.get('SecurityOptions') or []))
                    for w in info.get('Warnings') or []:
                        rep.add('docker info 警告: ' + w)

            with rep.guard('容器'):
                ids = [x for x in L.run(['docker', 'ps', '-a', '-q', '--no-trunc'], timeout=30, env=env).out.split() if x]
                for i in range(0, len(ids), 50):
                    ri = L.run(['docker', 'inspect'] + ids[i:i + 50], timeout=60, env=env)
                    if ri.ok:
                        try:
                            containers += json.loads(ri.out)
                        except ValueError:
                            pass
                summary = [_summary(c) for c in containers]
                files.add_json('containers_summary.json', summary)
                files.add_json('containers_inspect_sanitized.json', [_sanitize_inspect(c) for c in containers])
                rep.h('容器（{} 个）'.format(len(summary)))
                rep.table(['名称', '镜像', '状态', '网络', '发布端口', '特权', '用户'],
                          [(s['name'], s['image'], s['state'], s['network_mode'],
                            ', '.join('{}:{}->{}'.format(p['host_ip'], p['host_port'], p['container_port']) for p in s['published']) or '-',
                            'Y' if s['privileged'] else '', s['user'] or '(默认 root)') for s in summary], max_rows=200)

            with rep.guard('镜像'):
                imgs = []
                for line in L.run(['docker', 'images', '--digests', '--no-trunc', '--format', '{{json .}}'], timeout=30, env=env).out.splitlines():
                    try:
                        imgs.append(json.loads(line))
                    except ValueError:
                        pass
                files.add_json('images_all.json', imgs)
                used = sorted({c.get('Image') for c in containers if c.get('Image')})
                details = []
                for i in range(0, len(used), 50):
                    rr = L.run(['docker', 'image', 'inspect'] + used[i:i + 50], timeout=60, env=env)
                    if rr.ok:
                        try:
                            details += json.loads(rr.out)
                        except ValueError:
                            pass
                out = []
                for d in details:
                    cfg = d.get('Config') or {}
                    labels = cfg.get('Labels') or {}
                    out.append({'id': d.get('Id'), 'tags': d.get('RepoTags'), 'digests': d.get('RepoDigests'),
                                'created': d.get('Created'), 'os': d.get('Os'), 'arch': d.get('Architecture'),
                                'labels': {k: L.redact(v or '', 'text') for k, v in labels.items()},
                                'env': L.redact_env_list(cfg.get('Env'))})
                files.add_json('images_in_use.json', out)
                rep.h('镜像（本机 {} 个，容器使用中 {} 个）'.format(len(imgs), len(out)))
                rep.table(['镜像', '构建时间'], [(', '.join(o['tags'] or []) or (o['id'] or '')[:19], (o['created'] or '')[:19]) for o in out])

            with rep.guard('网络'):
                rn = L.run(['docker', 'network', 'ls'], timeout=20, env=env)
                if rn.ok:
                    files.add('docker_network_ls.txt', rn.out)

            with rep.guard('compose 文件'):
                comp = set()
                for s in [_summary(c) for c in containers]:
                    for f in (s.get('compose_files') or '').split(','):
                        if f.strip():
                            comp.add(f.strip())
                if comp:
                    rep.h('docker compose 文件（已脱敏；同目录的 .env 不复制）')
                    for f in sorted(comp)[:30]:
                        err = files.copy(f, name='compose' + f, max_bytes=int(ctx.opt('max_file_bytes', 1 * L.MB)))
                        rep.add('{}  {}'.format(f, err or '已保存'))
    elif facts['components'].get('docker') and not socks:
        rep.add('有 docker CLI 但本机没有 docker socket（守护进程未运行，或使用远程 context——不会连接远程）')

    with rep.guard('podman'):
        podman = L.which('podman')
        storage = '/var/lib/containers/storage' if ctx.is_root else os.path.expanduser('~/.local/share/containers/storage')
        if podman and os.path.isdir(storage):
            r = L.run([podman, 'ps', '-a', '--format', 'json'], timeout=30)
            rep.h('Podman 容器')
            if r.ok:
                files.add('podman_ps.json', r.out)
                rep.add('已保存到 m090_docker/podman_ps.json')
            else:
                rep.add(r.status() if not r.ran else (r.text().strip()[:200] or r.status()))

    with rep.guard('Kubernetes'):
        kube = [p for p in ('/etc/kubernetes/admin.conf', '/etc/kubernetes/kubelet.conf', '/etc/rancher/k3s/k3s.yaml',
                            '/var/snap/microk8s/current/credentials/client.config') if os.path.exists(p)]
        kube += [os.path.join(h, '.kube', 'config') for _, _, h in L.home_dirs() if os.path.exists(os.path.join(h, '.kube', 'config'))]
        facts['kube_credentials'] = [L.stat_dict(p) for p in kube]
        if kube:
            rep.h('Kubernetes 凭据文件（只记录权限，不读取内容）')
            for p in kube:
                rep.add(L.ls_line(p))

    files.add_json('docker_facts.json', facts)
    files.report_skips(rep)
    return rep.text(), files.result()
