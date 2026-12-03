#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 SecurityCheck 采集报告的解压目录整理成一页事实清单（Markdown + 可选 JSON），作为分析的入口。

清单只汇总事实（主机、采集覆盖、对外暴露面、关键软件版本、待装安全更新、容器、依赖），
启发式判断见 checks.py，漏洞比对见 osv_check.py。

用法:
  python3 -I inventory.py <解压后的报告目录> [-o inventory.md] [--json inventory.json]
只读取报告目录，不联网；报告内容来自被检查的服务器，输出中的文本仍应当作数据看待。
"""

import os
import sys

sys.dont_write_bytecode = True  # 不在 skill 目录中生成 __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import argparse  # noqa: E402
import collections  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

from common import EXPOSURE_CN, RISKY_PORTS, Report, classify, md_table  # noqa: E402
import lockfiles  # noqa: E402

WATCH_RE = re.compile(
    r'^(openssh-server|openssh|openssl|libssl\S*|sudo|libc6|glibc|bash|systemd|polkit\S*|policykit-1|pkexec|xz-utils|'
    r'liblzma5|xz|curl|libcurl\S*|nginx\S*|openresty|apache2|apache2-bin|httpd|php\d*(\.\d+)?(-fpm|-cli|-common)?|'
    r'mysql-server\S*|mariadb-server\S*|postgresql-\d+|postgresql-server|redis-server|redis|docker-ce|docker\.io|'
    r'containerd\S*|runc|linux-image-\S+|kernel(-core)?|openvpn|wireguard-tools|samba|exim4\S*|postfix|dovecot-core|'
    r'bind9|bind|dnsmasq\S*|vsftpd|proftpd\S*|pure-ftpd|git|nodejs|rsync|ntp|chrony|libxml2|zlib1g|zlib|libgnutls\S*|'
    r'krb5\S*|sssd|cups|cups-browsed|snapd|openjdk-\d+\S*|java-\S+-openjdk\S*|tomcat\d*|jenkins|gitlab-\S+|grafana|'
    r'elasticsearch|kibana|mongodb\S*|rabbitmq-server|haproxy|squid|avahi-daemon|rpcbind|nfs-kernel-server|'
    r'nfs-utils|libssh\S*|imagemagick\S*|ghostscript|libwebp\S*|libexpat1|expat|cloud-init|webmin|cockpit\S*|xrdp|'
    r'strongswan\S*|libreswan|xl2tpd|squid|tinyproxy|memcached|transmission-daemon|minio)$')


def build(root):
    r = Report(root)
    man = r.json('manifest.json', default={}) or {}
    facts = r.json('m010_system', 'facts.json', default={}) or {}
    osr = facts.get('os_release') or {}
    inv = {'host': {
        'hostname': man.get('hostname') or facts.get('hostname'), 'os': man.get('os_pretty') or osr.get('PRETTY_NAME'),
        'os_id': osr.get('ID'), 'version_id': osr.get('VERSION_ID'), 'codename': osr.get('VERSION_CODENAME') or osr.get('UBUNTU_CODENAME'),
        'kernel': facts.get('kernel_release') or (man.get('kernel') or {}).get('release'), 'arch': facts.get('machine'),
        'collected': man.get('started'), 'is_root': man.get('is_root'), 'user': man.get('user'),
        'collector_version': man.get('version'), 'package_manager': facts.get('package_manager'),
        'review': man.get('review')}}
    inv['modules'] = [{'id': m.get('id'), 'status': m.get('status'), 'error': (m.get('error') or '').strip().splitlines()[-1:]}
                      for m in man.get('modules', [])]
    inv['sections'] = r.report_sections()

    procs = {p.get('pid'): p for p in (r.json('m100_processes', 'process_details.json', default=[]) or [])}
    exposed = []
    for x in r.json('m040_network', 'listening.json', default=[]) or []:
        exp = classify(x.get('addr'))
        if exp not in ('all', 'public', 'unknown'):
            continue
        pids = x.get('pids') or []
        exe = next((procs[p].get('exe') for p in pids if p in procs and procs[p].get('exe')), None)
        user = next((procs[p].get('user') for p in pids if p in procs), None)
        port = int(x['port']) if str(x.get('port')).isdigit() else None
        exposed.append({'proto': x.get('proto'), 'addr': x.get('addr'), 'port': x.get('port'), 'exposure': EXPOSURE_CN[exp],
                        'process': ','.join(x.get('process') or []) or '?', 'user': user, 'exe': exe, 'hint': RISKY_PORTS.get(port, '')})
    inv['exposed'] = exposed
    containers = r.json('m090_docker', 'containers_summary.json', default=[]) or []
    inv['containers'] = containers
    inv['container_ports'] = [{'container': c.get('name'), 'image': c.get('image'), 'host': '{}:{}'.format(p.get('host_ip'), p.get('host_port')),
                               'container_port': p.get('container_port')}
                              for c in containers for p in c.get('published') or [] if p.get('host_ip') in ('0.0.0.0', '::', '', None)]
    pk = r.tsv('m060_packages', 'packages.tsv')
    inv['package_count'] = len(pk)
    inv['watch_packages'] = [(p.get('name'), p.get('version'), p.get('source')) for p in pk if WATCH_RE.match(p.get('name') or '')]
    upg = r.tsv('m060_packages', 'upgradable.tsv')
    inv['security_updates'] = [(u.get('name'), u.get('installed'), u.get('candidate'), u.get('suites')) for u in upg if u.get('security') == 'yes']
    inv['other_updates'] = len(upg) - len(inv['security_updates'])
    inv['software_versions'] = [(x.get('name'), x.get('path'), x.get('version')) for x in r.tsv('m080_software', 'software_versions.tsv')]
    inv['app_versions'] = [(x.get('name'), x.get('path'), x.get('version')) for x in r.tsv('m080_software', 'app_versions.tsv')]
    inv['panels'] = r.json('m080_software', 'panels.json', default=[]) or []
    svc = r.json('m135_service_configs', 'services.json', default={}) or {}
    inv['services'] = [(s.get('service'), '运行中' if s.get('running') else '未运行', ', '.join(s.get('binaries') or [])) for s in svc.get('services') or []]
    inv['images'] = [(', '.join(i.get('tags') or []) or (i.get('id') or '')[:19], (i.get('created') or '')[:10],
                      ', '.join(e for e in i.get('env') or [] if re.match(r'^[A-Z0-9_]*VERSION=', e))[:120])
                     for i in r.json('m090_docker', 'images_in_use.json', default=[]) or []]
    py = r.tsv('m070_runtimes', 'python_packages.tsv')
    deps = lockfiles.collect_dependencies(r.root)
    inv['lang'] = {'python_packages': len(py),
                   'python_interpreters': sorted({(x.get('interpreter'), x.get('python_version')) for x in py}),
                   'npm_global': len(r.tsv('m070_runtimes', 'npm_global_packages.tsv')),
                   'app_dependencies': dict(collections.Counter(d[1] for d in deps)), 'lockfiles': sorted({d[0] for d in deps})}
    inv['certs'] = [(c.get('path'), c.get('subject'), c.get('notAfter')) for c in (r.json('m130_web', 'web_facts.json', default={}) or {}).get('certs') or []
                    if not c.get('error')]
    return inv


def render(inv):
    h = inv['host']
    out = ['# 服务器清单：{}'.format(h.get('hostname')), '']
    out.append('- 系统：{}（ID={} VERSION_ID={} 代号={}），内核 {}，架构 {}'.format(
        h.get('os'), h.get('os_id'), h.get('version_id'), h.get('codename'), h.get('kernel'), h.get('arch')))
    out.append('- 采集：{}，用户 {}（{}），采集器 v{}，包管理器 {}'.format(
        h.get('collected'), h.get('user'), 'root' if h.get('is_root') else '非 root，部分信息缺失', h.get('collector_version'),
        h.get('package_manager')))
    if h.get('review'):
        out.append('- 采集端脱敏 {redacted} 处；人工检查清单中的疑似残留 {possible_residual} 处'.format(**h['review']))
    out += ['', '## 1. 采集覆盖']
    bad = [m for m in inv['modules'] if m['status'] != 'ok']
    out.append('- 失败/超时模块：' + (', '.join('{}({}: {})'.format(m['id'], m['status'], ' '.join(m['error'])) for m in bad) or '无'))
    sec = inv['sections']
    out.append('- 含 [NOPERM] 的模块：' + (', '.join('{}×{}'.format(k, len(v['noperm'])) for k, v in sec.items() if v['noperm']) or '无'))
    errs = [(k, e) for k, v in sec.items() for e in v['error']]
    if errs:
        out.append('- 模块内部错误：' + '; '.join('{}: {}'.format(k, e[:120]) for k, e in errs[:10]))
    skips = [s for v in sec.values() for s in v['skip'] if '疑似密码' in s]
    if skips:
        out.append('- 按规则未复制的疑似密码/密钥文件 {} 个（见 review_before_sharing.txt）'.format(len(skips)))
    out += ['', '## 2. 对外暴露面（监听在所有接口/公网地址的端口）']
    out.append(md_table(['协议', '地址', '端口', '范围', '进程', '用户', '可执行文件', '常见用途'],
                        [(e['proto'], e['addr'], e['port'], e['exposure'], e['process'], e['user'] or '?', e['exe'] or '?', e['hint'])
                         for e in inv['exposed']]))
    if inv['container_ports']:
        out.append('容器发布到所有接口的端口（Docker 端口映射通常绕过 ufw/firewalld）：')
        out.append(md_table(['容器', '镜像', '宿主机', '容器端口'], [(c['container'], c['image'], c['host'], c['container_port'])
                                                                for c in inv['container_ports']]))
    if inv['services']:
        out.append('对外服务程序（m135，按进程名/常见配置位置识别）：')
        out.append(md_table(['服务', '状态', '程序'], inv['services']))
    if inv['panels']:
        out.append('管理面板/数据库工具：' + ', '.join('{}（{}）'.format(p.get('name'), ', '.join(p.get('paths') or [])) for p in inv['panels']))
    out += ['', '## 3. 关键软件版本', '软件包总数：{}'.format(inv['package_count'])]
    out.append(md_table(['包', '版本', '源码包'], inv['watch_packages'], limit=150))
    if inv['software_versions']:
        out.append('程序自报版本（可发现源码编译/手工安装；同名程序可能有多个）：')
        out.append(md_table(['软件', '路径', '版本'], inv['software_versions'], limit=80))
    if inv['app_versions']:
        out.append(md_table(['应用', '位置', '版本'], inv['app_versions']))
    out += ['## 4. 尚未安装的安全更新（来自本地软件源索引）',
            '安全仓库更新 {} 个，其他更新 {} 个。'.format(len(inv['security_updates']), inv['other_updates'])]
    out.append(md_table(['包', '当前', '可升级到', '仓库'], inv['security_updates'], limit=120))
    out.append('## 5. 容器与镜像')
    out.append(md_table(['容器', '镜像', '状态', '网络', '特权', '用户'],
                        [(c.get('name'), c.get('image'), c.get('state'), c.get('network_mode'), 'Y' if c.get('privileged') else '',
                          c.get('user') or '(默认 root)') for c in inv['containers']]))
    out.append(md_table(['使用中的镜像', '构建日期', '版本变量'], inv['images']))
    lang = inv['lang']
    out += ['## 6. 语言包与应用依赖',
            '- Python 包 {} 条（解释器: {}）'.format(lang['python_packages'], ', '.join('{} {}'.format(a, b) for a, b in lang['python_interpreters'][:10])),
            '- npm 全局包 {} 条'.format(lang['npm_global']),
            '- 依赖锁文件 {} 个：{}'.format(len(lang['lockfiles']), ', '.join('{} {}'.format(k, v) for k, v in lang['app_dependencies'].items()) or '无')]
    for lf in lang['lockfiles'][:40]:
        out.append('  - ' + lf)
    if inv['certs']:
        out += ['', '## 7. TLS 证书', md_table(['证书', '主体', '到期'], inv['certs'])]
    out += ['', '启发式检查线索见 `<主机名>-checks.md`（checks.py），漏洞比对见 `<主机名>-osv-summary.md`（osv_check.py）。', '']
    return '\n'.join(out)


def main():
    ap = argparse.ArgumentParser(description='整理服务器安全采集报告为事实清单')
    ap.add_argument('root', help='解压后的报告目录（含 report.txt 与 manifest.json）')
    ap.add_argument('-o', '--output', help='输出 Markdown 路径（默认 <root>/../<主机名>-inventory.md）')
    ap.add_argument('--json', help='同时输出 JSON')
    args = ap.parse_args()
    if not os.path.isfile(os.path.join(args.root, 'report.txt')):
        print('找不到 {}/report.txt'.format(args.root), file=sys.stderr)
        return 2
    inv = build(args.root)
    out = args.output or os.path.join(os.path.dirname(os.path.abspath(args.root)),
                                      '{}-inventory.md'.format(inv['host'].get('hostname') or 'host'))
    with open(out, 'w', encoding='utf-8') as f:
        f.write(render(inv))
    if args.json:
        with open(args.json, 'w', encoding='utf-8') as f:
            json.dump(inv, f, ensure_ascii=False, indent=1, default=list)
    print(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
