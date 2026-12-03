# -*- coding: utf-8 -*-
"""分析脚本共用的读取工具与常量。只读取解压后的报告目录，不联网、不执行报告中的任何内容。"""

import csv
import glob
import ipaddress
import json
import os
import re
import sys

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))

RISKY_PORTS = {
    21: 'FTP（明文认证）', 23: 'Telnet（明文）', 69: 'TFTP', 111: 'rpcbind', 135: 'MS-RPC', 139: 'NetBIOS/SMB',
    161: 'SNMP', 389: 'LDAP', 445: 'SMB', 512: 'rexec', 513: 'rlogin', 514: 'rsh/syslog', 873: 'rsync',
    888: '宝塔面板', 1080: 'SOCKS 代理', 1433: 'MSSQL', 1521: 'Oracle', 2049: 'NFS', 2222: 'SSH(备用)/面板',
    2375: 'Docker API（无 TLS，等同 root）', 2376: 'Docker API (TLS)', 2379: 'etcd', 2380: 'etcd peer',
    3000: 'Grafana/开发服务', 3128: 'Squid 代理', 3306: 'MySQL/MariaDB', 3389: 'RDP', 4369: 'Erlang epmd',
    5000: 'Docker Registry/开发服务', 5432: 'PostgreSQL', 5601: 'Kibana', 5672: 'RabbitMQ', 5900: 'VNC', 5901: 'VNC',
    5984: 'CouchDB', 6000: 'X11', 6379: 'Redis', 6443: 'Kubernetes API', 7000: '面板/开发服务', 7001: 'WebLogic',
    7500: 'frp 控制台', 7890: 'Clash 代理', 8000: '开发/管理服务', 8080: 'HTTP 代理/管理后台', 8081: '管理后台',
    8086: 'InfluxDB', 8161: 'ActiveMQ 控制台', 8388: 'Shadowsocks', 8443: 'HTTPS 管理后台', 8500: 'Consul',
    8848: 'Nacos', 8888: '宝塔/Jupyter', 9000: 'PHP-FPM/MinIO/管理后台', 9001: 'Supervisor/MinIO 控制台',
    9042: 'Cassandra', 9090: 'Prometheus/Cockpit', 9092: 'Kafka', 9100: 'node_exporter', 9200: 'Elasticsearch',
    9300: 'Elasticsearch 集群', 10000: 'Webmin', 10250: 'kubelet API', 10255: 'kubelet 只读', 11211: 'Memcached',
    15672: 'RabbitMQ 管理', 27017: 'MongoDB', 27018: 'MongoDB', 50070: 'Hadoop NameNode', 61616: 'ActiveMQ',
}
EXPOSURE_CN = {'all': '所有接口', 'public': '公网地址', 'private': '内网地址', 'local': '仅本机', 'unknown': '未知'}


def classify(addr):
    """监听地址 → all / public / private / local / unknown。"""
    a = (addr or '').strip('[]').split('%')[0]
    if a in ('0.0.0.0', '*', '::', ''):
        return 'all'
    if a.startswith('::ffff:'):
        a = a[7:]
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return 'unknown'
    if ip.is_loopback:
        return 'local'
    if ip.is_unspecified:
        return 'all'
    if ip.is_private or ip.is_link_local or ip in ipaddress.ip_network('100.64.0.0/10'):
        return 'private'
    return 'public'


class Report(object):
    """解压后的报告目录。所有读取都容忍文件缺失。"""

    def __init__(self, root):
        self.root = os.path.abspath(root)

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def text(self, *parts, default=None):
        try:
            with open(self.path(*parts), encoding='utf-8', errors='replace') as f:
                return f.read()
        except OSError:
            return default

    def json(self, *parts, default=None):
        t = self.text(*parts)
        if t is None:
            return default
        try:
            return json.loads(t)
        except ValueError:
            return default

    def tsv(self, *parts):
        t = self.text(*parts)
        if not t:
            return []
        return list(csv.DictReader(t.splitlines(), delimiter='\t', quoting=csv.QUOTE_NONE))

    def glob(self, pattern):
        return sorted(glob.glob(self.path(pattern)))

    def orig(self, saved_path, module_dir, prefix=''):
        """把保存的文件路径还原为服务器上的原始路径。"""
        rel = os.path.relpath(saved_path, self.path(module_dir))
        if prefix and rel.startswith(prefix):
            rel = rel[len(prefix):]
        return '/' + rel.lstrip('/')

    def config_file(self, server_path):
        """在各模块保存的副本中查找服务器上某个配置文件的内容（优先 /etc 归档）。"""
        rel = server_path.lstrip('/')
        cands = [self.path('m140_etc_configs', rel)] if server_path.startswith('/etc/') else []
        cands += glob.glob(self.path('m135_service_configs', '*', rel)) + glob.glob(self.path('m130_web', '*', rel))
        cands += [self.path('m030_ssh', rel), self.path('m010_system', rel), self.path('m050_firewall', rel)]
        for c in cands:
            if os.path.isfile(c):
                with open(c, encoding='utf-8', errors='replace') as f:
                    return f.read()
        return None

    def report_sections(self):
        """按模块切分 report.txt，统计 [NOPERM]/[ERROR] 等标记。"""
        mods = {}
        cur = None
        for line in (self.text('report.txt', default='') or '').splitlines():
            m = re.match(r'^## 模块 (m\d+_\w+) — (.*)$', line)
            if m:
                cur = m.group(1)
                mods[cur] = {'title': m.group(2), 'noperm': [], 'error': [], 'skip': [], 'note': []}
                continue
            if not cur:
                continue
            for tag, key in (('[NOPERM]', 'noperm'), ('[ERROR]', 'error'), ('[SKIP]', 'skip'), ('[NOTE]', 'note')):
                if tag in line:
                    mods[cur][key].append(line.strip())
        return mods


def md_table(header, rows, limit=200):
    if not rows:
        return '（无）\n'
    esc = lambda s: str('' if s is None else s).replace('|', '\\|').replace('\n', ' ')
    out = ['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)]
    out += ['| ' + ' | '.join(esc(c) for c in r) + ' |' for r in rows[:limit]]
    if len(rows) > limit:
        out.append('\n…共 {} 行，仅列出前 {} 行'.format(len(rows), limit))
    return '\n'.join(out) + '\n'


def strip_comments(text, chars='#;'):
    return '\n'.join(l for l in (text or '').splitlines() if l.strip() and l.strip()[0] not in chars)
