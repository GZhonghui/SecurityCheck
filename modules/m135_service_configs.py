# -*- coding: utf-8 -*-
"""对外提供服务的程序及其配置文件：FTP、VPN、代理/隧道、邮件、DNS、文件共享、远程桌面、数据库、缓存、
消息队列、监控、管理面板等（SSH 与 Web 服务器分别见 m030、m130）。

两种来源：
  1. 已知服务清单：按进程名判断是否在运行，按常见位置（含 /etc 之外的 /usr/local/etc、/opt、/www/server、
     用户家目录）查找配置文件；
  2. 进程命令行：root 与系统账户（uid < 1000）运行的进程，命令行参数中出现的配置文件路径
     （如 -c /opt/app/config.yaml、--spring.config.location=/opt/app/application.yml）。
配置文件脱敏后复制到 m135_service_configs/<服务>/...；疑似密码/密钥文件不复制。只采集，不判断。
"""

import os
import re

from . import _lib as L

TITLE = '对外服务程序与配置文件'

# (服务, 进程名列表, 配置文件 glob 列表；~ 表示各用户家目录)
SERVICES = [
    ('vsftpd', ['vsftpd'], ['/etc/vsftpd.conf', '/etc/vsftpd/*.conf', '/etc/vsftpd.user_list', '/etc/vsftpd/user_list']),
    ('proftpd', ['proftpd'], ['/etc/proftpd/*.conf', '/etc/proftpd/conf.d/*', '/usr/local/etc/proftpd.conf']),
    ('pure-ftpd', ['pure-ftpd'], ['/etc/pure-ftpd/conf/*', '/etc/pure-ftpd.conf', '/etc/pure-ftpd/pure-ftpd.conf',
                                  '/www/server/pure-ftpd/etc/pure-ftpd.conf']),
    ('openvpn', ['openvpn'], ['/etc/openvpn/*.conf', '/etc/openvpn/server/*.conf', '/etc/openvpn/client/*.conf',
                              '/etc/openvpn/*.ovpn', '/usr/local/etc/openvpn/*.conf']),
    ('wireguard', ['wg-quick', 'wireguard-go'], ['/etc/wireguard/*.conf', '/usr/local/etc/wireguard/*.conf']),
    ('ipsec', ['charon', 'charon-systemd', 'pluto', 'starter'], ['/etc/ipsec.conf', '/etc/ipsec.d/*.conf', '/etc/swanctl/swanctl.conf',
                                                                 '/etc/swanctl/conf.d/*', '/etc/strongswan.conf', '/etc/strongswan.d/*.conf']),
    ('l2tp-pptp', ['xl2tpd', 'pptpd'], ['/etc/xl2tpd/xl2tpd.conf', '/etc/pptpd.conf', '/etc/ppp/options*', '/etc/ppp/pptpd-options']),
    ('xray-v2ray-singbox', ['xray', 'v2ray', 'sing-box'], ['/usr/local/etc/xray/*.json', '/usr/local/etc/v2ray/*.json', '/etc/xray/*.json',
                                                           '/etc/v2ray/*.json', '/etc/sing-box/*.json', '/usr/local/etc/sing-box/*.json']),
    ('shadowsocks-trojan-hysteria', ['ss-server', 'ssserver', 'ss-manager', 'trojan', 'trojan-go', 'hysteria'],
     ['/etc/shadowsocks-libev/*.json', '/etc/shadowsocks*.json', '/etc/shadowsocks-rust/*.json', '/usr/local/etc/trojan/*.json',
      '/etc/trojan*/*.json', '/etc/hysteria/*.yaml', '/etc/hysteria/*.json']),
    ('frp', ['frps', 'frpc'], ['/etc/frp/*', '/usr/local/frp/*.ini', '/usr/local/frp/*.toml', '/opt/frp*/*.ini', '/opt/frp*/*.toml',
                               '/usr/local/etc/frp/*']),
    ('nps', ['nps', 'npc'], ['/etc/nps/conf/*.conf', '/usr/local/nps/conf/*.conf', '/opt/nps/conf/*.conf']),
    ('cloudflared-ngrok', ['cloudflared', 'ngrok'], ['/etc/cloudflared/config.y*ml', '/usr/local/etc/cloudflared/config.y*ml',
                                                     '/etc/ngrok/*.yml', '~/.config/ngrok/ngrok.yml', '~/.cloudflared/config.y*ml']),
    ('tailscale-zerotier', ['tailscaled', 'zerotier-one'], []),
    ('proxy', ['squid', 'tinyproxy', 'privoxy', 'danted', 'sockd', '3proxy', 'gost', 'clash', 'mihomo'],
     ['/etc/squid/squid.conf', '/etc/squid/conf.d/*', '/etc/tinyproxy/tinyproxy.conf', '/etc/tinyproxy.conf', '/etc/privoxy/config',
      '/etc/danted.conf', '/etc/sockd.conf', '/etc/3proxy.cfg', '/etc/3proxy/3proxy.cfg', '/etc/clash/config.yaml',
      '/etc/mihomo/config.yaml', '~/.config/clash/config.yaml']),
    ('postfix', ['postfix', 'master', 'smtpd'], ['/etc/postfix/main.cf', '/etc/postfix/master.cf']),
    ('exim', ['exim4', 'exim'], ['/etc/exim4/update-exim4.conf.conf', '/etc/exim4/exim4.conf.localmacros', '/etc/exim/exim.conf']),
    ('dovecot', ['dovecot'], ['/etc/dovecot/dovecot.conf', '/etc/dovecot/conf.d/*.conf', '/etc/dovecot/local.conf']),
    ('dns', ['named', 'dnsmasq', 'unbound', 'pdns_server', 'coredns'],
     ['/etc/bind/named.conf*', '/etc/named.conf', '/etc/named/*.conf', '/etc/dnsmasq.conf', '/etc/dnsmasq.d/*',
      '/etc/unbound/unbound.conf', '/etc/unbound/unbound.conf.d/*', '/etc/powerdns/pdns.conf', '/etc/coredns/Corefile']),
    ('samba', ['smbd', 'nmbd'], ['/etc/samba/smb.conf']),
    ('nfs', ['nfsd', 'rpc.mountd', 'rpcbind'], ['/etc/exports', '/etc/exports.d/*']),
    ('rsyncd', ['rsync'], ['/etc/rsyncd.conf', '/etc/rsyncd/*.conf']),
    ('snmpd', ['snmpd'], ['/etc/snmp/snmpd.conf', '/etc/snmp/snmpd.local.conf']),
    ('remote-desktop', ['xrdp', 'xrdp-sesman', 'Xvnc', 'x11vnc', 'Xtigervnc', 'vncserver', 'websockify', 'guacd'],
     ['/etc/xrdp/xrdp.ini', '/etc/xrdp/sesman.ini', '/etc/tigervnc/*', '/etc/vnc.conf', '/etc/guacamole/*.properties',
      '/etc/guacamole/user-mapping.xml', '~/.vnc/config']),
    ('inetd', ['xinetd', 'inetd'], ['/etc/xinetd.conf', '/etc/xinetd.d/*', '/etc/inetd.conf']),
    ('mysql-mariadb', ['mysqld', 'mariadbd', 'mysqld_safe'],
     ['/etc/mysql/my.cnf', '/etc/mysql/*.cnf', '/etc/mysql/conf.d/*', '/etc/mysql/mysql.conf.d/*', '/etc/mysql/mariadb.conf.d/*',
      '/etc/my.cnf', '/etc/my.cnf.d/*', '/www/server/mysql/my.cnf', '/usr/local/mysql/my.cnf', '/usr/local/etc/my.cnf']),
    ('postgresql', ['postgres', 'postmaster'], ['/etc/postgresql/*/main/*.conf', '/var/lib/pgsql/data/*.conf',
                                                '/var/lib/pgsql/*/data/*.conf', '/var/lib/postgresql/*/main/*.conf']),
    ('redis-valkey', ['redis-server', 'valkey-server', 'keydb-server'],
     ['/etc/redis/*.conf', '/etc/redis.conf', '/etc/valkey/*.conf', '/www/server/redis/redis.conf', '/usr/local/redis/*.conf',
      '/usr/local/etc/redis.conf', '/etc/keydb/*.conf']),
    ('mongodb', ['mongod', 'mongos'], ['/etc/mongod.conf', '/etc/mongodb.conf', '/usr/local/etc/mongod.conf']),
    ('elasticsearch-opensearch-kibana', ['elasticsearch', 'opensearch', 'kibana'],
     ['/etc/elasticsearch/*.yml', '/etc/opensearch/*.yml', '/etc/kibana/kibana.yml', '/usr/share/elasticsearch/config/*.yml']),
    ('memcached', ['memcached'], ['/etc/memcached.conf', '/etc/sysconfig/memcached']),
    ('couchdb-influxdb-clickhouse', ['couchdb', 'beam.smp', 'influxd', 'clickhouse-server'],
     ['/opt/couchdb/etc/local.ini', '/opt/couchdb/etc/local.d/*', '/etc/influxdb/*.conf', '/etc/influxdb/*.toml',
      '/etc/clickhouse-server/config.xml', '/etc/clickhouse-server/config.d/*', '/etc/clickhouse-server/users.xml',
      '/etc/clickhouse-server/users.d/*']),
    ('message-queue', ['rabbitmq-server', 'kafka', 'mosquitto', 'nats-server', 'emqx'],
     ['/etc/rabbitmq/*', '/etc/kafka/*.properties', '/opt/kafka*/config/server.properties', '/etc/mosquitto/mosquitto.conf',
      '/etc/mosquitto/conf.d/*', '/etc/nats-server.conf', '/etc/emqx/*.conf']),
    ('coordination', ['etcd', 'consul', 'nomad', 'vault', 'zookeeper', 'nacos'],
     ['/etc/etcd/*', '/etc/default/etcd', '/etc/consul.d/*', '/etc/nomad.d/*', '/etc/vault.d/*', '/etc/zookeeper/conf/*',
      '/opt/zookeeper*/conf/zoo.cfg', '/opt/nacos/conf/application.properties', '/usr/local/nacos/conf/application.properties']),
    ('object-storage-registry', ['minio', 'registry', 'seaweedfs'], ['/etc/default/minio', '/etc/docker/registry/config.yml']),
    ('monitoring', ['grafana-server', 'grafana', 'prometheus', 'alertmanager', 'node_exporter', 'zabbix_server', 'zabbix_agentd',
                    'zabbix_agent2', 'netdata'],
     ['/etc/grafana/grafana.ini', '/etc/prometheus/*.yml', '/etc/default/prometheus*', '/etc/zabbix/*.conf',
      '/etc/netdata/netdata.conf']),
    ('ci-devops', ['gitlab-workhorse', 'puma', 'jenkins', 'gitea', 'forgejo', 'drone-server', 'harbor-core'],
     ['/etc/gitlab/gitlab.rb', '/etc/default/jenkins', '/etc/sysconfig/jenkins', '/var/lib/jenkins/config.xml',
      '/etc/gitea/app.ini', '/var/lib/gitea/custom/conf/app.ini']),
    ('panels', ['miniserv.pl', 'BT-Panel', 'BT-Task', '1panel', 'cockpit-ws'],
     ['/etc/webmin/miniserv.conf', '/etc/webmin/config', '/etc/cockpit/cockpit.conf', '/www/server/panel/data/port.pl',
      '/www/server/panel/data/admin_path.pl', '/www/server/panel/data/limitip.conf', '/www/server/panel/data/domain.conf',
      '/www/server/panel/data/ssl.pl', '/www/server/panel/data/basic_auth.json']),
    ('dev-servers', ['code-server', 'jupyter-lab', 'jupyter-notebook', 'jupyter-server', 'filebrowser', 'syncthing', 'transmission-daemon',
                     'aria2c', 'qbittorrent-nox'],
     ['~/.config/code-server/config.yaml', '~/.jupyter/jupyter_*_config.py', '~/.jupyter/jupyter_*_config.json',
      '/etc/transmission-daemon/settings.json', '/var/lib/transmission-daemon/info/settings.json', '~/.aria2/aria2.conf',
      '/etc/aria2/aria2.conf']),
    ('voip-turn', ['turnserver', 'asterisk'], ['/etc/turnserver.conf', '/etc/coturn/turnserver.conf']),
]
CONFIG_FLAG = re.compile(r'^(-c|-f|-C|--config|-config|--conf|-conf|--config-file|--configfile|--cfg|--defaults-file|'
                         r'--settings|--properties|--rcfile|-cfg)$')
CONFIG_EXT = re.compile(r'\.(conf|cfg|cnf|ini|json|ya?ml|toml|xml|properties|env\.example|rb|lua|hcl)$', re.I)


def _expand(pattern, homes):
    if pattern.startswith('~/'):
        return [p for _, _, h in homes for p in L.existing([os.path.join(h, pattern[2:])])]
    return L.existing([pattern])


def _processes():
    out = []
    try:
        pids = [p for p in os.listdir('/proc') if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        raw = L.try_read('/proc/{}/cmdline'.format(pid), max_bytes=64 * L.KB)
        if not raw:
            continue
        argv = [a for a in raw.split('\x00') if a]
        if not argv:
            continue
        m = re.search(r'^Uid:\s+(\d+)', L.try_read('/proc/{}/status'.format(pid), max_bytes=8 * L.KB) or '', re.M)
        comm = (L.try_read('/proc/{}/comm'.format(pid)) or '').strip()
        out.append({'pid': int(pid), 'uid': int(m.group(1)) if m else -1, 'comm': comm, 'argv': argv,
                    'names': {comm, os.path.basename(argv[0]).rstrip(':')}})
    return out


def _config_args(argv):
    paths = []
    for i, a in enumerate(argv[1:], 1):
        cand = []
        if CONFIG_FLAG.match(a) and i + 1 < len(argv):
            cand.append(argv[i + 1])
        if '=' in a:
            k, v = a.split('=', 1)
            for part in v.split(','):
                part = part[len('file:'):] if part.startswith('file:') else part
                if part.startswith('/') and (CONFIG_EXT.search(part) or re.search(r'(?i)conf|config', k)):
                    cand.append(part)
        if a.startswith('/') and CONFIG_EXT.search(a):
            cand.append(a)
        for c in cand:
            if c.startswith('/') and c not in paths:
                paths.append(c)
    return paths


def collect(ctx):
    rep = L.Report()
    files = L.Files(max_total=96 * L.MB)
    max_b = int(ctx.opt('max_file_bytes', 1 * L.MB))
    homes = L.home_dirs()
    procs = _processes()
    results = []
    copied = set()

    def copy(service, path):
        if path in copied:
            return 'copied'
        if not os.path.isfile(path):
            return 'missing'
        err = files.copy(path, name=service + path, max_bytes=max_b)
        if err is None:
            copied.add(path)
            return 'copied'
        return err

    with rep.guard('已知服务'):
        rep.h('对外服务程序（按进程名识别是否运行，按常见位置查找配置）')
        rows = []
        for service, pnames, pats in SERVICES:
            running = [p for p in procs if p['names'] & set(pnames)]
            bins = [L.which(n) for n in pnames if L.which(n)]
            configs = []
            for pat in pats:
                for path in _expand(pat, homes):
                    if os.path.isdir(path):
                        continue
                    configs.append({'path': path, 'meta': L.stat_dict(path, follow=True), 'status': copy(service, path)})
            if not (running or bins or configs):
                continue
            results.append({'service': service, 'process_names': pnames, 'binaries': bins,
                            'running': [{'pid': p['pid'], 'uid': p['uid'], 'cmdline': L.redact_argv(p['argv'])[:500]} for p in running[:10]],
                            'configs': configs})
            rows.append((service, '运行中 {} 个进程'.format(len(running)) if running else '未运行', ', '.join(bins) or '-',
                         len([c for c in configs if c['status'] == 'copied']), len(configs)))
        rep.table(['服务', '进程', '程序', '已复制配置', '找到配置'], rows)

    with rep.guard('进程命令行中的配置文件'):
        rep.h('root 与系统账户进程命令行中引用的配置文件')
        refs = []
        for p in procs:
            if p['uid'] < 0 or p['uid'] >= 1000:
                continue
            for path in _config_args(p['argv']):
                if L.is_secret_path(path):
                    status = '[SKIP] 疑似密码/密钥文件'
                    files.skips.append((path, '疑似密码/密钥文件'))
                else:
                    status = copy('from-cmdline', path)
                refs.append({'pid': p['pid'], 'uid': p['uid'], 'comm': p['comm'], 'path': path, 'status': status,
                             'meta': L.stat_dict(path, follow=True)})
                if len(refs) >= 300:
                    break
        rep.table(['PID', '进程', '配置文件', '状态'], [(r['pid'], r['comm'], r['path'], r['status']) for r in refs], max_rows=100)

    files.add_json('services.json', {'services': results, 'cmdline_configs': refs})
    rep.add('')
    rep.add('详情见 m135_service_configs/services.json；配置文件按服务保存在 m135_service_configs/<服务>/...')
    files.report_skips(rep)
    return rep.text(), files.result()
