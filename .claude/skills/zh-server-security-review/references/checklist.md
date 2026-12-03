# 检查清单

采集端只采集事实，判断全部在分析端完成：`checks.py` 产出线索，Agent 依据下面的要点回到原始数据复核。
路径都相对于解压后的报告目录。`report.txt` 中的行首标记：`[NOPERM]` 权限不足、`[MISSING]` 组件不存在、
`[ERROR]` 采集出错、`[TRUNC]` 截断、`[SKIP]` 按规则未复制（疑似密码/密钥、二进制）、`[NOTE]` 采集说明。

## 数据地图

| 信息 | 位置 |
|---|---|
| 主机与采集概况、模块状态 | `manifest.json`、`report.txt` 开头、`review_before_sharing.txt` |
| 系统/内核/重启标记/sysctl/LSM/CPU 漏洞 | `m010_system/facts.json` |
| 账户、组、密码状态（无哈希）、sudoers、公钥指纹、~/.ssh 权限、用户登录脚本、登录记录 | `m020_users/accounts.json`、`groups.json`、`shadow_status.json`、`etc/sudoers*`、`authorized_keys.json`、`ssh_dirs.json`、`home/...`、`last.txt` |
| SSH 配置（含 Include）、sshd -T（root）、版本、主机密钥 | `m030_ssh/etc/ssh/...`、`sshd_-T.txt`、`ssh_facts.json` |
| 监听端口、连接、网卡、路由、DNS | `m040_network/listening.json`、`established.json`、`ss_*.txt`、`ip_addr.txt` |
| 防火墙规则与配置、安全软件状态 | `m050_firewall/firewall_facts.json`、`ufw_status.txt`、`iptables-save.txt`、`nft_ruleset.txt`、`etc/...` |
| 软件包、可升级/安全更新、软件源、自动更新、升级历史 | `m060_packages/packages.tsv`、`upgradable.tsv`、`apt_sources.json`、`pkg_facts.json`、`etc/apt/...`、`logs/...` |
| 语言运行时与全局包、镜像源 | `m070_runtimes/python_packages.tsv`、`npm_global_packages.tsv`、`config/...` |
| 服务端程序自报版本、面板、手工安装软件 | `m080_software/software_versions.tsv`、`app_versions.tsv`、`panels.json` |
| Docker/容器/镜像/compose | `m090_docker/docker_facts.json`、`containers_summary.json`、`containers_inspect_sanitized.json`、`images_in_use.json`、`compose/...` |
| 进程快照与详情（exe、cwd、cgroup、监听、已删除的库、所属软件包） | `m100_processes/process_details.json`、`snapshot_N.tsv`、`ps_eo.txt` |
| systemd 服务/定时器/自定义 unit、rc.local、supervisor 及其执行的脚本 | `m110_services/autostart.json`、`units/...`、`scripts/...`、`systemctl/...`、`init.d.tsv` |
| cron/anacron/at 及其执行的脚本 | `m120_cron/cron_jobs.json`、`etc/...`、`user-crontabs/...`、`scripts/...` |
| Web 服务器配置、PHP、Tomcat、证书、站点目录清单、CMS 版本文件、站点锁文件 | `m130_web/web_facts.json`、`nginx/...`、`apache/...`、`php/...`、`tomcat/...`、`webroots/NN.tsv`、`cms/...`、`lockfiles/...` |
| 其他对外服务（FTP/VPN/代理/隧道/邮件/DNS/数据库/缓存/MQ/面板等）及其配置 | `m135_service_configs/services.json`、`<服务>/...`、`from-cmdline/...` |
| /etc 完整归档（保留注释、已脱敏）与元数据 | `m140_etc_configs/etc/...`、`etc_listing.tsv`（含每个文件的处理方式） |
| 日志末尾（认证、Web 访问/错误、fail2ban、审计、FTP/VPN/邮件） | `m150_logs/logs/var/log/...`、`logs/journal_auth.log` |
| 文件树（元数据）与依赖锁文件原文 | `m160_filetree/tree.tsv`、`lockfiles/...` |
| SUID/SGID 与 capabilities | `m170_suid_caps/suid_sgid.tsv`、`file_caps.tsv` |

## 0. 入侵迹象（最先看，确认即 P0）

| 迹象 | 线索来源 | 复核方法 |
|---|---|---|
| 非 root 的 UID 0 账户、日志中的账户变更 | checks「入侵迹象」 | `accounts.json`、`m150_logs` 中的 useradd/usermod 记录 |
| 爆破后登录成功、陌生来源登录 | checks「入侵迹象」、「成功登录」统计 | 核对来源 IP 是否为管理员常用地址（`last.txt`） |
| authorized_keys 最近被修改/可被他人写 | checks | 指纹与注释是否认识、修改时间是否对得上运维记录 |
| `/etc/ld.so.preload`、`LD_PRELOAD` | checks | `m140_etc_configs/etc/ld.so.preload` 原文 |
| 进程可执行文件已删除、从 /tmp 或隐藏目录运行、伪装内核线程、nc/socat 监听、高 CPU | checks | `process_details.json` 中的 exe/cwd/cmdline/user；“已删除”也可能是升级后未重启 |
| 连接矿池/IRC 等可疑端口 | checks | `established.json` 中的进程与对端 |
| 自动执行项中的下载执行、base64、/dev/tcp、挖矿特征 | checks「自动执行项」 | 查看 `autostart.json`/`cron_jobs.json` 与复制的脚本原文 |
| 上传目录中的脚本、WebShell 式文件名、近期修改的 PHP/JSP | checks「入侵迹象」「Web」 | `m130_web/webroots/NN.tsv` 中的路径、属主、时间 |
| Web 日志中攻击特征请求返回 2xx | checks | `m150_logs/logs/...` 原始行；如 200 的 `/.env` 说明已泄露 |
| 临时目录中的可执行文件、隐藏目录 | checks | `tree.tsv` 中的属主（服务账户尤其可疑）与时间 |

> 发现入侵迹象时，建议先隔离/保全证据再清理、轮换所有凭据、从可信介质重建，而不是只删掉可疑文件。

## 1. 对外暴露面（决定其余问题的优先级）

- `listening.json`：`addr` 为 0.0.0.0/::/* 或公网 IP 的才可能对外；127.0.0.1/::1 原则上不对外。
  非 root 采集时其他用户的进程名为 `?`，用 `process_details.json`、`m110` 服务列表、`m135` 服务识别、`m090` 容器推断。
- 防火墙：checks「防火墙状态」+ `m050_firewall` 原始规则；非 root 时规则不可见，结论要保守。Docker 端口映射默认绕过 ufw。
- 容器发布到 0.0.0.0 的端口、`network_mode: host` 的容器；systemd socket 单元（如 `ssh.socket`）。
- 反向代理：`proxy_pass`/`ProxyPass` 会把仅本机监听的内部服务暴露到 80/443。
- 网卡直接持有公网 IP 还是在 NAT/负载均衡之后；云安全组不可见，相关结论都写明需要确认。

## 2. SSH 与远程登录

- checks「SSH 关键配置」由 `sshd -T`（root）或复制的配置推算；非 root 时 `sshd_config.d/*.conf` 可能读不到
  （cloud-init 常在这里设置密码登录），要标注不确定。
- 版本以 `packages.tsv` 中的 `openssh-server` 为准，用 OSV/发行版追踪页确认。
- 公网 SSH + 允许密码 + 持续爆破 + 无 fail2ban → P1；只允许密钥 → 暴力破解风险低。
- 其他远程入口：Telnet、VNC、RDP/xrdp、Webmin/Cockpit、各类面板（`m135`、`m080/panels.json`）。

## 3. Web 服务

- 配置要点（checks 已扫）：目录列表、alias 路径穿越、server-status/stub_status、Traefik insecure、
  PHP allow_url_include、PHP-FPM 对外监听（FastCGI 未授权 → RCE）、Tomcat AJP 与默认口令、证书、私钥权限。
- 站点目录：`.git`、`.env`、备份/导出、phpinfo、Adminer——能否被下载还要看 Web 服务器是否禁止隐藏文件、文件是否在 root 之下。
- CMS/框架/插件版本（checks 统计表）是第三方软件的重点：WordPress 插件、ThinkPHP、phpMyAdmin、Drupal 等，逐个检索漏洞。
- Web 日志统计用于判断是否正被针对性探测；2xx 命中要逐条核实。

## 4. 服务配置（未授权访问类）

checks「服务配置」覆盖：Redis 无密码/默认口令、MongoDB/Elasticsearch 无认证、memcached 对外、`pg_hba.conf` trust、
MySQL `skip-grant-tables`、NFS `no_root_squash`/`*`、Samba guest、FTP 匿名、rsync 无认证、SNMP 默认 community、
不安全的 xinetd 服务、hosts.equiv、开放邮件中继/DNS 递归/代理、frps 无 token、Transmission RPC 无认证。
复核时结合该服务是否在运行（`m135/services.json`）与端口暴露范围。

## 5. 容器

Docker API 监听 TCP（尤其无 TLS）→ P0；docker.sock 可写或被挂载进容器、`--privileged`、挂载宿主机敏感目录、
`--pid=host`、高危 capability、`unconfined` 是“容器被攻破 → 宿主机被控”的放大器，结合该容器是否对外服务定级。
旧镜像（构建一年以上）含大量旧系统库；对外服务的镜像应核对其应用版本（`images_in_use.json` 中的 env/labels）。

## 6. 软件与更新（第三方软件的主体）

- `upgradable.tsv` 的安全更新 + OSV summary：优先找与**对外组件**相关的（openssh、nginx、apache2、php、openssl、
  curl、glibc、docker/containerd/runc、数据库……）。
- 软件源索引过期、`trusted=yes`/`gpgcheck=0`、未启用自动安全更新、需要重启、进程仍加载已替换的旧库。
- 手工安装/编译的软件（`m080` 中 PATH 里的多个同名程序、`/usr/local`、`/opt`；checks 中“不属于软件包的程序”）
  不会随系统更新修补，单独检索其版本漏洞。

## 7. 账户与凭据

docker/lxd/disk 组成员等同 root；免密 sudo 与“可远程登录”组合时等同远程 root；私钥/凭据文件对所有用户可读；
无密码的可登录账户（root 采集时可见）。

## 8. 自动执行项与用户脚本

用户自写的脚本不做代码审查，只看：是否有明显恶意/持久化特征（checks 已扫 `autostart.json`、`cron_jobs.json`、
复制的脚本、`/etc/profile.d`、`update-motd.d`、`rc.local`、用户登录脚本）、是否以 root 执行却可被普通用户修改、
是否有不属于软件包的 init.d 脚本或 `@reboot` 任务。

## 9. 本地提权面（低优先级）

SUID/SGID（GTFOBins 类、不属于软件包）、高危 capability、内核参数、CPU 漏洞缓解、sudo/polkit/内核本地提权漏洞。
默认 P3；已被在野利用的本地提权给 P2（放大 Web 漏洞的后果）。

## 常见误报

- `/tmp` 下的可执行文件：解压的 Python/Node 包、浏览器、构建产物（看属主、时间、路径名）。
- 家目录隐藏目录中运行的程序：nvm、编辑器远程服务、CLI 工具（checks 已降为“信息”）。
- “可执行文件已删除”：软件包升级后服务未重启（同时说明补丁未生效）。
- PasswordAuthentication “默认开启”：非 root 采集时可能是 `sshd_config.d` 中的设置读不到。
- OSV 中“无修复版本”的发行版条目：多为发行版评估为可忽略/暂缓的问题。
- 开发者家目录中的锁文件依赖：不一定部署在线上。
- 容器内进程的命令行引用的配置路径在宿主机上不存在（`m135` 中显示 missing）。
