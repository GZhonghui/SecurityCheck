# SecurityCheck

安全检查：服务器安全信息采集（采集脚本）+ 离线分析（Claude Code skill）。

把“检查服务器安全”拆成两步，让 Agent 不需要登录服务器、也不需要拿到 SSH 密钥：

1. **采集（项目根目录的 `collect.py` + `modules/`，在服务器上运行）**：只读的 Python 脚本收集与安全相关的信息，打包成一个 zip。
   **采集端只采集、不分析**：除了复制文件、整理格式（命令输出转成 TSV/JSON）、脱敏和主动等待（进程快照间隔）之外
   不做任何判断，逻辑简单，通常几十秒内结束。
2. **分析（在另一台机器上）**：把 zip 交给 Claude Code 的 `/zh-server-security-review` skill
   （位于本项目 `.claude/skills/zh-server-security-review/`，在本项目目录中启动 Claude Code 即可使用）。所有判断都在那里完成：启发式检查、
   OSV/CISA KEV 漏洞比对、近期安全新闻，输出聚焦“外部风险”（被远程登录、信息泄露、远程代码执行）的报告。

- 只需要 Python ≥ 3.6 标准库，无第三方依赖（`requirements.txt` 为空）；只支持 Linux。启动时检查 Python 版本。
- zip 只交给用户本人、只使用一次，因此采集得比较全：`/etc` 下的文本配置整体打包、会被自动执行的脚本
  （cron、systemd、rc.local、supervisor 引用的脚本，各用户的登录脚本）也直接复制；只有密码类文件不复制。
- 脚本可能被放到任何机器上：文件、目录、命令都可能不存在，一律先判断或捕获异常后继续，不会因此失败。

## 目录结构

```
SecurityCheck/
├── collect.py            采集：启动脚本（发现并依次运行模块、实时日志、汇总输出 zip、生成人工检查清单）
├── modules/              采集：_lib.py（共用的只读工具：带超时的命令执行、限量读文件、脱敏、敏感文件识别、
│                               文本/文件接口）+ 18 个采集模块 mNNN_*.py（按文件名顺序运行）
├── version.txt           版本号（年.月.字母，如 2026.12.a）：采集时写入日志、报告、manifest 与 zip 文件名
├── tests/                采集端测试
├── requirements.txt      空：无第三方依赖
├── README.md
└── .claude/skills/zh-server-security-review/    分析：Claude Code skill
    ├── SKILL.md          分析流程与规则
    ├── scripts/          extract_report.py、inventory.py、checks.py、osv_check.py、lockfiles.py、common.py
    ├── references/       检查清单、漏洞公告与新闻来源
    ├── assets/           报告模板
    └── tests/            分析脚本测试
```

部署到服务器时只需要 `collect.py`、`modules/` 和 `version.txt` 三项，skill 与测试不需要上传。
漏传 `version.txt` 不影响采集，但版本号会记为 `unknown`。

## 使用

```bash
# 1. 只把采集端（collect.py、modules/ 与 version.txt）复制到服务器
ssh user@server mkdir -p /tmp/securitycheck
scp -r collect.py modules version.txt user@server:/tmp/securitycheck/
# 或: tar czf securitycheck.tgz collect.py modules version.txt，传到服务器后解压

# 2. 在服务器上运行（普通用户即可；-B 避免生成 .pyc）
cd /tmp/securitycheck
python3 -B collect.py                 # 输出到 collect.py 所在目录: <用户>@<主机名>_<unix 时间戳>_<版本号>.zip（权限 0600）
python3 -B collect.py -o ~/reports/   # 指定输出目录或 .zip 路径

# 3. 取回 zip，先人工检查（见下一节），再在本项目目录中启动 Claude Code 分析：
#    /zh-server-security-review ./ops@web1_1796293883_2026.12.a.zip
```

脚本本身**不会提权**。以普通用户运行时，`/etc/shadow`、sudoers、防火墙规则、其他用户的进程细节、部分日志等
无法读取，报告中以 `[NOPERM]` 标出，分析时列为“覆盖缺口”。是否以 root 身份运行由管理员自行决定：
root 下信息更完整，模块仍然只读，密码类文件同样不复制、文本同样脱敏。

### 交给分析前的人工检查

采集端会尽量脱敏，但规则不可能覆盖所有格式。zip 根目录下的 `review_before_sharing.txt` 列出：

1. 按规则**没有复制**的疑似密码/密钥文件（shadow、私钥、`*.key`、`*secret*`、htpasswd 等，只记录了路径与元数据）；
2. 每个文件中被替换为 `<REDACTED>` 的处数；
3. **含敏感关键词但未被脱敏的行**（`key = value` 形式、私钥头、密码哈希等），请逐条确认没有真实口令。

运行结束时日志也会提示这两个数字。注意：采集端会**故意保留** `admin`、`public`、`foobared`、`tomcat` 等
常见默认口令的原值，便于分析端发现“使用默认口令”的问题——这些本身就是要修复的风险。

### 常用参数（`python3 collect.py -h` 查看全部）

| 参数 | 默认 | 说明 |
|---|---|---|
| `-o PATH` | `collect.py` 所在目录 | 输出目录或 `.zip` 文件路径（已存在则拒绝覆盖；目录不可写时提示改用 `-o`） |
| `--list` | | 列出所有模块 |
| `--only a,b` / `--skip a,b` | | 只运行/跳过某些模块（可写 `m060_packages` 或 `packages`） |
| `--timeout N` | 300 | 单个模块的超时秒数，超时的模块被终止，后续模块继续 |
| `--days N` | 7 | journal 认证日志的导出天数（分析端也用它判断“近期修改”） |
| `--snapshots N` `--interval S` | 3, 2.0 | 进程快照次数与间隔 |
| `--tree-roots a,b` | 见下文 | 文件树扫描的根目录（覆盖默认列表） |
| `--tree-depth N` `--tree-max-entries N` | 6, 100000 | 文件树深度与条目上限 |
| `--log-mb N` | 8 | 每个日志文件保存末尾多少 MB |
| `--max-file-kb N` | 1024 | 单个配置文件最多保存多少 KB |
| `--deep` | 关 | 更耗时的采集：软件包文件完整性校验（`dpkg --verify`/`rpm -Va`）、全盘 SUID 扫描、额外导出 journal 认证日志 |
| `--no-nice` | | 默认会把自身调度优先级降低（nice +10），此参数关闭 |
| `-q` / `-v` | | 不输出日志 / 输出模块调试信息 |

运行时实时输出日志（模块开始、结束、状态、用时、输出大小）：

```
[2026-12-03 12:31:23] 采集开始  版本=2026.12.a  主机=web1  用户=ops(uid=1000, 非root)  Python=3.12.3  模块数=18
[2026-12-03 12:31:23] [01/18] 开始 m010_system (系统版本与基础信息)
[2026-12-03 12:31:23] [01/18] 成功 m010_system  用时 0.19s  文本 4.6KB  文件 17 个/7.5KB
...
[2026-12-03 12:31:48] 采集结束: 成功 18  总用时 24.9s
[2026-12-03 12:31:48] 已生成: /tmp/securitycheck/ops@web1_1796293883_2026.12.a.zip (1.6MB)
[2026-12-03 12:31:48] 请人工检查: 已脱敏 110 处，含敏感关键词但未脱敏的行 13 处——交给分析前请先阅读 zip 内的 review_before_sharing.txt
```

## 输出

zip（权限 0600）中只有一个顶层目录：

```
<用户>@<主机名>_<unix 时间戳>_<版本号>/
├── report.txt                 所有模块的文本输出：开头是采集脚本版本、主机概况与模块执行汇总；之后每个模块一节，
│                              用横线分隔，标题注明模块名
├── review_before_sharing.txt  交给分析前的人工检查清单
├── manifest.json              采集脚本版本（version 字段）、主机信息、运行参数、各模块状态/用时/错误/保存的文件、脱敏统计
├── collector.log              本次运行日志
└── <模块名>/...                各模块保存的文件（配置副本、清单、快照、结构化 JSON/TSV）
```

`report.txt` 只记录事实，行首标记：`[NOPERM]` 权限不足、`[MISSING]` 命令或组件不存在、`[ERROR]` 采集出错、
`[TRUNC]` 内容被截断、`[SKIP]` 按规则未复制（疑似密码/密钥、二进制）、`[NOTE]` 关于采集本身的说明。

## 模块

| 模块 | 采集内容 | 主要文件 |
|---|---|---|
| m010_system | 发行版、内核、虚拟化、NTP、磁盘、/boot 中的内核、reboot-required、CPU 漏洞缓解状态、内核参数、AppArmor/SELinux、内核模块 | `facts.json` |
| m020_users | 账户、组、密码状态（只有状态不含哈希）、sudoers、authorized_keys（只记指纹）、~/.ssh 权限、**各用户登录脚本**（.bashrc/.profile 等）、last/lastb/lastlog | `accounts.json`、`groups.json`、`shadow_status.json`、`authorized_keys.json`、`home/...` |
| m030_ssh | sshd 版本、配置文件（展开 Include 的全部文件）、`sshd -T`（root）、socket 激活、主机公钥指纹与私钥权限 | `ssh_facts.json`、`etc/ssh/...` |
| m040_network | 监听端口（ss→netstat→/proc 回退）、TCP 连接、网卡、路由、DNS、hosts | `listening.json`、`established.json` |
| m050_firewall | ufw/firewalld/nftables/iptables 规则与配置（内核模块已加载时才列规则）、fail2ban/CrowdSec/auditd/杀软等的状态 | `firewall_facts.json`、规则文件 |
| m060_packages | dpkg/rpm/apk/pacman 全量清单（含源码包名）、可升级列表、软件源与密钥、自动更新配置、升级历史、snap/flatpak | `packages.tsv`、`upgradable.tsv`、`apt_sources.json`、`pkg_facts.json` |
| m070_runtimes | Python 解释器与包、pip/conda/uv 源、Node 与全局 npm 包、npm/yarn/pnpm 源、其他运行时版本 | `python_packages.tsv`、`npm_global_packages.tsv` |
| m080_software | 常见服务端软件的自报版本（PATH 中所有同名程序）、Tomcat/Jenkins/ES/log4j/GitLab 版本、按路径识别的面板、手工安装软件 | `software_versions.tsv`、`panels.json` |
| m090_docker | socket 权限、daemon 配置与 dockerd 参数、版本/信息、容器（脱敏后的 inspect）、镜像、compose 文件、Podman、K8s 凭据权限 | `docker_facts.json`、`containers_summary.json`、`images_in_use.json` |
| m100_processes | 多次进程快照、每个进程的 exe/cwd/cgroup/监听端口/已删除的库/所属软件包 | `snapshot_N.tsv`、`process_details.json` |
| m110_services | systemd 服务/定时器/socket、自定义与用户级 unit、rc.local、init.d、supervisor，以及它们**执行的文本脚本** | `autostart.json`、`units/...`、`scripts/...` |
| m120_cron | 系统/用户 crontab、cron.* 目录、anacron、at，以及任务**执行的文本脚本**与其属主权限 | `cron_jobs.json`、`scripts/...` |
| m130_web | nginx/Apache（递归 include）、Caddy、Traefik、HAProxy、PHP/PHP-FPM、Tomcat 配置；证书信息与私钥权限；站点目录元数据清单；CMS/插件版本声明文件；站点锁文件 | `web_facts.json`、`webroots/NN.tsv`、`cms/...` |
| m135_service_configs | **对外服务程序及其配置**：FTP、VPN、代理/隧道、邮件、DNS、文件共享、远程桌面、数据库、缓存、MQ、监控、面板等；含 /etc 之外的位置与进程命令行引用的配置 | `services.json`、`<服务>/...` |
| m140_etc_configs | **/etc 完整归档**（保留注释、脱敏；密码类文件、二进制、CA 证书包等不复制）+ 每个条目的元数据与处理方式 | `etc/...`、`etc_listing.tsv` |
| m150_logs | 认证日志、Web 访问/错误日志、fail2ban/审计/FTP/VPN/邮件日志的末尾（脱敏）；读不到认证日志时导出 journal | `logs/...` |
| m160_filetree | 带过滤的文件树（元数据）+ 依赖锁文件原文（package-lock、composer.lock、requirements 等） | `tree.tsv`、`lockfiles/...` |
| m170_suid_caps | SUID/SGID 与文件 capabilities 清单（含所属软件包） | `suid_sgid.tsv`、`file_caps.tsv` |

文件树默认扫描：`/home /root /opt /srv /var/www /usr/local /tmp /var/tmp /dev/shm /data /www /app /var/opt /mnt`；
跳过 `.git`、`node_modules`、虚拟环境、各类缓存、Docker/Podman 存储目录（在 `tree.tsv` 中标为 `[未展开]`），
不跟随符号链接，不进入网络文件系统（NFS/CIFS/sshfs…）与伪文件系统。

## 安全约束与实现方式

| 约束 | 实现 |
|---|---|
| 只采集、不分析 | 模块只输出事实（复制、格式整理、脱敏）；所有风险判断在分析端 `checks.py` 等脚本中 |
| 禁止 sudo / 提权 | `_lib.run()` 拒绝执行 sudo/su/pkexec/doas 等 |
| 禁止写文件 | 模块只通过返回值交出结果；启动脚本只写输出 zip；不生成 `__pycache__`；子进程关闭 npm 日志、禁用 apt 缓存文件；`java` 加 `-XX:-UsePerfData`；不运行 npm/pip/dnf/yum/`pro` 等会写日志或缓存的命令 |
| 禁止修改系统状态 | 只执行只读命令；iptables/nft 仅在内核模块已加载时执行，用 `iptables-save` 代替会持有 xtables 锁的 `iptables -S`；读文件尽量用 `O_NOATIME` |
| 禁止联网 | 不做 DNS 查询；Docker 只连本机 unix socket；禁用 HashiCorp checkpoint、Go 工具链下载、Deno 更新检查；不运行 rustup 代理、`pro status`、`dnf check-update` |
| 禁止独占/影响其他进程 | 不加文件锁；读文件非阻塞并先确认是普通文件；外部命令有超时、独立进程组，超时整组终止；自身 `nice +10` |
| 控制内容大小 | 单文件 1MB、日志 8MB 末尾、文件树条目上限；敏感文件只看元数据；Python 包靠扫描 `dist-info` 目录名 |
| 不复制密码、脱敏 | `is_secret_path` 排除 shadow、私钥、`*.key`、`*secret*`、htpasswd、keytab、NetworkManager 连接等；文本中的密码/令牌/私钥块/URL 口令/密码哈希/已知令牌格式替换为 `<REDACTED>`；依赖锁文件只做最小脱敏（避免把 `js-tokens` 之类的包名版本当成口令）；容器环境变量只保留无害变量 |
| 找不到文件/命令不失败 | 读取一律容错；每段采集用 `guard()` 包住；模块在独立子进程运行，异常/崩溃/超时只影响自己 |

用 `strace` 跟踪完整采集过程的验证结果（Ubuntu 24.04、非 root）：唯一被写入/创建的文件是输出 zip；
没有任何 IPv4/IPv6 连接（只连接了本机 dbus、docker、snapd、systemd-userdb、nscd 的 unix socket）。

已知、可接受的副作用：

- `crontab -l`（读取当前用户 crontab 的唯一途径）会让 cron 在系统日志中记一条 `LIST` 审计记录。
- `apt list --upgradable` 在禁用缓存文件时，libapt 会在 `/tmp` 用 `O_TMPFILE` 创建匿名临时文件——没有文件名、进程结束即释放。
- `systemctl`、`timedatectl` 等通过 dbus 查询 systemd，属正常的只读查询。

## 实测环境

| 环境 | 用户 | 结果 |
|---|---|---|
| Ubuntu 24.04，Python 3.11 / 3.12 | 普通用户 | 18 个模块全部成功，约 25 秒，zip 约 1.6MB |
| Docker `python:3.6-slim`（Debian，Python 3.6.15，缺少 ss/ip/systemctl 等命令，断网） | root、uid 1000 | 18 个模块全部成功，无内部错误 |
| Docker `python:3.12-alpine`（musl、apk、busybox，断网） | root | 18 个模块全部成功，无内部错误 |

## 新增模块

在 `modules/` 下新建 `mNNN_name.py`（`NNN` 决定运行顺序），实现：

```python
from . import _lib as L

TITLE = '模块标题'

def collect(ctx):
    rep = L.Report()          # 文本接口：只写事实，不写判断
    files = L.Files()         # 文件接口
    with rep.guard('某项采集'):           # 出错只记录 [ERROR]，不中断模块
        rep.cmd('标题', ['some-cmd', '--list'])           # 执行只读命令并记录（带超时、脱敏、命令不存在时记 [MISSING]）
        rep.file('标题', '/etc/some.conf')                # 读取并记录文件（文件不存在时记录后继续）
        files.copy('/etc/some.conf', name='etc/some.conf')  # 复制：疑似密码/密钥文件与二进制文件自动跳过
        files.add_json('facts.json', {...})              # 结构化事实，供分析端读取
    files.report_skips(rep)            # 把跳过的敏感文件写进报告，汇总到人工检查清单
    return rep.text(), files.result()   # text: str；files: [(文件名, bytes), ...]
```

`ctx` 提供：`ctx.opt(name, default)`（命令行参数）、`ctx.is_root`、`ctx.username`、`ctx.hostname`、
`ctx.time_left()`（距模块超时的剩余秒数，耗时模块应据此提前收尾）。模块在 fork 出的子进程中运行，
抛异常、崩溃或超时都只影响自己。需要新的判断规则时，加在分析端（`.claude/skills/zh-server-security-review/scripts/checks.py`），不要加在模块里。

## 测试

在项目根目录下：

```bash
python3 -B -m unittest discover -s tests -v                                          # 采集端
python3 -B -m unittest discover -s .claude/skills/zh-server-security-review/tests -v   # 分析脚本
```

采集端 26 个测试：用临时目录中的假模块验证模块异常/直接退出/超时/返回值不合法时后续模块照常运行、读取不存在的文件与命令不抛异常、
zip 命名与结构、文件名安全化、版本号读取（含缺少 version.txt 时照常采集）、人工检查清单、输出权限 0600、不生成字节码；以及敏感文件识别、各脱敏模式、外部命令封装。
分析脚本 14 个测试：恶意 zip（路径穿越、绝对路径、符号链接、多个顶层目录）被拒绝、CVSS 计算、OSV 生态映射、
锁文件解析，以及用一个假报告目录验证清单与启发式检查能识别出埋入的问题。
