# 漏洞公告与新闻来源

按可信度从高到低使用。引用时给出具体页面链接。

## 漏洞数据库与发行版追踪（判断“已装版本是否受影响”）

| 来源 | 链接模板 | 用途 |
|---|---|---|
| OSV | `https://osv.dev/vulnerability/<ID>` | `osv_check.py` 的数据来源，聚合发行版与语言生态公告 |
| Ubuntu CVE 追踪 | `https://ubuntu.com/security/CVE-YYYY-NNNNN`，公告 `https://ubuntu.com/security/notices` | 各 Ubuntu 版本的修复状态与修复版本（含 Pro/ESM） |
| Debian 安全追踪 | `https://security-tracker.debian.org/tracker/CVE-YYYY-NNNNN` | 各 Debian 版本修复状态；DSA/DLA 公告 |
| Red Hat | `https://access.redhat.com/security/cve/CVE-YYYY-NNNNN` | RHEL/CentOS/Rocky/Alma 的修复状态 |
| Alpine | `https://security.alpinelinux.org/` | Alpine secdb |
| NVD | `https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNNN` | 上游受影响版本、CVSS |
| GitHub Advisory | `https://github.com/advisories?query=<包名>` | PyPI/npm/Composer/Go/Maven 依赖 |
| CISA KEV | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` | 是否已被在野利用（`osv_check.py` 已自动标注） |
| oss-security 邮件列表 | `https://www.openwall.com/lists/oss-security/` | 开源软件漏洞的第一手披露 |

> 发行版软件包常把补丁“向后移植”到旧版本号上（例如 Ubuntu 24.04 的 OpenSSH 一直是 9.6p1，却通过补丁修复了上游在 9.8p1 才修复的 CVE-2024-6387）。
> 判断发行版软件包是否受影响，**以发行版追踪页面为准**，不要只比上游版本号。

## 厂商/项目安全公告（对外组件）

- OpenSSH：`https://www.openssh.com/security.html`
- OpenSSL：`https://openssl-library.org/news/vulnerabilities/`
- nginx：`https://nginx.org/en/security_advisories.html`
- Apache httpd：`https://httpd.apache.org/security/vulnerabilities_24.html`；Tomcat：`https://tomcat.apache.org/security.html`
- PHP：`https://www.php.net/ChangeLog-8.php`
- Docker / Moby：`https://docs.docker.com/security/`、`https://github.com/moby/moby/security/advisories`
- Redis：`https://github.com/redis/redis/security/advisories`
- PostgreSQL：`https://www.postgresql.org/support/security/`；MySQL：Oracle CPU 公告
- WordPress 核心与插件：`https://wordpress.org/news/category/security/`、Wordfence / WPScan 漏洞库
- GitLab：`https://about.gitlab.com/releases/categories/releases/`（安全版本）；Jenkins：`https://www.jenkins.io/security/advisories/`
- 宝塔/1Panel 等国产面板：官方论坛/GitHub 安全公告，以及国内安全厂商的漏洞预警

## 安全新闻（发现近期新漏洞、确认在野利用）

- 英文：BleepingComputer、The Hacker News、SecurityWeek、Help Net Security、The Record
- 中文：FreeBuf、安全客、奇安信 CERT / 长亭 / 微步等漏洞预警公众号与网站
- 新闻用于发现线索，结论要回到公告/追踪页确认受影响版本。

## 检索模板

只用软件名、版本号和 CVE 编号，不包含服务器标识信息。

- `<软件> vulnerability <年份> <月份>`、`<软件> <主版本> CVE <年份>`
- `<软件> security advisory`、`<软件> <版本> exploit`、`CVE-YYYY-NNNNN exploited in the wild`
- `<发行版> <版本> security update critical`（如 `Ubuntu 24.04 critical security update`）
- 中文：`<软件> 漏洞 预警 <年份>`、`<软件> 远程代码执行`
- 检索结果要核对：受影响版本范围、利用前提（是否需认证/特定模块）、是否有修复、是否已被利用。
