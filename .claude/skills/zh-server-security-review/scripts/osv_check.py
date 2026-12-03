#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 OSV 漏洞库比对报告中的软件包版本，并用 CISA KEV 标注已被在野利用的漏洞。

查询内容：
  - 系统包：按发行版生态（Ubuntu/Debian/Alpine/Rocky/AlmaLinux）+ 源码包名 + 已安装版本；
    OSV 中的发行版数据来自各发行版安全团队，已考虑“向后移植补丁”，比只看上游版本号准确；
  - Python 包、npm 全局包、站点/项目锁文件中的依赖（PyPI/npm/Packagist/crates.io/RubyGems/Go；
    锁文件原文由采集端复制，在这里用 lockfiles.py 解析）。

隐私：只向 api.osv.dev 发送“生态 + 包名 + 版本”，不发送主机名、IP、路径等信息；
KEV 目录从 cisa.gov 下载（公开 JSON）。结果缓存在输出目录中，重复运行不会重复下载漏洞详情。

用法:
  python3 -I osv_check.py <解压后的报告目录> [-o 输出目录] [--kev-days 30] [--include-kernel] [--max-details 4000]
输出（默认写到报告目录的上一级）:
  <主机名>-osv-summary.md   按优先级整理的摘要
  <主机名>-osv-findings.json 全部匹配结果
  kev-recent.md             最近 N 天新加入 KEV 的漏洞（用于与清单人工比对）
"""

import os
import sys

sys.dont_write_bytecode = True  # 不在 skill 目录中生成 __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import argparse  # noqa: E402
import collections  # noqa: E402
import concurrent.futures  # noqa: E402
import csv  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import re  # noqa: E402
import time  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402

import lockfiles  # noqa: E402

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))

OSV_BATCH = 'https://api.osv.dev/v1/querybatch'
OSV_VULN = 'https://api.osv.dev/v1/vulns/'
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
UA = 'server-security-review/1.0'
# 截至 2026-12 已结束标准支持、补丁只在 Ubuntu Pro (ESM) 中发布的 LTS 版本
UBUNTU_ESM_ONLY = {'14.04', '16.04', '18.04', '20.04'}
KERNEL_SRC = re.compile(r'^linux($|-signed|-meta|-hwe|-image|-headers|-(aws|azure|gcp|gke|oracle|ibm|kvm|lowlatency|oem|nvidia|raspi|realtime)\b)|^kernel(-core)?$')
WATCH = re.compile(r'^(openssh|openssl|sudo|glibc|bash|systemd|policykit-1|polkit|xz-utils|curl|nginx|apache2|httpd|php\S*|'
                   r'mysql\S*|mariadb\S*|postgresql\S*|redis|docker\S*|containerd\S*|runc|openvpn|samba|exim4|postfix|'
                   r'dovecot|bind9|dnsmasq|vsftpd|proftpd\S*|git|nodejs|rsync|libxml2|zlib|gnutls28|krb5|cups\S*|'
                   r'openjdk\S*|tomcat\S*|haproxy|squid|libssh\S*|imagemagick|ghostscript|expat|cloud-init|xrdp)$')


def http_json(url, data=None, timeout=60, retries=4):
    body = json.dumps(data).encode('utf-8') if data is not None else None
    req = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json', 'User-Agent': UA})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if attempt == retries - 1 or (e.code < 500 and e.code != 429):
                raise
        except (urllib.error.URLError, OSError, ValueError):
            if attempt == retries - 1:
                raise
        time.sleep(2 ** attempt)


def rd_tsv(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))
    except OSError:
        return []


def os_ecosystems(osr):
    i = (osr.get('ID') or '').lower()
    v = osr.get('VERSION_ID') or ''
    if not v:
        return []
    if i == 'ubuntu':
        lts = 'LTS' in (osr.get('VERSION') or '')
        ecos = ['Ubuntu:{}{}'.format(v, ':LTS' if lts else '')]
        if lts and v in UBUNTU_ESM_ONLY:
            ecos.append('Ubuntu:Pro:{}:LTS'.format(v))
        return ecos
    if i == 'debian':
        return ['Debian:{}'.format(v.split('.')[0])]
    if i == 'alpine':
        return ['Alpine:v{}'.format('.'.join(v.split('.')[:2]))]
    if i == 'rocky':
        return ['Rocky Linux:{}'.format(v.split('.')[0])]
    if i == 'almalinux':
        return ['AlmaLinux:{}'.format(v.split('.')[0])]
    return []


def build_queries(root, include_kernel):
    facts = {}
    try:
        with open(os.path.join(root, 'm010_system', 'facts.json'), encoding='utf-8') as f:
            facts = json.load(f)
    except (OSError, ValueError):
        pass
    osr = facts.get('os_release') or {}
    notes = []
    items = collections.OrderedDict()  # (eco, name, version) -> {'where': set(), 'binaries': set()}

    def add(eco, name, ver, where, binary=None):
        if not (eco and name and ver):
            return
        k = (eco, name, ver)
        it = items.setdefault(k, {'where': set(), 'binaries': set()})
        if where:
            it['where'].add(where)
        if binary:
            it['binaries'].add(binary)

    ecos = os_ecosystems(osr)
    pk = rd_tsv(os.path.join(root, 'm060_packages', 'packages.tsv'))
    pm = facts.get('package_manager')
    if not ecos:
        notes.append('OSV 不支持或无法识别该发行版（ID={} VERSION_ID={}），系统包未比对；请依靠可升级列表与新闻核实。'.format(
            osr.get('ID'), osr.get('VERSION_ID')))
    else:
        skipped_kernel = set()
        for r in pk:
            if pm == 'rpm':
                name, ver = r.get('name'), r.get('version')
            else:
                name, ver = (r.get('source') or r.get('name')), (r.get('source_version') or r.get('version'))
            if not include_kernel and KERNEL_SRC.match(name or ''):
                skipped_kernel.add(name)
                continue
            for e in ecos:
                add(e, name, ver, 'system', r.get('name'))
        if skipped_kernel:
            notes.append('内核包（{}）默认不比对：内核漏洞数量极多且绝大多数需要本地权限；需要时加 --include-kernel，'
                         '并结合新闻关注可远程触发的内核漏洞。'.format(', '.join(sorted(skipped_kernel))))
    for r in rd_tsv(os.path.join(root, 'm070_runtimes', 'python_packages.tsv')):
        add('PyPI', r.get('name'), r.get('version'), r.get('site_dir'))
    for r in rd_tsv(os.path.join(root, 'm070_runtimes', 'npm_global_packages.tsv')):
        add('npm', r.get('name'), r.get('version'), r.get('dir'))
    for lockfile, eco, name, ver in lockfiles.collect_dependencies(root):
        add(eco, name, (ver or '').lstrip('=^~ '), lockfile)
    return items, ecos, notes, osr


def query_osv(keys):
    """批量查询，处理分页。返回 {key: [vuln_id, ...]}。"""
    result = {k: [] for k in keys}
    tokens = {}
    pending = list(keys)
    rounds = 0
    while pending and rounds < 30:
        rounds += 1
        nxt = []
        for i in range(0, len(pending), 1000):
            chunk = pending[i:i + 1000]
            qs = []
            for (eco, name, ver) in chunk:
                q = {'package': {'name': name, 'ecosystem': eco}, 'version': ver}
                if (eco, name, ver) in tokens:
                    q['page_token'] = tokens[(eco, name, ver)]
                qs.append(q)
            resp = http_json(OSV_BATCH, {'queries': qs}) or {}
            for k, r in zip(chunk, resp.get('results', [])):
                result[k] += [v['id'] for v in r.get('vulns', []) or []]
                if r.get('next_page_token'):
                    tokens[k] = r['next_page_token']
                    nxt.append(k)
            sys.stderr.write('  OSV 查询 {}/{}\n'.format(min(i + 1000, len(pending)), len(pending)))
        pending = nxt
    return result


def fetch_details(ids, cache_dir, workers=8):
    os.makedirs(cache_dir, exist_ok=True)
    out = {}

    def one(vid):
        safe = re.sub(r'[^A-Za-z0-9._-]', '_', vid)
        p = os.path.join(cache_dir, safe + '.json')
        if os.path.exists(p):
            try:
                with open(p, encoding='utf-8') as f:
                    return vid, json.load(f)
            except ValueError:
                pass
        d = http_json(OSV_VULN + urllib.parse.quote(vid, safe=''))
        if d is not None:
            with open(p, 'w', encoding='utf-8') as f:
                json.dump(d, f)
        return vid, d

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(one, v) for v in ids]
        for n, fu in enumerate(concurrent.futures.as_completed(futs), 1):
            try:
                vid, d = fu.result()
                out[vid] = d
            except Exception as e:  # 单条失败不影响整体
                sys.stderr.write('  获取漏洞详情失败: {}\n'.format(e))
            if n % 200 == 0:
                sys.stderr.write('  漏洞详情 {}/{}\n'.format(n, len(ids)))
    return out


# ---------------- CVSS ----------------

def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector):
    try:
        m = dict(p.split(':', 1) for p in vector.split('/')[1:])
        av = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2}[m['AV']]
        ac = {'L': 0.77, 'H': 0.44}[m['AC']]
        changed = m['S'] == 'C'
        pr = {'N': 0.85, 'L': 0.68 if changed else 0.62, 'H': 0.5 if changed else 0.27}[m['PR']]
        ui = {'N': 0.85, 'R': 0.62}[m['UI']]
        cia = [{'H': 0.56, 'L': 0.22, 'N': 0.0}[m[k]] for k in ('C', 'I', 'A')]
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if changed else _roundup(min(impact + expl, 10))


def severity_of(v):
    score, vector, label = None, None, None
    for s in v.get('severity') or []:
        t, sc = s.get('type'), s.get('score') or ''
        if t == 'CVSS_V3' and sc.startswith('CVSS:3'):
            val = cvss3_score(sc)
            if val is not None and (score is None or val > score):
                score, vector = val, sc
        elif t == 'CVSS_V4' and not vector:
            vector = sc
        elif t in ('Ubuntu', 'Debian') and sc:
            label = sc.lower()
    ds = v.get('database_specific') or {}
    if not label and isinstance(ds.get('severity'), str):
        label = ds['severity'].lower()
    for a in v.get('affected') or []:
        es = a.get('ecosystem_specific') or {}
        if not label and isinstance(es.get('severity'), str):
            label = es['severity'].lower()
    if not label and score is not None:
        label = 'critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low'
    av = None
    if vector:
        m = re.search(r'/AV:([NALP])', vector)
        av = m.group(1) if m else None
    return score, vector, label or '?', av


SEV_RANK = {'critical': 4, 'high': 3, 'important': 3, 'moderate': 2, 'medium': 2, 'low': 1, 'negligible': 0, '?': -1}


def cves_of(v):
    ids = [v.get('id', '')] + (v.get('aliases') or []) + (v.get('upstream') or [])
    out = []
    for i in ids:
        m = re.search(r'CVE-\d{4}-\d{4,}', i or '')
        if m and m.group(0) not in out:
            out.append(m.group(0))
    return out


def fix_info(v, eco, name):
    fixed, avail = [], None
    for a in v.get('affected') or []:
        p = a.get('package') or {}
        if p.get('ecosystem') != eco or (p.get('name') or '').lower() != name.lower():
            continue
        for rg in a.get('ranges') or []:
            for ev in rg.get('events') or []:
                if ev.get('fixed') and ev['fixed'] not in fixed:
                    fixed.append(ev['fixed'])
        avail = (a.get('ecosystem_specific') or {}).get('availability') or avail
    return fixed, avail


def load_kev(out_dir):
    p = os.path.join(out_dir, 'kev.json')
    if not os.path.exists(p) or time.time() - os.path.getmtime(p) > 86400:
        data = http_json(KEV_URL, timeout=120)
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(data, f)
    with open(p, encoding='utf-8') as f:
        data = json.load(f)
    return {x['cveID']: x for x in data.get('vulnerabilities', [])}, data.get('catalogVersion')


def md_table(header, rows, limit=150):
    if not rows:
        return '（无）\n'
    esc = lambda s: str('' if s is None else s).replace('|', '\\|').replace('\n', ' ')
    out = ['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)]
    out += ['| ' + ' | '.join(esc(c) for c in r) + ' |' for r in rows[:limit]]
    if len(rows) > limit:
        out.append('\n…共 {} 行，仅列出前 {} 行（完整数据见 findings.json）'.format(len(rows), limit))
    return '\n'.join(out) + '\n'


def main():
    ap = argparse.ArgumentParser(description='OSV + CISA KEV 漏洞比对')
    ap.add_argument('root', help='解压后的报告目录')
    ap.add_argument('-o', '--out', help='输出目录（默认报告目录的上一级）')
    ap.add_argument('--include-kernel', action='store_true', help='同时比对内核包')
    ap.add_argument('--max-details', type=int, default=4000, help='最多获取多少条漏洞详情')
    ap.add_argument('--kev-days', type=int, default=30, help='列出最近多少天新加入 KEV 的漏洞')
    ap.add_argument('--no-kev', action='store_true', help='不下载 KEV')
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    out_dir = os.path.abspath(args.out or os.path.dirname(root))
    os.makedirs(out_dir, exist_ok=True)
    items, ecos, notes, osr = build_queries(root, args.include_kernel)
    host = 'host'
    try:
        with open(os.path.join(root, 'manifest.json'), encoding='utf-8') as f:
            host = json.load(f).get('hostname') or host
    except (OSError, ValueError):
        pass
    sys.stderr.write('待查询 {} 个（生态, 包, 版本）组合\n'.format(len(items)))
    keys = list(items)
    hits = query_osv(keys) if keys else {}

    kev, kev_ver = ({}, None)
    if not args.no_kev:
        try:
            kev, kev_ver = load_kev(out_dir)
        except Exception as e:
            notes.append('KEV 下载失败: {}'.format(e))

    # 详情获取顺序：ID 中直接含 KEV CVE 的 → 语言生态 → 关键系统包 → 其他
    def prio(vid, key):
        m = re.search(r'CVE-\d{4}-\d+', vid)
        if m and m.group(0) in kev:
            return 0
        if not key[0].startswith(('Ubuntu', 'Debian', 'Alpine', 'Rocky', 'AlmaLinux')):
            return 1
        return 2 if WATCH.match(key[1]) else 3
    order = {}
    for k, ids in hits.items():
        for vid in ids:
            order[vid] = min(order.get(vid, 9), prio(vid, k))
    all_ids = sorted(order, key=lambda v: (order[v], v))
    if len(all_ids) > args.max_details:
        notes.append('漏洞记录 {} 条，超过 --max-details={}，只获取了优先级最高的部分详情。'.format(len(all_ids), args.max_details))
    sys.stderr.write('获取漏洞详情 {} 条\n'.format(min(len(all_ids), args.max_details)))
    details = fetch_details(all_ids[:args.max_details], os.path.join(out_dir, 'osv-cache'))

    findings = []
    for (eco, name, ver), ids in hits.items():
        for vid in ids:
            v = details.get(vid)
            if not v:
                findings.append({'ecosystem': eco, 'package': name, 'installed': ver, 'id': vid, 'detail': False,
                                 'cves': cves_of({'id': vid}), 'severity': '?', 'score': None, 'av': None,
                                 'fixed': [], 'kev': None, 'where': sorted(items[(eco, name, ver)]['where'])[:5]})
                continue
            score, vector, label, av = severity_of(v)
            fixed, avail = fix_info(v, eco, name)
            cves = cves_of(v)
            k = next((kev[c] for c in cves if c in kev), None)
            summary = v.get('summary') or (v.get('details') or '').strip().split('\n')[0]
            findings.append({
                'ecosystem': eco, 'package': name, 'installed': ver, 'binaries': sorted(items[(eco, name, ver)]['binaries'])[:8],
                'where': sorted(items[(eco, name, ver)]['where'])[:5], 'id': vid, 'cves': cves, 'summary': summary[:300],
                'severity': label, 'score': score, 'vector': vector, 'av': av, 'fixed': fixed, 'availability': avail,
                'published': (v.get('published') or '')[:10], 'detail': True,
                'kev': {'name': k.get('vulnerabilityName'), 'dateAdded': k.get('dateAdded'),
                        'ransomware': k.get('knownRansomwareCampaignUse')} if k else None,
                'refs': [r.get('url') for r in (v.get('references') or [])[:4]],
            })

    # 同一漏洞在 Ubuntu 标准与 Pro 生态可能重复出现：按 (包, CVE/ID) 去重，保留有修复信息的
    dedup = {}
    for f in findings:
        key = (f['package'], tuple(f['cves']) or f['id'], f['ecosystem'].replace('Pro:', ''))
        if key not in dedup or (f['fixed'] and not dedup[key]['fixed']):
            dedup[key] = f
    findings = list(dedup.values())
    with open(os.path.join(out_dir, '{}-osv-findings.json'.format(host)), 'w', encoding='utf-8') as f:
        json.dump(findings, f, ensure_ascii=False, indent=1)

    # ---------------- 摘要 ----------------
    def rank(f):
        return (1 if f.get('kev') else 0, 1 if f.get('av') == 'N' else 0, SEV_RANK.get(f['severity'], -1), f.get('score') or 0)
    md = ['# OSV 漏洞比对：{}'.format(host), '']
    md.append('- 生成时间：{}；系统生态：{}；KEV 版本：{}'.format(time.strftime('%Y-%m-%d %H:%M'), ', '.join(ecos) or '无', kev_ver or '未使用'))
    by_eco = collections.Counter(k[0] for k in items)
    vuln_pk = collections.Counter(k[0] for k, ids in hits.items() if ids)
    md.append('- 查询：' + '; '.join('{} {} 个（有漏洞记录 {} 个）'.format(e, n, vuln_pk.get(e, 0)) for e, n in by_eco.items()))
    md.append('- 匹配到的漏洞记录：{} 条（去重后），其中有修复版本 {} 条，可远程利用（CVSS AV:N）{} 条，KEV 命中 {} 条'.format(
        len(findings), sum(1 for f in findings if f['fixed']), sum(1 for f in findings if f.get('av') == 'N'),
        sum(1 for f in findings if f.get('kev'))))
    for n in notes:
        md.append('- 注意：' + n)
    md.append('- 说明：“已安装版本受影响”由 OSV 按各生态的版本规则判断；发行版记录已考虑向后移植。没有修复版本的条目通常是发行版评估为低优先级/暂缓修复的问题。')
    md.append('')
    md.append('## 1. 已知被在野利用（CISA KEV）')
    kevs = sorted([f for f in findings if f.get('kev')], key=rank, reverse=True)
    md.append(md_table(['包', '已装版本', '漏洞', 'CVE', 'KEV 名称', '加入 KEV', '勒索', '修复版本'],
                       [(f['package'], f['installed'], f['id'], ','.join(f['cves'][:2]), f['kev']['name'], f['kev']['dateAdded'],
                         f['kev']['ransomware'], ', '.join(f['fixed'][:2]) or '无') for f in kevs]))
    md.append('## 2. 可远程利用（AV:N）且严重/高危')
    remote = sorted([f for f in findings if f.get('av') == 'N' and SEV_RANK.get(f['severity'], -1) >= 3], key=rank, reverse=True)
    md.append(md_table(['包', '生态', '已装版本', '漏洞', 'CVE', '等级', 'CVSS', '修复版本', '摘要'],
                       [(f['package'], f['ecosystem'], f['installed'], f['id'], ','.join(f['cves'][:2]), f['severity'], f.get('score') or '',
                         ', '.join(f['fixed'][:2]) or '无' + ('（{}）'.format(f['availability']) if f.get('availability') else ''),
                         (f.get('summary') or '')[:100]) for f in remote], limit=120))
    md.append('## 3. 其他严重/高危（攻击向量非网络或未知）')
    other = sorted([f for f in findings if f.get('av') != 'N' and SEV_RANK.get(f['severity'], -1) >= 3], key=rank, reverse=True)
    md.append(md_table(['包', '已装版本', '漏洞', 'CVE', '等级', 'CVSS', 'AV', '修复版本'],
                       [(f['package'], f['installed'], f['id'], ','.join(f['cves'][:2]), f['severity'], f.get('score') or '',
                         f.get('av') or '?', ', '.join(f['fixed'][:2]) or '无') for f in other], limit=80))
    md.append('## 4. 按软件包汇总')
    per = collections.OrderedDict()
    for f in sorted(findings, key=lambda x: (x['ecosystem'], x['package'])):
        k = (f['ecosystem'], f['package'], f['installed'])
        s = per.setdefault(k, {'n': 0, 'fix': 0, 'remote': 0, 'kev': 0, 'max': -1, 'fixed': set()})
        s['n'] += 1
        s['fix'] += 1 if f['fixed'] else 0
        s['remote'] += 1 if f.get('av') == 'N' else 0
        s['kev'] += 1 if f.get('kev') else 0
        s['max'] = max(s['max'], SEV_RANK.get(f['severity'], -1))
        s['fixed'].update(f['fixed'][:3])
    rows = sorted(per.items(), key=lambda x: (-x[1]['kev'], -x[1]['max'], -x[1]['remote'], -x[1]['n']))
    names = {v: k for k, v in SEV_RANK.items()}
    md.append(md_table(['生态', '包', '已装版本', '漏洞数', '有修复', 'AV:N', 'KEV', '最高等级', '修复版本（部分）'],
                       [(k[0], k[1], k[2], s['n'], s['fix'], s['remote'], s['kev'], names.get(s['max'], '?'),
                         ', '.join(sorted(s['fixed'])[-3:])) for k, s in rows], limit=200))
    summary_path = os.path.join(out_dir, '{}-osv-summary.md'.format(host))
    with open(summary_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(md))

    if kev:
        cutoff = time.strftime('%Y-%m-%d', time.localtime(time.time() - args.kev_days * 86400))
        recent = sorted([x for x in kev.values() if x.get('dateAdded', '') >= cutoff], key=lambda x: x['dateAdded'], reverse=True)
        lines = ['# 最近 {} 天新加入 CISA KEV 的漏洞（{} 条，截至目录版本 {}）'.format(args.kev_days, len(recent), kev_ver), '',
                 '与服务器清单逐条比对厂商/产品，找出可能涉及的组件。', '']
        lines.append(md_table(['加入日期', '厂商', '产品', 'CVE', '名称', '勒索'],
                              [(x['dateAdded'], x['vendorProject'], x['product'], x['cveID'], x['vulnerabilityName'],
                                x.get('knownRansomwareCampaignUse')) for x in recent], limit=300))
        with open(os.path.join(out_dir, 'kev-recent.md'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
    print(summary_path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
