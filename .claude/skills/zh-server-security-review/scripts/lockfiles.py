# -*- coding: utf-8 -*-
"""依赖锁文件解析（尽力而为）：从采集端复制的锁文件原文中提取 (生态, 包名, 版本)，供 osv_check.py 查询。

生态名称与 OSV 一致：npm / PyPI / Packagist / crates.io / RubyGems / Go。
"""

import json
import os
import re

LOCK_DIRS = [('m160_filetree', 'lockfiles'), ('m130_web', 'lockfiles')]
REQ_RE = re.compile(r'^requirements[\w.-]*\.txt$')


def _npm_lock(text):
    data = json.loads(text)
    out = []
    pk = data.get('packages')
    if isinstance(pk, dict):
        for key, v in pk.items():
            if key and 'node_modules/' in key and isinstance(v, dict) and v.get('version'):
                out.append(('npm', key.rsplit('node_modules/', 1)[1], v['version']))
    else:
        def walk(deps):
            for name, v in (deps or {}).items():
                if isinstance(v, dict):
                    if v.get('version'):
                        out.append(('npm', name, v['version']))
                    walk(v.get('dependencies'))
        walk(data.get('dependencies'))
    return out


def _yarn_lock(text):
    out = []
    names = []
    for line in text.splitlines():
        if line and not line.startswith((' ', '#')) and line.rstrip().endswith(':'):
            names = []
            for spec in line.rstrip(':').split(','):
                spec = spec.strip().strip('"')
                at = spec.rfind('@')
                if at > 0:
                    names.append(spec[:at])
        else:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m and names:
                for n in dict.fromkeys(names):
                    out.append(('npm', n, m.group(1)))
                names = []
    return out


def _pnpm_lock(text):
    out = []
    in_pk = False
    for line in text.splitlines():
        if re.match(r'^(packages|snapshots):\s*$', line):
            in_pk = line.startswith('packages')
            continue
        if line and not line.startswith(' '):
            in_pk = False
        if not in_pk:
            continue
        m = re.match(r"^  '?/?((?:@[^/@\s']+/)?[^/@\s'(]+)[@/](\d[^:'()\s]*)", line)
        if m:
            out.append(('npm', m.group(1), m.group(2)))
    return out


def _composer_lock(text):
    data = json.loads(text)
    return [('Packagist', p.get('name'), (p.get('version') or '').lstrip('v'))
            for key in ('packages', 'packages-dev') for p in data.get(key) or [] if p.get('name')]


def _pipfile_lock(text):
    data = json.loads(text)
    return [('PyPI', n, (v.get('version') or '').lstrip('='))
            for key in ('default', 'develop') for n, v in (data.get(key) or {}).items() if isinstance(v, dict)]


def _toml_packages(text, eco):
    out = []
    name = None
    for line in text.splitlines():
        if line.strip() == '[[package]]':
            name = None
            continue
        m = re.match(r'^name\s*=\s*"([^"]+)"', line)
        if m:
            name = m.group(1)
            continue
        m = re.match(r'^version\s*=\s*"([^"]+)"', line)
        if m and name:
            out.append((eco, name, m.group(1)))
            name = None
    return out


def _gemfile_lock(text):
    out = []
    in_specs = False
    for line in text.splitlines():
        if line.strip() == 'specs:':
            in_specs = True
            continue
        if in_specs and line and not line.startswith(' '):
            in_specs = False
        m = re.match(r'^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$', line) if in_specs else None
        if m:
            out.append(('RubyGems', m.group(1), m.group(2).split('-')[0]))
    return out


def _go_mod(text):
    out = []
    block = False
    for line in text.splitlines():
        s = line.split('//')[0].strip()
        if s.startswith('require ('):
            block = True
            continue
        if block and s == ')':
            block = False
            continue
        m = re.match(r'^(?:require\s+)?(\S+)\s+(v\S+)$', s) if (block or s.startswith('require ')) else None
        if m:
            out.append(('Go', m.group(1), m.group(2)))
    return out


def _requirements(text):
    out = []
    for line in text.splitlines():
        m = re.match(r'^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9_.!+\-]+)', line)
        if m:
            out.append(('PyPI', m.group(1), m.group(2)))
    return out


def parse_lockfile(name, text):
    if name in ('package-lock.json', 'npm-shrinkwrap.json'):
        return _npm_lock(text)
    if name == 'yarn.lock':
        return _yarn_lock(text)
    if name == 'pnpm-lock.yaml':
        return _pnpm_lock(text)
    if name == 'composer.lock':
        return _composer_lock(text)
    if name == 'Pipfile.lock':
        return _pipfile_lock(text)
    if name in ('poetry.lock', 'uv.lock'):
        return _toml_packages(text, 'PyPI')
    if name == 'Cargo.lock':
        return _toml_packages(text, 'crates.io')
    if name == 'Gemfile.lock':
        return _gemfile_lock(text)
    if name == 'go.mod':
        return _go_mod(text)
    if REQ_RE.match(name):
        return _requirements(text)
    return []




def collect_dependencies(report_root):
    """遍历报告中复制的锁文件，返回 [(服务器上的原始路径, 生态, 包名, 版本)]（同一锁文件内去重）。"""
    out, seen_files = [], set()
    for mod, sub in LOCK_DIRS:
        base = os.path.join(report_root, mod, sub)
        for dirpath, _, filenames in os.walk(base):
            for fn in filenames:
                saved = os.path.join(dirpath, fn)
                orig = '/' + os.path.relpath(saved, base).lstrip('/')
                if orig in seen_files:
                    continue
                seen_files.add(orig)
                try:
                    with open(saved, encoding='utf-8', errors='replace') as f:
                        text = f.read()
                    found = parse_lockfile(fn, text)
                except Exception:
                    continue
                seen = set()
                for eco, name, ver in found:
                    if name and ver and (eco, name, ver) not in seen:
                        seen.add((eco, name, ver))
                        out.append((orig, eco, name, ver))
    return out
