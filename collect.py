#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
服务器安全信息采集 —— 启动脚本

依次运行 modules/ 目录下的采集模块（文件名形如 m010_system.py，按文件名排序），
每个模块在独立的子进程（fork）中执行：某个模块出错、崩溃或超时，只记录失败，
后面的模块照常运行。全部完成后生成一个 zip（权限 0600）：

    <名称>/report.txt                所有模块的文本输出（横线分隔，标题注明来自哪个模块）
    <名称>/manifest.json             主机概况、运行参数与各模块的执行状态（便于程序读取）
    <名称>/review_before_sharing.txt 交给分析前的人工检查清单（未复制的敏感文件、脱敏位置、疑似残留）
    <名称>/collector.log             本次运行日志
    <名称>/<模块名>/...               各模块要保存的文件，按模块分文件夹

采集端只采集、不分析：除复制文件、整理格式、脱敏和主动等待外不做判断，风险研判由分析端完成。

模块接口（见 README.md）：
    TITLE = "模块标题"
    def collect(ctx):
        return text, files      # text: str；files: [(文件名, bytes), ...]

本脚本只会写一个文件：输出 zip。模块不得写文件、不得提权、不得联网、不得修改系统状态。

版本号读取自同目录的 version.txt（缺失时记为 unknown），写入日志、report.txt、manifest.json 与 zip 文件名。

注意：本文件刻意保持 Python 2.7 / 3.x 都能解析的语法（不用 f-string、类型注解等），
这样在过旧的 Python 上运行时，用户看到的是明确的版本提示而不是语法错误。
"""
from __future__ import print_function

import sys

MIN_PYTHON = (3, 6)

if sys.version_info < MIN_PYTHON:
    sys.stderr.write('错误：需要 Python {}.{} 或更高版本，当前为 {}。\n'.format(
        MIN_PYTHON[0], MIN_PYTHON[1], sys.version.split()[0]))
    sys.stderr.write('Error: Python >= {}.{} is required.\n'.format(MIN_PYTHON[0], MIN_PYTHON[1]))
    sys.exit(2)

# 不在模块目录下生成 __pycache__（遵守“不写文件”的约定）
sys.dont_write_bytecode = True

import argparse
import importlib
import json
import multiprocessing
import os
import platform
import re
import signal
import socket
import time
import traceback
import zipfile

FORMAT_VERSION = 1
HERE = os.path.dirname(os.path.abspath(__file__))
VERSION_FILE = os.path.join(HERE, 'version.txt')
UNKNOWN_VERSION = 'unknown'
DEFAULT_MODULE_DIR = os.path.join(HERE, 'modules')
MODULE_FILE_RE = re.compile(r'^(m\d+)_([A-Za-z0-9_]+)\.py$')
MAX_MODULE_TEXT = 6 * 1024 * 1024
LINE = '-' * 80
DLINE = '=' * 80

STATUS_CN = {'ok': '成功', 'fail': '失败', 'timeout': '超时', 'skipped': '跳过', 'interrupted': '中断'}


def read_version(path=VERSION_FILE):
    """读取 version.txt 第一行作为版本号（格式 年.月.字母，如 2026.12.a）。
    文件缺失、无法读取或为空时返回 'unknown'，不影响采集。
    版本号会出现在输出文件名中，因此只保留 [A-Za-z0-9._-]，其余字符替换为 _。"""
    try:
        with open(path, 'rb') as f:
            lines = f.read(256).decode('utf-8', 'replace').strip().splitlines()
    except (IOError, OSError):
        return UNKNOWN_VERSION
    v = re.sub(r'[^A-Za-z0-9._-]', '_', lines[0].strip()) if lines else ''
    return v or UNKNOWN_VERSION


VERSION = read_version()


# ---------------------------------------------------------------------------
# 日志与上下文
# ---------------------------------------------------------------------------

class Logger(object):
    def __init__(self, quiet=False):
        self.lines = []
        self.quiet = quiet

    def __call__(self, msg):
        line = '[{}] {}'.format(time.strftime('%Y-%m-%d %H:%M:%S'), msg)
        self.lines.append(line)
        if not self.quiet:
            print(line)
            sys.stdout.flush()


class Context(object):
    """传给每个模块的运行上下文（只读使用）。"""

    def __init__(self, opts, verbose=False):
        self.opts = dict(opts)
        self.uid = os.geteuid()
        self.is_root = self.uid == 0
        self.username = _username(self.uid)
        self.hostname = socket.gethostname()
        self.started = time.time()
        self.deadline = None
        self.verbose = verbose

    def opt(self, name, default=None):
        value = self.opts.get(name)
        return default if value is None else value

    def time_left(self):
        if self.deadline is None:
            return float('inf')
        return max(0.0, self.deadline - time.time())

    def debug(self, msg):
        if self.verbose:
            sys.stderr.write('    [debug] {}\n'.format(msg))
            sys.stderr.flush()


def _username(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return str(uid)


def human(n):
    n = float(n or 0)
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return '{:.0f}{}'.format(n, unit) if unit == 'B' else '{:.1f}{}'.format(n, unit)
        n /= 1024.0


def now_iso(ts=None):
    return time.strftime('%Y-%m-%d %H:%M:%S %z', time.localtime(ts if ts is not None else time.time()))


# ---------------------------------------------------------------------------
# 模块发现、加载与执行
# ---------------------------------------------------------------------------

def discover_modules(module_dir):
    mods = []
    for fn in sorted(os.listdir(module_dir)):
        m = MODULE_FILE_RE.match(fn)
        if m:
            mods.append({'id': fn[:-3], 'short': m.group(2), 'path': os.path.join(module_dir, fn)})
    return mods


def load_module(module_dir, mod_id):
    parent, pkg = os.path.split(os.path.abspath(module_dir))
    if parent not in sys.path:
        sys.path.insert(0, parent)
    return importlib.import_module(pkg + '.' + mod_id)


def normalize_result(result):
    """把模块返回值整理成 (text, [(name, bytes)])。"""
    text, files = '', []
    if result is None:
        pass
    elif isinstance(result, str):
        text = result
    elif isinstance(result, dict):
        text = result.get('text') or ''
        files = result.get('files') or []
    elif isinstance(result, (tuple, list)) and len(result) == 2:
        text, files = result[0] or '', result[1] or []
    else:
        raise TypeError('collect() 应返回 text 或 (text, files)，实际为 {}'.format(type(result).__name__))
    if not isinstance(text, str):
        raise TypeError('文本接口应为 str，实际为 {}'.format(type(text).__name__))
    clean = []
    for item in files:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise TypeError('文件接口的每一项应为 (文件名, 数据)')
        name, data = item
        if isinstance(data, str):
            data = data.encode('utf-8', 'replace')
        if not isinstance(name, str) or not isinstance(data, (bytes, bytearray)):
            raise TypeError('文件名应为 str、数据应为 bytes')
        clean.append((name, bytes(data)))
    return text, clean


def _child_entry(mod, ctx, conn):
    """子进程：运行模块，把结果通过管道交回父进程。"""
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl-C 交给父进程处理
    except Exception:
        pass
    try:
        payload = ('ok',) + normalize_result(mod.collect(ctx)) + (None,)
    except BaseException:
        payload = ('fail', '', [], traceback.format_exc())
    try:
        conn.send(payload)
    except BaseException:
        conn.send(('fail', payload[1] if payload[0] == 'ok' else '', [],
                   '结果无法传回启动脚本:\n' + traceback.format_exc()))
    finally:
        conn.close()


def _kill_process(p):
    try:
        if p.is_alive():
            p.terminate()
            p.join(3)
        if p.is_alive():
            os.kill(p.pid, signal.SIGKILL)
            p.join(3)
    except Exception:
        pass


def run_module_isolated(mod, ctx, timeout):
    """在 fork 出的子进程中运行模块。返回 (status, text, files, error)。"""
    mp = multiprocessing.get_context('fork')
    recv_conn, send_conn = mp.Pipe(duplex=False)
    proc = mp.Process(target=_child_entry, args=(mod, ctx, send_conn))
    proc.daemon = True
    proc.start()
    send_conn.close()
    deadline = time.time() + timeout
    payload = None
    timed_out = False
    try:
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                timed_out = True
                break
            if recv_conn.poll(min(0.5, remaining)):
                try:
                    payload = recv_conn.recv()
                except EOFError:
                    payload = None
                break
            if not proc.is_alive():
                if recv_conn.poll(0.2):
                    try:
                        payload = recv_conn.recv()
                    except EOFError:
                        payload = None
                break
    finally:
        if timed_out or payload is None:
            _kill_process(proc)
        else:
            proc.join(5)
            _kill_process(proc)
        recv_conn.close()
    if timed_out:
        return 'timeout', '', [], '超过 {} 秒未完成，已终止'.format(timeout)
    if payload is None:
        return 'fail', '', [], '子进程异常退出（exitcode={}），未返回结果'.format(proc.exitcode)
    return payload


def run_module_inline(mod, ctx):
    try:
        text, files = normalize_result(mod.collect(ctx))
        return 'ok', text, files, None
    except Exception:
        return 'fail', '', [], traceback.format_exc()


# ---------------------------------------------------------------------------
# 输出 zip
# ---------------------------------------------------------------------------

def safe_arcname(name):
    name = name.replace('\\', '/')
    parts = []
    for p in name.split('/'):
        if p in ('', '.', '..'):
            continue
        parts.append(re.sub(r'[\x00-\x1f\x7f]', '_', p))
    return '/'.join(parts) or 'unnamed'


class ZipOutput(object):
    def __init__(self, final_path, root):
        self.final_path = final_path
        self.tmp_path = final_path + '.partial'
        self.root = root
        self.names = set()
        fd = os.open(self.tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self.fh = os.fdopen(fd, 'wb')
        self.zf = zipfile.ZipFile(self.fh, 'w', zipfile.ZIP_DEFLATED, allowZip64=True)

    def write(self, arcname, data):
        arcname = safe_arcname(arcname)
        base, n = arcname, 2
        while arcname in self.names:
            arcname = '{}~{}'.format(base, n)
            n += 1
        self.names.add(arcname)
        info = zipfile.ZipInfo(self.root + '/' + arcname, date_time=time.localtime()[:6])
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = (0o100600 & 0xFFFF) << 16
        if isinstance(data, str):
            data = data.encode('utf-8', 'replace')
        self.zf.writestr(info, data)
        return arcname

    def close(self):
        self.zf.close()
        self.fh.close()
        os.rename(self.tmp_path, self.final_path)

    def abort(self):
        try:
            self.zf.close()
            self.fh.close()
        finally:
            try:
                os.unlink(self.tmp_path)
            except OSError:
                pass


def resolve_output(output, username, hostname, unixtime, version):
    """输出文件名：<用户>@<主机>_<unix 时间戳>_<版本号>.zip（zip 内的顶层目录同名）。
    未指定 -o 时输出到 collect.py 所在目录（与 __file__ 同级），与运行时的当前目录无关。"""
    def safe(s, default):
        return re.sub(r'[^A-Za-z0-9._-]', '_', s or '') or default
    stem = '{}@{}_{}_{}'.format(safe(username, 'user'), safe(hostname, 'host'), int(unixtime),
                                safe(version, UNKNOWN_VERSION))
    if not output:
        path = os.path.join(HERE, stem + '.zip')
    elif output.endswith('.zip'):
        path = os.path.abspath(output)
        stem = os.path.basename(output)[:-4] or stem
    else:
        path = os.path.join(os.path.abspath(output), stem + '.zip')
    return path, stem


# ---------------------------------------------------------------------------
# 分享前人工检查清单：统计脱敏位置，找出“含敏感关键词但未被脱敏”的行
# ---------------------------------------------------------------------------

_SECRET_KEY = r'[\w.-]*(passw(?:or)?d?s?|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?|psk|auth[_-]?key)[\w.-]*'
# “敏感键 = 值 / 敏感键: 值 / 行首 敏感键 值”且值未被替换；以及私钥头、密码哈希、Bearer 令牌
RESIDUAL_RE = re.compile(r'(?i)(\b' + _SECRET_KEY + r'["\']?\s*(=>|=|:)\s*["\']?(?!<REDACTED|\$\{|/|\d+\.\d|(?:true|false|yes|no|none|null)\b)[^\s"\',;]{3,}|'
                         r'^\s*-?\s*' + _SECRET_KEY + r'\s+(?!<REDACTED)[^\s#=:]{3,}|BEGIN [A-Z ]*PRIVATE KEY|'
                         r'\$(1|2[aby]|5|6|y)\$[./A-Za-z0-9]{8,}|bearer\s+[A-Za-z0-9._~+/-]{12,})')
# 只含路径/包名等元数据、不会含口令值的清单文件，不做残留检查
RESIDUAL_SKIP = re.compile(r'(tree\.tsv|etc_listing\.tsv|packages\.tsv|upgradable\.tsv|suid_sgid\.tsv|file_caps\.tsv|'
                           r'lockfiles\.tsv|init\.d\.tsv|/webroots/|/lockfiles/|python_packages\.tsv|npm_global_packages\.tsv|'
                           r'list-unit-files\.txt|list-units_services\.txt|proc_modules\.txt|apt_sources\.json)')
RESIDUAL_BENIGN = re.compile(r'(?i)(PasswordAuthentication|PermitEmptyPasswords|ChallengeResponse|KbdInteractive|'
                             r'pam_\w+|NOPASSWD|^\s*passwd:|/etc/passwd|^\s*password\s+(requisite|required|sufficient|'
                             r'optional|include|substack|\[)|PASS_(MAX|MIN|WARN)|password_?file|passwordfile|'
                             r'secret_?file|token_?file|tokenfile|\.(key|pem|crt)\b|<REDACTED|USERGROUPS|'
                             r'Authentication(Methods)?\b|PubkeyAuth|ssl_password_file|auth_basic|ENCRYPT_METHOD)')
COMMENT_RE = re.compile(r'^\s*(#|;|//|\*|<!--|--)')


class ReviewScanner(object):
    def __init__(self, limit=500):
        self.redacted = {}
        self.residual = []
        self.limit = limit
        self.total_residual = 0

    def scan(self, arcname, data):
        if RESIDUAL_SKIP.search(arcname):
            n = (data.count(b'<REDACTED') if isinstance(data, bytes) else data.count('<REDACTED'))
            if n:
                self.redacted[arcname] = n
            return
        if isinstance(data, bytes):
            if b'\x00' in data[:8192]:
                return
            text = data.decode('utf-8', 'replace')
        else:
            text = data
        n = text.count('<REDACTED')
        if n:
            self.redacted[arcname] = n
        for no, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000 or not RESIDUAL_RE.search(line):
                continue
            if COMMENT_RE.match(line) or RESIDUAL_BENIGN.search(line):
                continue
            self.total_residual += 1
            if len(self.residual) < self.limit:
                self.residual.append('{}:{}: {}'.format(arcname, no, line.strip()[:160]))

    def build(self, records):
        out = ['分享/交给分析前的人工检查清单', '=' * 40, '',
               '采集脚本已尽量脱敏（把密码、令牌、私钥等替换为 <REDACTED>），并且不会复制疑似密码/密钥文件，',
               '但规则不可能覆盖所有格式。请在把 zip 交给任何人或任何工具之前，按下面三部分人工确认一遍。',
               '']
        skips = []
        for r in records:
            for line in r['text'].splitlines():
                if line.startswith('[SKIP]') and '疑似密码/密钥' in line:
                    skips.append('  [{}] {}'.format(r['id'], line[len('[SKIP]'):].strip()))
        out.append('一、按规则未复制的疑似敏感文件（{} 个，只记录了路径/元数据）:'.format(len(skips)))
        out.extend(skips or ['  (无)'])
        out.append('')
        out.append('二、已脱敏的位置（文件: <REDACTED> 处数，共 {} 处）——确认替换后没有残留片段:'.format(sum(self.redacted.values())))
        for k, v in sorted(self.redacted.items(), key=lambda x: -x[1]):
            out.append('  {}: {}'.format(k, v))
        if not self.redacted:
            out.append('  (无)')
        out.append('')
        out.append('三、含敏感关键词但未被脱敏的行（共 {} 处{}；多数是正常配置，请逐条确认没有真实口令/密钥）:'.format(
            self.total_residual, '，只列出前 {} 处'.format(self.limit) if self.total_residual > self.limit else ''))
        out.extend('  ' + x for x in self.residual) if self.residual else out.append('  (无)')
        out.append('')
        out.append('另外注意：采集脚本会保留 public/admin/tomcat/foobared 等常见默认口令的原值（便于分析端发现弱口令），')
        out.append('这些本身就是需要修复的问题。')
        out.append('')
        out.append('自查命令示例（在解压后的目录中执行）:')
        out.append("  grep -rniE 'passw|secret|token|api[_-]?key|BEGIN .*PRIVATE' . | grep -v '<REDACTED' | less")
        out.append('')
        return '\n'.join(out)


# ---------------------------------------------------------------------------
# 报告文本
# ---------------------------------------------------------------------------

def read_os_pretty():
    for p in ('/etc/os-release', '/usr/lib/os-release'):
        try:
            with open(p) as f:
                for line in f:
                    if line.startswith('PRETTY_NAME='):
                        return line.split('=', 1)[1].strip().strip('"')
        except Exception:
            continue
    return platform.platform()


def build_report(meta, records):
    out = []
    out.append(DLINE)
    out.append('服务器安全信息采集报告  (SecurityCheck collect.py 版本 {})'.format(meta['version']))
    out.append(DLINE)
    out.append('主机名: {}'.format(meta['hostname']))
    out.append('系统: {} / {} {} {}'.format(meta['os_pretty'], meta['kernel']['system'],
                                          meta['kernel']['release'], meta['kernel']['machine']))
    out.append('采集时间: {} ~ {}（用时 {:.1f}s）'.format(meta['started'], meta['finished'], meta['elapsed']))
    out.append('采集用户: {} (uid={}, {})'.format(
        meta['user'], meta['uid'], 'root' if meta['is_root'] else '非 root：部分信息因权限不足无法采集，见 [NOPERM] 标记'))
    out.append('Python: {} ({})'.format(meta['python'], meta['python_executable']))
    out.append('参数: {}'.format(json.dumps(meta['options'], ensure_ascii=False, sort_keys=True)))
    out.append('')
    out.append('说明: 本报告只记录采集到的事实，不含风险判断；分析由 zh-server-security-review 完成。')
    out.append('标记: [NOPERM] 权限不足未采集  [MISSING] 命令或组件不存在  [ERROR] 采集出错  [TRUNC] 内容被截断')
    out.append('      [SKIP] 按规则未复制（疑似密码/密钥、二进制）  [NOTE] 关于采集本身的说明')
    out.append('交给分析前请先看 review_before_sharing.txt（人工检查是否残留密码等敏感信息）。')
    out.append('')
    out.append('模块执行汇总（序号 状态 用时 文本大小 文件数/大小 模块）:')
    for i, r in enumerate(records, 1):
        files_desc = '{}个/{}'.format(len(r['files']), human(r['file_bytes'])) if r['files'] else '-'
        out.append('  {:02d}  {}  {:>7}  {:>8}  {:>12}  {}  {}'.format(
            i, STATUS_CN.get(r['status'], r['status']), '{:.1f}s'.format(r['elapsed']),
            human(r['text_bytes']), files_desc, r['id'], r['title']))
    out.append(DLINE)
    for r in records:
        out.append('')
        out.append(LINE)
        out.append('## 模块 {} — {}'.format(r['id'], r['title']))
        file_note = '，保存文件 {} 个（{}/）'.format(len(r['files']), r['id']) if r['files'] else ''
        out.append('## 状态: {}  用时: {:.2f}s{}'.format(STATUS_CN.get(r['status'], r['status']), r['elapsed'], file_note))
        out.append(LINE)
        if r['text'].strip():
            out.append(r['text'].rstrip('\n'))
        if r['error']:
            out.append('')
            out.append('[ERROR] 模块执行失败:')
            out.extend('    ' + l for l in r['error'].rstrip().splitlines()[-30:])
        if not r['text'].strip() and not r['error']:
            out.append('(无输出)')
    out.append('')
    return '\n'.join(out)


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(
        description='服务器安全信息采集：只读收集本机与安全相关的信息，打包成一个 zip 供离线分析。',
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument('-o', '--output', help='输出 zip 路径或目录（默认与 collect.py 同一目录，自动命名）')
    p.add_argument('--list', action='store_true', help='列出所有模块后退出')
    p.add_argument('--only', help='只运行这些模块（逗号分隔，可用 m010_system 或 system）')
    p.add_argument('--skip', help='跳过这些模块（逗号分隔）')
    p.add_argument('--timeout', type=int, default=300, help='单个模块的超时时间（秒）')
    p.add_argument('--days', type=int, default=7, help='日志统计、近期变更等的回看天数')
    p.add_argument('--snapshots', type=int, default=3, help='进程快照次数')
    p.add_argument('--interval', type=float, default=2.0, help='进程快照间隔（秒）')
    p.add_argument('--tree-roots', help='文件树扫描的根目录（逗号分隔，覆盖默认列表）')
    p.add_argument('--tree-depth', type=int, default=6, help='文件树最大深度')
    p.add_argument('--tree-max-entries', type=int, default=100000, help='文件树最多记录的条目数')
    p.add_argument('--log-mb', type=float, default=8.0, help='每个日志文件最多保存末尾多少 MB')
    p.add_argument('--max-file-kb', type=int, default=1024, help='单个配置文件最多保存多少 KB')
    p.add_argument('--deep', action='store_true',
                   help='启用更耗时的采集（软件包文件完整性校验、整个根文件系统的 SUID 扫描、额外导出 journal 认证日志）')
    p.add_argument('--no-nice', action='store_true', help='不降低本进程的调度优先级')
    p.add_argument('--no-fork', action='store_true', help='调试用：在同一进程内运行模块（无超时保护）')
    p.add_argument('--modules-dir', default=DEFAULT_MODULE_DIR, help=argparse.SUPPRESS)
    p.add_argument('-q', '--quiet', action='store_true', help='不输出运行日志')
    p.add_argument('-v', '--verbose', action='store_true', help='输出模块的调试信息')
    p.add_argument('--version', action='version', version='%(prog)s ' + VERSION)
    return p.parse_args(argv)


def select_modules(mods, only, skip):
    def names(s):
        return set(x.strip() for x in (s or '').split(',') if x.strip())
    only_set, skip_set = names(only), names(skip)
    known = set(m['id'] for m in mods) | set(m['short'] for m in mods)
    unknown = sorted((only_set | skip_set) - known)
    if unknown:
        raise SystemExit('未知模块: {}（用 --list 查看）'.format(', '.join(unknown)))
    selected = []
    for m in mods:
        keys = {m['id'], m['short']}
        if only_set and not (keys & only_set):
            continue
        if keys & skip_set:
            continue
        selected.append(m)
    return selected


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    module_dir = os.path.abspath(args.modules_dir)
    mods = discover_modules(module_dir)

    if args.list:
        for m in mods:
            title = '?'
            try:
                title = getattr(load_module(module_dir, m['id']), 'TITLE', m['short'])
            except Exception as e:
                title = '(加载失败: {})'.format(e)
            print('{:<20} {}'.format(m['id'], title))
        return 0

    selected = select_modules(mods, args.only, args.skip)
    if not selected:
        print('没有要运行的模块。', file=sys.stderr)
        return 2

    log = Logger(quiet=args.quiet)
    opts = {
        'days': args.days, 'snapshots': max(1, args.snapshots), 'interval': max(0.2, args.interval),
        'tree_roots': [r.strip() for r in args.tree_roots.split(',') if r.strip()] if args.tree_roots else None,
        'tree_depth': args.tree_depth, 'tree_max_entries': args.tree_max_entries,
        'log_bytes': int(args.log_mb * 1024 * 1024),
        'max_file_bytes': args.max_file_kb * 1024, 'deep': args.deep,
    }
    ctx = Context(opts, verbose=args.verbose)
    started = time.time()
    out_path, stem = resolve_output(args.output, ctx.username, ctx.hostname, started, VERSION)
    if os.path.exists(out_path) or os.path.exists(out_path + '.partial'):
        print('输出文件已存在: {}'.format(out_path), file=sys.stderr)
        return 2
    out_dir = os.path.dirname(out_path)
    if not os.path.isdir(out_dir):
        print('输出目录不存在: {}'.format(out_dir), file=sys.stderr)
        return 2
    if not os.access(out_dir, os.W_OK):
        print('输出目录不可写: {}（可用 -o 指定其他目录）'.format(out_dir), file=sys.stderr)
        return 2

    if not args.no_nice:
        try:
            os.nice(10)
        except Exception:
            pass

    log('采集开始  版本={}  主机={}  用户={}(uid={}{})  Python={}  模块数={}'.format(
        VERSION, ctx.hostname, ctx.username, ctx.uid, ', root' if ctx.is_root else ', 非root',
        platform.python_version(), len(selected)))
    if VERSION == UNKNOWN_VERSION:
        log('警告: 未能读取版本号（version.txt 缺失或为空，它应与 collect.py 放在同一目录），版本号记为 {}'.format(
            UNKNOWN_VERSION))
    if not sys.platform.startswith('linux'):
        log('警告: 当前系统不是 Linux（{}），多数模块会失败或无结果'.format(sys.platform))
    if ctx.is_root:
        log('提示: 以 root 运行可采集更完整的信息，输出中的敏感配置已脱敏，但仍请妥善保管 zip')
    log('输出文件: {}'.format(out_path))

    zout = ZipOutput(out_path, stem)
    scanner = ReviewScanner()
    records = []
    interrupted = False
    try:
        for idx, m in enumerate(selected, 1):
            tag = '[{:02d}/{:02d}]'.format(idx, len(selected))
            rec = {'id': m['id'], 'title': m['short'], 'status': 'skipped', 'elapsed': 0.0, 'text': '',
                   'text_bytes': 0, 'files': [], 'file_bytes': 0, 'error': None}
            records.append(rec)
            if interrupted:
                rec['status'] = 'interrupted'
                continue
            t0 = time.time()
            try:
                mod = load_module(module_dir, m['id'])
                rec['title'] = getattr(mod, 'TITLE', m['short'])
                if not callable(getattr(mod, 'collect', None)):
                    raise AttributeError('模块缺少 collect(ctx) 函数')
            except Exception:
                rec['status'] = 'fail'
                rec['error'] = '模块加载失败:\n' + traceback.format_exc()
                log('{} 失败 {}  加载出错: {}'.format(tag, m['id'], traceback.format_exc().strip().splitlines()[-1]))
                continue
            log('{} 开始 {} ({})'.format(tag, m['id'], rec['title']))
            timeout = max(10, args.timeout)
            ctx.deadline = time.time() + timeout
            try:
                if args.no_fork:
                    status, text, files, error = run_module_inline(mod, ctx)
                else:
                    status, text, files, error = run_module_isolated(mod, ctx, timeout)
            except KeyboardInterrupt:
                interrupted = True
                status, text, files, error = 'interrupted', '', [], '用户中断（Ctrl-C）'
            rec['elapsed'] = time.time() - t0
            rec['status'] = status
            rec['error'] = error
            if len(text.encode('utf-8', 'replace')) > MAX_MODULE_TEXT:
                text = text.encode('utf-8', 'replace')[:MAX_MODULE_TEXT].decode('utf-8', 'ignore')
                text += '\n[TRUNC] 模块文本输出超过 {}，已截断\n'.format(human(MAX_MODULE_TEXT))
            rec['text'] = text
            rec['text_bytes'] = len(text.encode('utf-8', 'replace'))
            for name, data in files:
                try:
                    arc = zout.write(m['id'] + '/' + safe_arcname(name), data)
                    rec['files'].append(arc[len(m['id']) + 1:])
                    rec['file_bytes'] += len(data)
                    scanner.scan(arc, data)
                except Exception as e:
                    rec['error'] = (rec['error'] or '') + '\n保存文件 {} 失败: {}'.format(name, e)
            if status == 'ok':
                log('{} 成功 {}  用时 {:.2f}s  文本 {}  文件 {} 个/{}'.format(
                    tag, m['id'], rec['elapsed'], human(rec['text_bytes']), len(rec['files']), human(rec['file_bytes'])))
            else:
                last = (error or '').strip().splitlines()[-1:] or ['']
                log('{} {} {}  用时 {:.2f}s  {}'.format(tag, STATUS_CN.get(status, status), m['id'], rec['elapsed'], last[0]))
            if interrupted:
                log('收到中断信号，停止运行后续模块，正在写出已完成的结果……')

        finished = time.time()
        uname = os.uname()
        meta = {
            'collector': 'SecurityCheck', 'version': VERSION, 'format': FORMAT_VERSION,
            'hostname': ctx.hostname, 'os_pretty': read_os_pretty(),
            'kernel': {'system': uname.sysname, 'release': uname.release, 'version': uname.version,
                       'machine': uname.machine},
            'started': now_iso(started), 'finished': now_iso(finished), 'elapsed': finished - started,
            'user': ctx.username, 'uid': ctx.uid, 'is_root': ctx.is_root,
            'python': platform.python_version(), 'python_executable': sys.executable,
            'argv': sys.argv[1:] if argv is None else argv, 'options': opts, 'interrupted': interrupted,
        }
        counts = {}
        for r in records:
            counts[r['status']] = counts.get(r['status'], 0) + 1
        log('采集结束: {}  总用时 {:.1f}s'.format(
            '，'.join('{} {}'.format(STATUS_CN.get(k, k), v) for k, v in sorted(counts.items())), meta['elapsed']))

        report_text = build_report(meta, records)
        scanner.scan('report.txt', report_text)
        zout.write('report.txt', report_text)
        zout.write('review_before_sharing.txt', scanner.build(records))
        meta['review'] = {'redacted': sum(scanner.redacted.values()), 'possible_residual': scanner.total_residual}
        manifest = dict(meta)
        manifest['modules'] = [{k: v for k, v in r.items() if k != 'text'} for r in records]
        zout.write('manifest.json', json.dumps(manifest, ensure_ascii=False, indent=1))
        zout.close()
    except BaseException:
        zout.abort()
        raise
    size = os.path.getsize(out_path)
    log('已生成: {} ({})'.format(out_path, human(size)))
    log('请人工检查: 已脱敏 {} 处，含敏感关键词但未脱敏的行 {} 处——交给分析前请先阅读 zip 内的 review_before_sharing.txt'.format(
        meta['review']['redacted'], meta['review']['possible_residual']))
    # collector.log 已在 zip 关闭前无法再追加，这里把最终日志补写进 zip
    try:
        with zipfile.ZipFile(out_path, 'a', zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            info = zipfile.ZipInfo(stem + '/collector.log', date_time=time.localtime()[:6])
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100600 & 0xFFFF) << 16
            zf.writestr(info, '\n'.join(log.lines) + '\n')
    except Exception as e:
        log('写入 collector.log 失败: {}'.format(e))
    return 0 if not interrupted else 130


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write('\n已中断。\n')
        sys.exit(130)
