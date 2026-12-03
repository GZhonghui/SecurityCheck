#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""安全地解压 SecurityCheck 采集脚本（collect.py）生成的报告 zip。

报告来自被检查的服务器——如果服务器已被入侵，zip 内容可能被篡改，因此按不可信数据处理：
  - 拒绝绝对路径、..、反斜杠路径、符号链接/设备文件、不在同一顶层目录下的条目；
  - 限制条目数、单文件大小、总大小与压缩比（防 zip 炸弹）；
  - 只创建普通文件（权限 0600）与目录（0700），不保留可执行位；
  - 目标目录已存在时拒绝覆盖。

用法:
  python3 -I extract_report.py REPORT.zip [REPORT2.zip ...] [-d 输出目录]
输出: 每个 zip 一行 JSON（解压位置、主机名、采集时间、模块状态等），供 Agent 读取。
"""

import argparse
import json
import os
import stat
import sys
import zipfile

MAX_ENTRIES = 300000
MAX_FILE = 512 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024 * 1024
MAX_RATIO = 400


class Unsafe(Exception):
    pass


def check_members(zf):
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise Unsafe('条目过多: {}'.format(len(infos)))
    tops = set()
    total = 0
    for info in infos:
        name = info.filename
        if not name or '\\' in name or name.startswith('/') or (len(name) > 1 and name[1] == ':'):
            raise Unsafe('非法路径: {!r}'.format(name))
        parts = [p for p in name.split('/') if p]
        if any(p in ('.', '..') for p in parts) or any('\x00' in p for p in parts):
            raise Unsafe('非法路径: {!r}'.format(name))
        mode = (info.external_attr >> 16) & 0o170000
        if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise Unsafe('不允许的文件类型（符号链接/设备等）: {!r}'.format(name))
        if info.file_size > MAX_FILE:
            raise Unsafe('单个文件过大: {!r} {}'.format(name, info.file_size))
        if info.compress_size and info.file_size / float(info.compress_size) > MAX_RATIO and info.file_size > 64 * 1024 * 1024:
            raise Unsafe('压缩比异常（疑似 zip 炸弹）: {!r}'.format(name))
        total += info.file_size
        tops.add(parts[0])
    if total > MAX_TOTAL:
        raise Unsafe('解压后总大小过大: {}'.format(total))
    if len(tops) != 1:
        raise Unsafe('zip 中应只有一个顶层目录，实际: {}'.format(sorted(tops)[:5]))
    return tops.pop(), infos


def extract(zip_path, out_dir):
    with zipfile.ZipFile(zip_path) as zf:
        top, infos = check_members(zf)
        target_root = os.path.join(out_dir, top)
        if os.path.exists(target_root):
            raise Unsafe('目标已存在，拒绝覆盖: {}'.format(target_root))
        os.makedirs(target_root, mode=0o700)
        base = os.path.realpath(out_dir)
        for info in infos:
            dest = os.path.realpath(os.path.join(out_dir, info.filename))
            if not dest.startswith(base + os.sep):
                raise Unsafe('路径越界: {!r}'.format(info.filename))
            if info.filename.endswith('/'):
                os.makedirs(dest, mode=0o700, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            written = 0
            with os.fdopen(fd, 'wb') as out, zf.open(info) as src:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_FILE:
                        raise Unsafe('实际解压大小超过限制: {!r}'.format(info.filename))
                    out.write(chunk)
    return target_root


def summarize(root):
    info = {'dir': root, 'report': os.path.join(root, 'report.txt')}
    try:
        with open(os.path.join(root, 'manifest.json'), encoding='utf-8') as f:
            m = json.load(f)
        info.update({
            'hostname': m.get('hostname'), 'os': m.get('os_pretty'), 'kernel': (m.get('kernel') or {}).get('release'),
            'started': m.get('started'), 'is_root': m.get('is_root'), 'user': m.get('user'),
            'collector_version': m.get('version'), 'review': m.get('review'),
            'modules': {x.get('id'): x.get('status') for x in m.get('modules', [])},
        })
        info['failed_modules'] = [k for k, v in info['modules'].items() if v != 'ok']
    except (OSError, ValueError) as e:
        info['manifest_error'] = str(e)
    return info


def main():
    ap = argparse.ArgumentParser(description='安全解压 SecurityCheck 采集报告')
    ap.add_argument('zips', nargs='+')
    ap.add_argument('-d', '--dest', default='server-security-review', help='输出目录（默认 ./server-security-review）')
    args = ap.parse_args()
    os.makedirs(args.dest, mode=0o700, exist_ok=True)
    rc = 0
    for z in args.zips:
        try:
            root = extract(z, args.dest)
            print(json.dumps(summarize(root), ensure_ascii=False))
        except (Unsafe, zipfile.BadZipFile, OSError) as e:
            rc = 1
            print(json.dumps({'zip': z, 'error': str(e)}, ensure_ascii=False))
    return rc


if __name__ == '__main__':
    sys.exit(main())
