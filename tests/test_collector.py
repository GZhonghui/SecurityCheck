# -*- coding: utf-8 -*-
"""采集器的单元测试（仅标准库）。

运行：python3 -B -m unittest discover -s tests -v   （在项目根目录下）
测试只在临时目录中创建文件，不会运行真实的采集模块。
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True

from modules import _lib as L  # noqa: E402


FAKE_MODULES = {
    'm010_good.py': r'''
        TITLE = "正常模块"
        def collect(ctx):
            text = "hello\n[SKIP] /etc/demo.key: 疑似密码/密钥文件（未复制）\n"
            return text, [("a/b.txt", b"data"), ("../../evil.txt", "x"), ("conf.ini", "db_password = leaked123\n")]
    ''',
    'm020_crash.py': '''
        TITLE = "抛异常的模块"
        def collect(ctx):
            raise RuntimeError("boom")
    ''',
    'm030_hang.py': '''
        import time
        TITLE = "卡住的模块"
        def collect(ctx):
            time.sleep(60)
    ''',
    'm040_badreturn.py': '''
        TITLE = "返回值不合法"
        def collect(ctx):
            return 123
    ''',
    'm050_after.py': '''
        TITLE = "后续模块"
        def collect(ctx):
            return "still running"
    ''',
    'm060_exit.py': '''
        import os
        TITLE = "直接退出进程"
        def collect(ctx):
            os._exit(3)
    ''',
    'm070_missing.py': '''
        TITLE = "读取不存在的文件与命令"
        from fakemods import helper
        def collect(ctx):
            return helper.probe(), []
    ''',
    'helper.py': '''
        def probe():
            import os, subprocess
            out = []
            for p in ("/nonexistent/a.conf", "/etc/definitely-missing.conf"):
                out.append("%s exists=%s" % (p, os.path.exists(p)))
            return "\\n".join(out)
    ''',
    '_private.py': 'X = 1\n',
}


class LauncherTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='ssc-test-')
        mdir = os.path.join(cls.tmp, 'fakemods')
        os.mkdir(mdir)
        open(os.path.join(mdir, '__init__.py'), 'w').close()
        for name, body in FAKE_MODULES.items():
            with open(os.path.join(mdir, name), 'w', encoding='utf-8') as f:
                f.write(textwrap.dedent(body))
        cls.out = os.path.join(cls.tmp, 'out.zip')
        cmd = [sys.executable, '-B', os.path.join(ROOT, 'collect.py'), '--modules-dir', mdir, '-o', cls.out,
               '--timeout', '10', '--no-nice']
        cls.proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        cls.zf = zipfile.ZipFile(cls.out)
        cls.names = cls.zf.namelist()
        cls.root = cls.names[0].split('/')[0]

    @classmethod
    def tearDownClass(cls):
        cls.zf.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def read(self, name):
        return self.zf.read(self.root + '/' + name).decode('utf-8')

    def test_exit_code_and_log(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr.decode())
        log = self.proc.stdout.decode()
        self.assertIn('[01/07] 开始 m010_good', log)
        self.assertIn('成功 m010_good', log)
        self.assertIn('失败 m020_crash', log)
        self.assertIn('超时 m030_hang', log)
        self.assertIn('请人工检查', log)

    def test_statuses(self):
        mods = {m['id']: m for m in json.loads(self.read('manifest.json'))['modules']}
        self.assertEqual(mods['m010_good']['status'], 'ok')
        self.assertEqual(mods['m020_crash']['status'], 'fail')
        self.assertIn('boom', mods['m020_crash']['error'])
        self.assertEqual(mods['m030_hang']['status'], 'timeout')
        self.assertEqual(mods['m040_badreturn']['status'], 'fail')
        self.assertEqual(mods['m050_after']['status'], 'ok')
        self.assertEqual(mods['m060_exit']['status'], 'fail')
        self.assertEqual(mods['m070_missing']['status'], 'ok')
        self.assertNotIn('_private', mods)
        self.assertNotIn('helper', mods)

    def test_report_layout(self):
        rep = self.read('report.txt')
        self.assertIn('## 模块 m010_good — 正常模块', rep)
        self.assertIn('-' * 80, rep)
        self.assertIn('still running', rep)
        self.assertNotIn('[FLAG]', rep)
        self.assertIn('review_before_sharing.txt', rep)
        self.assertLess(rep.index('m010_good — '), rep.index('m050_after — '))

    def test_files_and_sanitized_names(self):
        self.assertIn(self.root + '/m010_good/a/b.txt', self.names)
        self.assertEqual(self.zf.read(self.root + '/m010_good/a/b.txt'), b'data')
        self.assertIn(self.root + '/m010_good/evil.txt', self.names)
        for n in self.names:
            self.assertFalse(n.startswith('/') or '..' in n.split('/'), n)
        self.assertIn(self.root + '/collector.log', self.names)

    def test_review_checklist(self):
        review = self.read('review_before_sharing.txt')
        self.assertIn('/etc/demo.key', review)
        self.assertIn('m010_good/conf.ini:1', review)
        self.assertIn('review', json.loads(self.read('manifest.json')))

    def test_version_recorded(self):
        with open(os.path.join(ROOT, 'version.txt'), encoding='utf-8') as f:
            version = f.read().strip()
        self.assertEqual(json.loads(self.read('manifest.json'))['version'], version)
        self.assertIn('版本 {}'.format(version), self.read('report.txt').splitlines()[1])
        self.assertIn('版本={}'.format(version), self.proc.stdout.decode())

    def test_zip_permissions(self):
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o600)

    def test_no_bytecode_written(self):
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'fakemods', '__pycache__')))


def load_collect():
    import importlib.util
    spec = importlib.util.spec_from_file_location('collect_mod', os.path.join(ROOT, 'collect.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class NamingTest(unittest.TestCase):
    def test_default_name(self):
        mod = load_collect()
        path, stem = mod.resolve_output(None, 'ops', 'web-1.example', 1796293883.7, '2026.12.a')
        self.assertEqual(stem, 'ops@web-1.example_1796293883_2026.12.a')
        self.assertEqual(os.path.basename(path), 'ops@web-1.example_1796293883_2026.12.a.zip')
        self.assertEqual(os.path.dirname(path), ROOT)  # 默认与 collect.py 同一目录
        path, stem = mod.resolve_output('/tmp/outdir', 'a b', 'h/x', 1, '../v 1')
        self.assertEqual(path, '/tmp/outdir/a_b@h_x_1_.._v_1.zip')
        path, stem = mod.resolve_output('/tmp/outdir', 'u', 'h', 1, '')
        self.assertEqual(stem, 'u@h_1_unknown')
        path, stem = mod.resolve_output('/tmp/custom.zip', 'u', 'h', 1, '2026.12.a')
        self.assertEqual((path, stem), ('/tmp/custom.zip', 'custom'))


class VersionTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_collect()
        self.tmp = tempfile.mkdtemp(prefix='ssc-ver-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, data):
        path = os.path.join(self.tmp, 'version.txt')
        with open(path, 'wb') as f:
            f.write(data)
        return path

    def test_repo_version_file(self):
        with open(os.path.join(ROOT, 'version.txt'), encoding='utf-8') as f:
            expected = f.read().strip()
        self.assertTrue(re.match(r'^\d{4}\.\d{2}\.[a-z]+$', expected), expected)
        self.assertEqual(self.mod.VERSION, expected)

    def test_read_version(self):
        self.assertEqual(self.mod.read_version(self.write(b'  2026.12.b \n\nignored\n')), '2026.12.b')
        self.assertEqual(self.mod.read_version(self.write(b'2026/12 a\n')), '2026_12_a')
        self.assertEqual(self.mod.read_version(self.write(b'\n  \n')), 'unknown')
        self.assertEqual(self.mod.read_version(os.path.join(self.tmp, 'missing.txt')), 'unknown')
        self.assertEqual(self.mod.read_version(self.tmp), 'unknown')  # 是目录而不是文件

    def test_run_without_version_file(self):
        # 只复制 collect.py（漏传 version.txt）：照常采集，版本号记为 unknown 并给出警告
        shutil.copy(os.path.join(ROOT, 'collect.py'), self.tmp)
        mdir = os.path.join(self.tmp, 'mods')
        os.mkdir(mdir)
        with open(os.path.join(mdir, 'm010_one.py'), 'w', encoding='utf-8') as f:
            f.write('TITLE = "x"\ndef collect(ctx):\n    return "ok\\n", []\n')
        outdir = os.path.join(self.tmp, 'out')
        os.mkdir(outdir)
        proc = subprocess.run([sys.executable, '-B', os.path.join(self.tmp, 'collect.py'), '--modules-dir', mdir,
                               '-o', outdir, '--no-nice'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertIn('version.txt', proc.stdout.decode())
        zips = os.listdir(outdir)
        self.assertEqual(len(zips), 1)
        self.assertTrue(zips[0].endswith('_unknown.zip'), zips[0])
        with zipfile.ZipFile(os.path.join(outdir, zips[0])) as zf:
            root = zips[0][:-4]
            self.assertEqual(json.loads(zf.read(root + '/manifest.json').decode('utf-8'))['version'], 'unknown')


class RedactTest(unittest.TestCase):
    def test_config_mode(self):
        out = L.redact('requirepass Zq8!long\nPasswordAuthentication yes\nproxy_pass http://127.0.0.1:8080;\n'
                       'DB_PASSWORD=s3cr3tvalue\npassword = x1y2z3\nssl_certificate_key /etc/ssl/k.pem;\n', 'config')
        for s in ('Zq8!long', 's3cr3tvalue', 'x1y2z3'):
            self.assertNotIn(s, out)
        self.assertIn('PasswordAuthentication yes', out)
        self.assertIn('proxy_pass http://127.0.0.1:8080', out)
        self.assertIn('/etc/ssl/k.pem', out)

    def test_text_mode_keeps_logs(self):
        line = 'sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2'
        self.assertEqual(L.redact(line, 'text'), line)
        self.assertEqual(L.redact('password requisite pam_pwquality.so', 'text'), 'password requisite pam_pwquality.so')
        self.assertEqual(L.redact('alice ALL=(ALL) NOPASSWD: ALL', 'text'), 'alice ALL=(ALL) NOPASSWD: ALL')

    def test_tokens_and_urls(self):
        out = L.redact('url=https://u:pw1234@h/x redis://:pw2x@127.0.0.1 Authorization: Bearer abcdefghijkl '
                       'ghp_' + 'a' * 36 + ' AKIA' + 'A' * 16, 'text')
        for s in ('pw1234', 'pw2x', 'abcdefghijkl', 'ghp_', 'AKIA'):
            self.assertNotIn(s, out)

    def test_private_key_blocks(self):
        out = L.redact('-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n'
                       '-----BEGIN OpenVPN Static key V1-----\nabc\n-----END OpenVPN Static key V1-----', 'config')
        self.assertNotIn('MIIB', out)
        self.assertNotIn('abc', out)

    def test_cmdline(self):
        out = L.redact_argv(['mysql', '-uroot', '-pTopSecret', '--password=Zz9', '--api-key', 'K1k1', '--port=80'])
        for s in ('TopSecret', '=Zz9', 'K1k1'):
            self.assertNotIn(s, out)
        self.assertIn('--port=80', out)

    def test_env_list(self):
        out = L.redact_env_list(['PATH=/bin', 'NGINX_VERSION=1.25', 'MYSQL_ROOT_PASSWORD=x', 'FOO=bar'])
        self.assertEqual(out, ['PATH=/bin', 'NGINX_VERSION=1.25', 'MYSQL_ROOT_PASSWORD=<REDACTED>', 'FOO=<REDACTED>'])

    def test_well_known_defaults_kept(self):
        out = L.redact('requirepass foobared\nrocommunity public\npassword = Xy9#secretish\n', 'config')
        self.assertIn('foobared', out)
        self.assertIn('public', out)
        self.assertNotIn('Xy9#secretish', out)

    def test_password_hashes_redacted(self):
        out = L.redact('admin:$apr1$abcdefgh$0123456789abcdef\nroot:$6$saltsalt$hashhashhashhash', 'text')
        self.assertNotIn('$apr1$', out)
        self.assertNotIn('$6$', out)

    def test_minimal_mode_keeps_package_versions(self):
        out = L.redact('"js-tokens": "4.0.0"\nminipass: 3.1.6\nresolved "https://u:pw@reg.example/x"\n', 'minimal')
        self.assertIn('"js-tokens": "4.0.0"', out)
        self.assertIn('minipass: 3.1.6', out)
        self.assertNotIn('pw@', out)


class HelpersTest(unittest.TestCase):
    def test_secret_paths(self):
        for p in ('/etc/shadow', '/etc/gshadow-', '/etc/ssh/ssh_host_ed25519_key', '/etc/ssl/private/a.pem', '/etc/ppp/chap-secrets',
                  '/etc/nginx/.htpasswd', '/etc/krb5.keytab', '/etc/letsencrypt/live/x/privkey.pem', '/etc/apt/auth.conf'):
            self.assertTrue(L.is_secret_path(p), p)
        for p in ('/etc/passwd', '/etc/pam.d/common-password', '/etc/ssh/ssh_host_ed25519_key.pub', '/etc/ssh/sshd_config',
                  '/etc/apparmor.d/1password', '/etc/redis/redis.conf', '/etc/letsencrypt/live/x/fullchain.pem'):
            self.assertFalse(L.is_secret_path(p), p)

    def test_abs_paths_skip_redirects(self):
        self.assertEqual(L.abs_paths_in('/bin/bash /opt/x.sh >> /var/log/x.log 2>&1'), ['/bin/bash', '/opt/x.sh'])

    def test_read_bytes_limits(self):
        with tempfile.NamedTemporaryFile('wb', delete=False) as f:
            f.write(b'line1\nline2\nline3\n')
        try:
            data, size, trunc = L.read_bytes(f.name, max_bytes=6)
            self.assertEqual((data, size, trunc), (b'line1\n', 18, True))
            text, trunc = L.read_text(f.name, max_bytes=8, tail=True)
            self.assertEqual(text, 'line3\n')
        finally:
            os.unlink(f.name)

    def test_missing_things_do_not_raise(self):
        self.assertIsNone(L.try_read('/nonexistent/file'))
        self.assertEqual(L.existing(['/nonexistent/*.conf']), [])
        self.assertIn('不存在', L.ls_line('/nonexistent/x'))
        self.assertIn('error', L.stat_dict('/nonexistent/x'))
        files = L.Files()
        self.assertIsNotNone(files.copy('/nonexistent/x'))
        rep = L.Report()
        self.assertIsNone(rep.file('t', '/nonexistent/x'))
        r = rep.cmd('t', ['definitely-not-a-command-xyz'])
        self.assertTrue(r.missing)

    def test_run_forbidden_and_timeout(self):
        self.assertIsNotNone(L.run(['sudo', '-n', 'true']).error)
        self.assertTrue(L.run(['definitely-not-a-command-xyz']).missing)
        self.assertTrue(L.run(['sleep', '5'], timeout=1).timed_out)


if __name__ == '__main__':
    unittest.main()
