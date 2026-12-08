# -*- coding: utf-8 -*-
"""回歸測試（標準庫 unittest）：python -m unittest discover -s tests -v
涵蓋 v1.1 修正的問題：部署失敗還原、只改符合網域的站台、憑證沒換新不重複部署、
私鑰權限 0600、失敗通知、cf-dns 防呆、renew_all 容錯。
Windows 專屬路徑（IIS / schtasks / icacls）無法在此測試，需在測試機實測。
"""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSIX = os.name == "posix"


def wtext(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def wjson(path, obj):
    with open(path, "w") as fh:
        json.dump(obj, fh)


def rtext(path):
    with open(path) as fh:
        return fh.read()


def rbytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, filename))
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


class Hook(BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        Hook.got.append(json.loads(self.rfile.read(n)))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def start_hook():
    Hook.got = []
    srv = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/hook"


NGINX_CONF = """\
server {
    server_name a.example.com;
    ssl_certificate     /etc/ssl/a.crt;
    ssl_certificate_key /etc/ssl/a.key;
}
server {
    server_name b.other.com;
    ssl_certificate     /etc/ssl/b.crt;
    ssl_certificate_key /etc/ssl/b.key;   # 註解裡的 } 不該影響區塊判斷
}
"""


def make_work(tmp, domains=("a.example.com",), conf=NGINX_CONF, nginx_ok=True, crlf=False,
              webhook=None):
    work = os.path.join(tmp, "work")
    out = os.path.join(work, "out", "site")
    os.makedirs(out)
    wtext(os.path.join(out, "fullchain.cer"), "CERT")
    wtext(os.path.join(out, "privkey.pem"), "KEY")
    os.chmod(os.path.join(out, "privkey.pem"), 0o664)       # 模擬舊版 get-cert 的寬鬆權限
    wjson(os.path.join(out, "issued.json"),
          {"domains": list(domains), "issued_at": "2026-12-08T00:00:00Z",
           "fingerprint_sha256": "AA:BB:CC:DD:EE:FF:00:11"})
    exe = os.path.join(tmp, "nginx")
    with open(exe, "w") as fh:
        fh.write("#!/bin/sh\n" +
                 ('[ "$1" = "-t" ] && { echo "emerg: test failed" >&2; exit 1; }\n' if not nginx_ok else "") +
                 "exit 0\n")
    os.chmod(exe, 0o755)
    confp = os.path.join(tmp, "nginx.conf")
    with open(confp, "w", newline="") as fh:
        fh.write(conf.replace("\n", "\r\n") if crlf else conf)
    wjson(os.path.join(work, "deploy.json"), {"target": "nginx", "nginx_exe": exe, "nginx_conf": confp})
    if webhook:
        wjson(os.path.join(work, "config.json"), {"notify_webhook": webhook})
    return work, confp


def run_deploy(work, *extra):
    return subprocess.run([sys.executable, os.path.join(ROOT, "deploy-certs.py"),
                           "--dir", work, *extra], capture_output=True, text=True)


@unittest.skipUnless(POSIX, "需要 POSIX shell 假 nginx")
class DeployTests(unittest.TestCase):
    def test_only_matching_server_block_is_rewritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, confp = make_work(tmp)
            r = run_deploy(work)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            txt = rtext(confp)
            self.assertIn("/work/deploy/fullchain.pem", txt.split("server {")[1])        # a.example.com 被改
            self.assertIn("/etc/ssl/b.crt", txt)                                          # b.other.com 沒動
            self.assertNotIn("/work/deploy", txt.split("server {")[2])

    def test_failed_nginx_test_restores_config_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, confp = make_work(tmp, nginx_ok=False)
            before = rtext(confp)
            r = run_deploy(work)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertEqual(rtext(confp), before, "-t 失敗必須還原設定檔")
            self.assertFalse(os.path.exists(os.path.join(work, "deploy", "deployed.json")),
                             "失敗不可記成已部署，下次要重試")

    def test_failure_sends_notification(self):
        srv, url = start_hook()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                work, _ = make_work(tmp, nginx_ok=False, webhook=url)
                run_deploy(work)
            self.assertEqual(len(Hook.got), 1)
            self.assertIn("部署失敗", Hook.got[0]["text"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_unchanged_cert_is_not_redeployed_and_no_backup_spam(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, confp = make_work(tmp)
            self.assertEqual(run_deploy(work).returncode, 0)
            baks = lambda: [f for f in os.listdir(tmp) if f.startswith("nginx.conf.bak-")]
            n = len(baks())
            r = run_deploy(work)
            self.assertIn("不需部署", r.stdout)
            self.assertEqual(len(baks()), n)
            self.assertEqual(run_deploy(work, "--force").returncode, 0)
            self.assertEqual(len(baks()), n, "內容沒變就不該再備份")

    def test_private_key_copy_is_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, _ = make_work(tmp)
            run_deploy(work)
            mode = stat.S_IMODE(os.stat(os.path.join(work, "deploy", "privkey.pem")).st_mode)
            self.assertEqual(mode, 0o600)

    def test_crlf_config_is_handled(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, confp = make_work(tmp, crlf=True)
            self.assertEqual(run_deploy(work).returncode, 0)
            raw = rbytes(confp)
            self.assertIn(b"fullchain.pem", raw)
            self.assertIn(b"\r\n", raw, "不應把 CRLF 全轉成 LF")


class MatchTests(unittest.TestCase):
    def test_names_cover(self):
        dc = load("dc", "deploy-certs.py")
        self.assertTrue(dc.names_cover(["www.example.com"], ["*.example.com", "example.com"]))
        self.assertTrue(dc.names_cover(["example.com"], ["example.com"]))
        self.assertTrue(dc.names_cover(["*.example.com"], ["www.example.com"]))
        self.assertFalse(dc.names_cover(["b.other.com"], ["*.example.com", "example.com"]))
        self.assertFalse(dc.names_cover(["_", "~^x$"], ["example.com"]))
        self.assertFalse(dc.names_cover(["badexample.com"], ["*.example.com"]))


class GetCertTests(unittest.TestCase):
    @unittest.skipUnless(POSIX, "權限位元只在 POSIX 有意義")
    def test_write_secret_is_0600(self):
        gc = load("gc", "get-cert.py")
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "k.pem")
            gc.write_secret(p, b"x")
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

    def test_renew_all_survives_corrupt_file_and_notifies(self):
        gc = load("gc2", "get-cert.py")
        srv, url = start_hook()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, "out", "bad"))
                os.makedirs(os.path.join(tmp, "out", "good"))
                wtext(os.path.join(tmp, "out", "bad", "issued.json"), "{not json")
                wjson(os.path.join(tmp, "out", "good", "issued.json"), {"domains": ["ok.example.com"], "not_after": "2099-01-01T00:00:00Z"})
                wjson(os.path.join(tmp, "config.json"), {"notify_webhook": url})
                args = gc.build_parser().parse_args(["--renew-all", "--dir", tmp])
                rc = gc.renew_all(args)
            self.assertEqual(rc, 1)
            self.assertTrue(any("損毀" in m["text"] for m in Hook.got))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_self_test_runs_fixture_cases_by_default(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "get-cert.py"), "--self-test"],
                           capture_output=True, text=True, cwd=tempfile.gettempdir())
        self.assertIn("全部通過", r.stdout, r.stdout[-500:])
        self.assertNotIn("跳過 fixture", r.stdout)


class CfDnsGuardTests(unittest.TestCase):
    def run_cf(self, *a):
        return subprocess.run([sys.executable, os.path.join(ROOT, "cf-dns.py"), *a, "--token", "x"],
                              capture_output=True, text=True, timeout=30)

    def test_refuses_non_acme_names_before_any_network_call(self):
        r = self.run_cf("rm", "example.com", "--zone", "example.com")
        self.assertEqual(r.returncode, 1)
        self.assertIn("拒絕操作", r.stderr)

    def test_refuses_name_outside_zone(self):
        r = self.run_cf("rm", "_acme-challenge.other.org", "--zone", "example.com")
        self.assertEqual(r.returncode, 1)
        self.assertIn("不在 zone", r.stderr)


class NotifyTests(unittest.TestCase):
    def test_webhook_payload(self):
        n = load("notify", "notify.py")
        srv, url = start_hook()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                wjson(os.path.join(tmp, "config.json"), {"notify_webhook": url, "notify_name": "box"})
                self.assertTrue(n.send(tmp, "hello"))
            self.assertEqual(Hook.got[0]["text"], "[box] hello")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_never_raises_when_unconfigured_or_broken(self):
        n = load("notify2", "notify.py")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(n.send(tmp, "x"))
            wjson(os.path.join(tmp, "config.json"), {"notify_webhook": "http://127.0.0.1:1/x"})
            self.assertFalse(n.send(tmp, "x"))


if __name__ == "__main__":
    unittest.main()
