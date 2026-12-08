#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
get-cert.py — Sectigo CaaS 最小可用 ACME client

設計目標
  1. 只負責「自己拿到憑證」，不做分發、不做部署
  2. 零額外相依：Python 標準庫 (http.client / hmac / hashlib) + cryptography
  3. 不必用 RDP 點 win-acme 的 19 步精靈
  4. 第一次跑自動以 EAB 註冊帳號並快取重用
  5. 簽完一定回報：檔案位置、到期日、指紋是否改變（用來確認續約真的換掉了）

用法
  python get-cert.py --domain www.example.com --webroot C:/inetpub/wwwroot
  python get-cert.py --domain example.com --domain "*.example.com" --dns-cmd "set-txt.cmd %d %v"
  python get-cert.py --renew-all
  python get-cert.py --self-test

Sectigo 特有參數（優先序：參數 > 環境變數 > <dir>/config.json）
  ACME_SERVER   預設 https://acme.sectigo.com/v2/DV
  ACME_EAB_KID
  ACME_EAB_HMAC
  ACME_EMAIL

注意：本腳本只負責簽發。要套到 nginx / IIS 請自行複製 out/ 下的檔案。
"""

import argparse
import base64
import hashlib
import hmac as hmac_mod
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
except ImportError:
    sys.stderr.write("需要 cryptography 模組:  python -m pip install cryptography\n")
    sys.exit(2)

DEFAULT_SERVER = "https://acme.sectigo.com/v2/DV"
USER_AGENT = "get-cert.py/1.0 (sectigo-caas-minimal)"
DNS_PROPAGATE_WAIT = 90
MAX_POLL = 40

DOMAIN_RE = re.compile(
    r"^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")

ERROR_HINTS = [
    ("unauthorized",
     "多半是域名未加入 CaaS 訂閱授權範圍，或 EAB 與域名不相符 -> 找業務/presale 確認 ADDDOMAIN"),
    ("rejectedIdentifier",
     "該 identifier 不在此訂閱授權範圍內 -> 同上"),
    ("accountDoesNotExist",
     "帳號不存在或 EAB 不被接受 -> 核對 EAB KID/HMAC，或加 --force-new-account 重註冊"),
    # 以下三條是 2026-12 用假 KID 實測 Sectigo 回來的原文對應的提示
    ("Key Identifier was not recognized",
     "EAB KID 打錯、或這個 KID 不屬於此 ACME 帳號區 -> 重新從 CaaS portal 複製 EAB KeyID"),
    ("Request URL in the JWS Protected Header does not match",
     "EAB 內層 url 與實際 POST 的 newAccount URL 不一致 -> 檢查 --server 有無多斜線/路徑不完整"),
    ("MAC mismatch", "EAB HMAC key 不對 -> 重新複製 key；必要時試 --eab-key-base64"),
    ("badNonce", "nonce 失效；腳本會自動重試，反覆出現代表連線被代理改寫"),
    ("rateLimited", "觸發 CA 限流，停止重複 --force，等窗口重置"),
    ("connection", "CA 連不到驗證端點 -> HTTP-01 需對外 80 且根目錄可讀；否則改走 DNS-01"),
    ("dns", "DNS 解析失敗 -> 確認域名存在、NS 已生效"),
    ("malformed", "請求格式錯誤 -> 確認 --server 是否為 https://acme.sectigo.com/v2/DV"),
    ("serverInternal", "CA 端錯誤，稍後重試；連續失敗請帶著 order URL 找 presale"),
    ("tls", "TLS 交握失敗 -> 確認支援 TLS 1.2+，且沒被攔截式代理換掉憑證"),
]


# ---------------------------------------------------------------- 小工具
def b64(raw: bytes) -> str:
    """base64url、去 padding（JWS / JWK 規定）"""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64o(obj) -> str:
    return b64(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii"))


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def log(msg):
    print(f"[{now()}] {msg}", flush=True)


def warn(msg):
    print(f"[{now()}] !! {msg}", flush=True)


def die(msg, code=1):
    print(f"[{now()}] XX {msg}", flush=True)
    sys.exit(code)


def write_secret(path, data: bytes):
    """寫機密檔（私鑰/PFX/帳號金鑰）：建立時就是 0600，不會有「先 644 再 chmod」的空窗。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def notify_fail(args, text):
    """失敗通知（<dir>/config.json 的 notify_* 設定；沒設定就什麼都不做；從不丟例外）。"""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import notify
        notify.send(args.dir, text)
    except Exception:
        pass


def fingerprint(der: bytes) -> str:
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest()[:8])


def hint_for(text):
    for key, hint in ERROR_HINTS:
        if key in (text or ""):
            return hint
    return None


# ---------------------------------------------------------------- HTTP（僅用標準庫）
class Http:
    def __init__(self, timeout=40):
        self.timeout = timeout
        self.ssl_context = None

    def set_ca_bundle(self, ca_path):
        if not os.path.isfile(ca_path):
            die(f"找不到 --ca-bundle 檔案: {ca_path}")
        self.ssl_context = ssl.create_default_context(cafile=ca_path)

    def request(self, url, method="GET", body=None, headers=None,
                headers_only=False, timeout=None, retries=3):
        last = None
        for attempt in range(retries):
            try:
                return self._once(url, method, body, headers, headers_only, timeout)
            except (http.client.HTTPException, socket.timeout, OSError) as exc:
                last = exc
                if attempt == retries - 1:
                    break
                wait = 2 ** attempt * 2
                warn(f"連線異常({type(exc).__name__}: {exc})，{wait}s 後重試 "
                     f"{attempt + 1}/{retries - 1}")
                time.sleep(wait)
        raise RuntimeError(f"HTTP 請求失敗 {method} {url}: {last}")

    def _once(self, url, method, body, headers, headers_only, timeout):
        if url.startswith("https://"):
            rest, default_port, factory = url[8:], 443, http.client.HTTPSConnection
        elif url.startswith("http://"):
            rest, default_port, factory = url[7:], 80, http.client.HTTPConnection
        else:
            raise RuntimeError(f"不支援的 URL: {url}")
        hostport, _, path = rest.partition("/")
        host, _, port = hostport.partition(":")
        if factory is http.client.HTTPSConnection and self.ssl_context is not None:
            conn = factory(host, int(port or default_port),
                           timeout=timeout or self.timeout,
                           context=self.ssl_context)
        else:
            conn = factory(host, int(port or default_port), timeout=timeout or self.timeout)
        hdr = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if headers:
            hdr.update(headers)
        if body is not None and "Content-Type" not in hdr:
            hdr["Content-Type"] = "application/jose+json"
        data = body.encode("utf-8") if isinstance(body, str) else body
        conn.request(method, "/" + path, body=data, headers=hdr)
        resp = conn.getresponse()
        status = resp.status
        rheaders = {k.lower(): v for k, v in resp.getheaders()}
        rbody = b"" if headers_only else resp.read()
        conn.close()
        return status, rheaders, rbody


HTTP = Http()


class AcmeError(Exception):
    def __init__(self, type_, detail, sub, status):
        self.type_, self.detail, self.sub, self.status = type_, detail, sub, status

    def __str__(self):
        s = f"HTTP {self.status} {self.type_} {self.detail}".strip()
        if self.sub:
            s += f"\n        subproblems: {self.sub}"
        # CA 自己打的 detail 通常比我们的通用 hint 精確得多（例如
        # "The Key Identifier was not recognized"），所以兩個都留。
        # 注意匹配順序：先比 detail，再比 type。
        hint = hint_for(self.detail) or hint_for(self.type_)
        if hint:
            s += f"\n        可能原因: {hint}"
        return s


def jload(status, body, ctx=""):
    try:
        return json.loads(body.decode("utf-8"))
    except Exception:
        die(f"{ctx} 無法解析 JSON (HTTP {status}): "
            f"{body.decode('utf-8', 'replace')[:600]}")


# ---------------------------------------------------------------- 設定與機密
def load_config(args):
    cfg = {}
    path = os.path.join(args.dir, "config.json")
    if args.config:
        if not os.path.isfile(args.config):
            die(f"找不到 --config {args.config}")
        with open(args.config, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    elif os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)

    server = (args.server or os.environ.get("ACME_SERVER")
              or cfg.get("server") or DEFAULT_SERVER).rstrip("/")
    kid = args.eab_kid or os.environ.get("ACME_EAB_KID") or cfg.get("eab_kid")
    hk = args.eab_hmac or os.environ.get("ACME_EAB_HMAC") or cfg.get("eab_hmac")
    mail = args.email or os.environ.get("ACME_EMAIL") or cfg.get("email") or ""
    args.dns_cname_target = (args.dns_cname_target
                             or os.environ.get("ACME_DNS_CNAME_TARGET")
                             or cfg.get("dns_cname_target") or "")
    args.pfx_pass = (args.pfx_pass or os.environ.get("ACME_PFX_PASS")
                     or cfg.get("pfx_pass") or None)
    return server, kid, hk, mail


# ---------------------------------------------------------------- JWS / 帳號
class Account:
    def __init__(self, key, kid=None):
        self.key = key
        self.kid = kid

    @staticmethod
    def is_ec(key):
        return isinstance(key.public_key(), ec.EllipticCurvePublicKey)

    @staticmethod
    def load_or_create(path, key_type):
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                return Account(serialization.load_pem_private_key(fh.read(), password=None))
        if key_type == "rsa":
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            key = ec.generate_private_key(ec.SECP256R1())
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        write_secret(path, key.private_bytes(serialization.Encoding.PEM,
                                             serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        log(f"已產生帳號金鑰 {path} ({key_type})")
        return Account(key)

    def public_jwk(self):
        # 故意不排序：JWK 的序列化位元組會被拿去算 EAB HMAC，
        # certbot/josepy 輸出的順序是 (n,e,kty) / (crv,kty,x,y)，必須跟上
        pub = self.key.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            n = pub.public_numbers()
            return {"crv": "P-256", "kty": "EC",
                    "x": b64(n.x.to_bytes(32, "big")),
                    "y": b64(n.y.to_bytes(32, "big"))}
        n = pub.public_numbers()
        return {"n": b64(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")),
                "e": b64(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big")),
                "kty": "RSA"}

    def thumbprint(self):
        """RFC 7638 JWK Thumbprint，key authorization 的後半段"""
        return jwk_thumbprint(self.public_jwk())

    def sign(self, payload, url, nonce):
        alg = "ES256" if Account.is_ec(self.key) else "RS256"
        protected = {"alg": alg, "nonce": nonce, "url": url}
        if self.kid:
            protected["kid"] = self.kid
        else:
            protected["jwk"] = self.public_jwk()
        prot = b64o(protected)
        pl = "" if payload is None else b64o(payload)
        signed = f"{prot}.{pl}".encode("ascii")
        if Account.is_ec(self.key):
            sig = self.key.sign(signed, ec.ECDSA(hashes.SHA256()))
        else:
            sig = self.key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        return json.dumps({"protected": prot, "payload": pl, "signature": b64(sig)})


def jwk_thumbprint(jwk):
    """RFC 7638：對「按字典序排序」的 JWK 做 SHA-256，結果為 base64url。

    注意這裡一定ㄧ定要 sort_keys —— 跟 EAB 的 JWK 序列化（不排序）正好相反，
    兩者規則不同，改一個不要順手改到另一個。ACME 伺服器會自己重算這個值來
    核對 key authorization，算錯就直接 unauthorized。
    """
    return b64(hashlib.sha256(
        json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode("ascii")).digest())


def eab_object(account, hmac_key, new_account_url, kid=None,
               key_encoding="raw", json_style="compact"):
    """產生 newAccount 用的 externalAccountBinding（RFC 8555 7.3.4）。

    這裡只實作「標準內層 JWS」一種寫法，因為 2026-12 拿假 KID 直打
    https://acme.sectigo.com/v2/DV/newAccount 實測出 Sectigo 的硬規則：

      • 內層 protected MUST 含 url，且要等於實際 POST 的 newAccount URL
        —— 少了得到 400 "The JWS Protected Header MUST contain the Request URL"；
          填錯 URL 得到 401 "...does not match the actual Request"。
        （所以常見的「扁平 HMAC」形式在 Sectigo 根本過不了，不做）
      • payload MUST 是 JWK 本身。改放 DER(SPKI) 會被拒：
        400 "A Key Type MUST be specified"
      • 內層 MUST NOT 帶 nonce：400 "A Replay Nonce MUST NOT be present"

    以下兩個開關是「各家 CA 確實不一致」而保留的應變項，
    對 Sectigo 兩者預設值都能過（已在 live endpoint 驗證 HMAC 能通到
    鑰識別檢查這一步）：

    key_encoding="raw"    : 把 HMAC key 當作 ASCII 文字直接用（Sectigo 預設）
    key_encoding="base64" : 先把 key 做 base64url 解碼（certbot/josepy 的作風）
    json_style="compact"  : JWK 序列化密湊、無空格（acme.sh 作風，Sectigo 可用）
    json_style="spaced"   : 預設分隔符、有空格（certbot 作風，Sectigo 也可用）
    """
    sep = (",", ":") if json_style == "compact" else (", ", ": ")
    # EAB 的 JWK 序列化故意「不排序」：Sectigo 與 certbot 都用 json.dumps(jwk)
    # 的原生順序 (n,e,kty)/(crv,kty,x,y)。EAB 是 HMAC 過這段位元組，
    # 順序差一點簽章就不同。（跟 RFC 7638 thumbprint 必須 sort_keys 正好相反）
    jwk_bytes = json.dumps(account.public_jwk(), separators=sep).encode("ascii")

    # protected 先保持「明文 JSON」，因為 JWS 的 Signing Input 要用它，
    # 到回傳時才 base64url（跟 certbot 回傳的欄位格式一致）
    protected = json.dumps({"alg": "HS256", "kid": kid, "url": new_account_url},
                           sort_keys=True, separators=sep)
    payload = b64(jwk_bytes)
    # RFC 7515 §5.1：Signing Input = BASE64URL(UTF8(Protected)).BASE64URL(Payload)
    # —— protected 要再 b64 一遍，certbot/josepy 的 _msg() 就是這樣
    signing_input = f"{b64(protected.encode('ascii'))}.{payload}".encode("ascii")

    key_bytes = b64d(hmac_key) if key_encoding == "base64" else hmac_key.encode("ascii")
    mac = hmac_mod.new(key_bytes, signing_input, hashlib.sha256).digest()
    return {"protected": b64(protected.encode("ascii")),
            "payload": payload,
            "signature": b64(mac)}


# ---------------------------------------------------------------- ACME
class Acme:
    def __init__(self, server, account, workdir):
        self.server = server
        self.account = account
        self.workdir = workdir
        self.directory = None
        self._nonce = None

    def dir(self):
        if self.directory is None:
            st, hdr, body = HTTP.request(self.server)
            if st != 200:
                die(f"directory 抓取失敗 HTTP {st}: {body[:300]!r}")
            try:
                self.directory = json.loads(body)
            except Exception:
                die(f"directory 不是 JSON（HTTP {st}）-> 極可能被防火牆/代理攔截，"
                    f"或 URL 少了 /v2/DV: {body[:200]!r}")
            self._nonce = hdr.get("replay-nonce")
            missing = [k for k in ("newNonce", "newAccount", "newOrder")
                       if k not in self.directory]
            if missing:
                die(f"directory 缺少必要欄位 {missing}，這看起來不是 ACME directory")
            log("directory OK")
            for k in ("newNonce", "newAccount", "newOrder", "revokeCert"):
                if k in self.directory:
                    log(f"    {k:12s} {self.directory[k]}")
        return self.directory

    def nonce(self, fresh=False):
        if fresh or not self._nonce:
            st, hdr, _ = HTTP.request(self.dir()["newNonce"], method="HEAD",
                                      headers_only=True)
            self._nonce = hdr.get("replay-nonce")
            if not self._nonce:
                die(f"newNonce 沒回 replay-nonce (HTTP {st}) "
                    f"-> 通常代表中間設備吃掉了 header")
        n, self._nonce = self._nonce, None
        return n

    def post(self, url, payload):
        for attempt in range(4):
            nonce = self.nonce(fresh=(attempt > 0))
            st, hdr, resp = HTTP.request(url, "POST",
                                         self.account.sign(payload, url, nonce))
            self._nonce = hdr.get("replay-nonce") or self._nonce
            if st == 409:
                loc = hdr.get("location")
                warn(f"409 accountIsDuplicate -> 改用回傳 kid: {loc}")
                if loc:
                    self.account.kid = loc
                    continue
            if st >= 400:
                j = jload(st, resp, "POST")
                sub = "; ".join(f"{s.get('type')}: {s.get('detail')}"
                                for s in j.get("subproblems", [])
                                if isinstance(s, dict))
                err = AcmeError(j.get("type", "?"), j.get("detail", ""), sub, st)
                if "badNonce" in j.get("type", "") and attempt < 3:
                    warn(f"badNonce，取新 nonce 重試 ({attempt + 1}/3)")
                    continue
                raise err
            return st, hdr, resp
        raise RuntimeError("POST 重試次數用盡")

    def get_json(self, url, ctx=""):
        st, hdr, resp = HTTP.request(url)
        self._nonce = hdr.get("replay-nonce") or self._nonce
        if st >= 400:
            j = jload(st, resp, ctx)
            raise AcmeError(j.get("type", "?"), j.get("detail", ""), "", st)
        return st, hdr, resp

    # ---- 註冊 ----
    def ensure_account(self, email, kid, hk, force_new, eab_key_enc="raw",
                       eab_json_style="compact"):
        acct_file = os.path.join(self.workdir, "account.json")
        if not force_new and os.path.isfile(acct_file):
            try:
                with open(acct_file, "r", encoding="utf-8") as fh:
                    d = json.load(fh)
                if d.get("server") == self.server and d.get("kid"):
                    self.account.kid = d["kid"]
                    log(f"使用已註冊帳號 kid={self.account.kid}")
                    log("    （換 CA 或 EAB 失效時請加 --force-new-account）")
                    return
                warn(f"account.json 綁的是 {d.get('server')}，與目前 "
                     f"{self.server} 不同 -> 重新註冊")
            except Exception:
                warn("account.json 損毀 -> 重新註冊")

        payload = {"termsOfServiceAgreed": True, "onlyReturnExisting": False}
        if email:
            payload["contact"] = [f"mailto:{email}"]
        if kid and hk:
            payload["externalAccountBinding"] = eab_object(
                self.account, hk, self.dir()["newAccount"], kid,
                eab_key_enc, eab_json_style)
            log("以 EAB 註冊帳號 (newAccount)，EAB key 解碼 = "
                f"{eab_key_enc} / JWK JSON = {eab_json_style}")
        elif "sectigo" in self.server.lower():
            warn("未提供 EAB KID/HMAC；Sectigo 端通常會直接拒訪")
            warn(f"  請用 --eab-kid / --eab-hmac，或寫入 "
                 f"{os.path.join(self.workdir, 'config.json')}")
        st, hdr, resp = self.post(self.dir()["newAccount"], payload)
        body = jload(st, resp, "newAccount")
        self.account.kid = hdr.get("location")
        if not self.account.kid:
            die("newAccount 沒回 Location header，無法取得帳號 URL")
        log(f"帳號 OK kid={self.account.kid} status={body.get('status')}")
        if body.get("status") in ("deactivated", "revoked"):
            die(f"帳號狀態 {body.get('status')}，需向 CA 重新開帳號")
        os.makedirs(self.workdir, exist_ok=True)
        write_secret(acct_file, json.dumps(
            {"server": self.server, "kid": self.account.kid,
             "registration": body, "saved_at": now()},
            indent=2, ensure_ascii=False).encode("utf-8"))

    # ---- 簽發 ----
    def issue(self, args, domains, outdir):
        order_payload = {"identifiers": [{"type": "dns", "value": d}
                                         for d in domains]}
        st, hdr, resp = self.post(self.dir()["newOrder"], order_payload)
        order_url = hdr.get("location")
        order = jload(st, resp, "newOrder")
        log(f"newOrder OK status={order.get('status')} "
            f"authz={len(order.get('authorizations', []))}")
        log(f"    order URL = {order_url}   （出問題要找 presale 請帶這組）")

        wildcard_of = {d[2:] for d in domains if d.startswith("*.")}
        if wildcard_of:
            log(f"偵測到 wildcard {sorted(' '*0 + '*.' + w for w in wildcard_of)} "
                f"-> 依 ACME 標準只能用 DNS-01")

        # 驗證器狀態（供後續清理）
        pending_txt = []
        written_files = []
        # 預設值：若所有 authz 都已 valid 會全部 continue，下面仍會用到 want
        want = args.challenge or ("dns-01" if (args.dns_cmd or args.dns_webhook)
                                  else "http-01")

        for auth_url in order.get("authorizations", []):
            st, _, resp = self.get_json(auth_url, "authz")
            auth = json.loads(resp)
            ident = auth.get("identifier", {}).get("value", "?")
            if auth.get("status") == "valid":
                log(f"authz {ident} 已 valid（同一訂單曾驗過），跳過")
                continue

            want = args.challenge
            if ident in wildcard_of:
                if want and want != "dns-01":
                    warn(f"{ident} 有 wildcard 需求，驗證方式強制改為 dns-01")
                want = "dns-01"
            if not want:
                want = "dns-01" if (args.dns_cmd or args.dns_webhook) else "http-01"

            chs = auth.get("challenges", [])
            ch = next((c for c in chs if c.get("type") == want), None)
            if ch is None:
                die(f"authz {ident} 不提供 {want}；CA 給了 "
                    f"{[c.get('type') for c in chs]}")

            token = ch["token"]
            kata = key_authorization(token, self.account)
            if want == "http-01":
                if not args.webroot:
                    die(f"authz {ident} 要走 http-01 需要 --webroot 指向網站根目錄\n"
                        f"        （若這台不是公網入口，改用 --dns-cmd 走 DNS-01）")
                path = write_http01(args.webroot, token, kata)
                written_files.append(path)
                log(f"已寫入驗證檔 {path}")
                if not args.no_selfcheck:
                    selfcheck_http(f"http://{ident}/.well-known/acme-challenge/{token}",
                                   kata)
            else:
                value = b64(hashlib.sha256(kata.encode("ascii")).digest())
                qname = validation_qname(ident, args.dns_cname_target)
                if qname != f"_acme-challenge.{ident}":
                    log(f"CNAME 委派模式：TXT 寫在 {qname}"
                        f"（_acme-challenge.{ident} 的 CNAME 要先到）")
                if args.dns_cmd:
                    run_dns_cmd(args.dns_cmd, qname, value, args.dns_ttl, "set")
                elif args.dns_webhook:
                    dns_webhook(args.dns_webhook, qname, value, args.dns_ttl,
                                ident, "set")
                else:
                    print("\n  本腳本沒拿到 DNS 寫入方式，請手動加 TXT 後按 Enter：\n")
                    print(f"      名稱  {qname}")
                    print(f"      類型  TXT")
                    print(f"      內容  {value}")
                    print(f"      TTL   {args.dns_ttl}\n")
                    try:
                        input("  加好後按 Enter 繼續（Ctrl-C 中止）: ")
                    except EOFError:
                        pass
                pending_txt.append((qname, value))
                if args.dns_propagate:
                    wait_dns(qname, value, args.dns_propagate)

            log(f"提交 {want} 驗證 {ident}")
            self.post(ch["url"], {})
            log("提交完成，等待 CA 驗證")

        # 輪詢 authorization
        for auth_url in order.get("authorizations", []):
            for _ in range(MAX_POLL):
                st, _, resp = self.get_json(auth_url, "authz")
                auth = json.loads(resp)
                status = auth.get("status")
                if status == "valid":
                    break
                if status in ("invalid", "deactivated", "revoked"):
                    errs = [f"{c['error'].get('type')}: {c['error'].get('detail')}"
                            for c in auth.get("challenges", [])
                            if isinstance(c.get("error"), dict)]
                    hint = "\n".join(f"        {h}" for h in
                                     filter(None, (hint_for(e) for e in errs)))
                    die(f"authz {auth.get('identifier', {}).get('value')} "
                        f"驗證失敗 status={status}\n        "
                        + ("\n        ".join(errs) or "CA 未提供 error 明細")
                        + ("\n" + hint if hint else ""))
                time.sleep(3)
            else:
                die("authorization 驗證逾時；若用 DNS 請加大 --dns-propagate")

        # 輪詢 order -> ready
        for _ in range(MAX_POLL):
            st, _, resp = self.get_json(order_url, "order")
            order = json.loads(resp)
            if order.get("status") == "ready":
                break
            if order.get("status") == "invalid":
                die("order 變成 invalid")
            time.sleep(2)
        else:
            die("order 一直沒進入 ready")
        log("order ready")

        # CSR
        if args.csr_file:
            with open(args.csr_file, "rb") as fh:
                raw = fh.read()
            if raw.lstrip()[:5] == b"-----":            # PEM CSR -> DER
                raw = x509.load_pem_x509_csr(raw).public_bytes(
                    serialization.Encoding.DER)
            csr_b64 = b64(raw)
            key_path = args.private_key or os.path.join(outdir, "privkey.pem")
            log(f"使用外部 CSR {args.csr_file}（部署時請自行搭配對應私鑰）")
        else:
            key_path = os.path.join(outdir, "privkey.pem")
            if os.path.isfile(key_path):
                with open(key_path, "rb") as fh:
                    key = serialization.load_pem_private_key(fh.read(), password=None)
                log(f"沿用既有域名私鑰 {key_path}")
            else:
                kt = args.key_type.lower()
                if kt == "rsa2048":
                    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                elif kt in ("rsa", "rsa3072"):
                    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
                elif kt == "rsa4096":
                    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
                elif kt == "ec384":
                    key = ec.generate_private_key(ec.SECP384R1())
                else:  # ecc / ec256
                    key = ec.generate_private_key(ec.SECP256R1())
                os.makedirs(outdir, mode=0o700, exist_ok=True)
                write_secret(key_path, key.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
                log(f"已產生域名私鑰 {key_path} ({args.key_type})")
            csr_b64 = b64(build_csr(domains, key).public_bytes(
                serialization.Encoding.DER))

        st, _, resp = self.post(order["finalize"], {"csr": csr_b64})
        log(f"finalize 提交 HTTP {st}")

        cert_url = None
        for _ in range(MAX_POLL):
            st, _, resp = self.get_json(order_url, "order")
            order = json.loads(resp)
            if order.get("status") == "valid":
                cert_url = order.get("certificate")
                break
            if order.get("status") == "invalid":
                die("finalize 失敗 order=invalid；最常見是 CSR 的 SAN 與 order "
                    "的 identifiers 不一致")
            time.sleep(2)
        else:
            die("憑證簽發逾時")

        st, hdr, cert_body = HTTP.request(cert_url)
        self._nonce = hdr.get("replay-nonce") or self._nonce
        if st != 200 or not cert_body.strip():
            die(f"憑證下載失敗 HTTP {st}: {cert_body[:200]!r}")

        # 落地
        os.makedirs(outdir, exist_ok=True)
        blocks = [b for b in cert_body.decode("utf-8", "replace")
                  .replace("\r\n", "\n").split("-----BEGIN CERTIFICATE-----") if b.strip()]
        chain = "".join("-----BEGIN CERTIFICATE-----" + b for b in blocks)
        if not chain.endswith("\n"):
            chain += "\n"
        if len(blocks) < 2:
            warn("CA 只回了 leaf 沒附 chain；部分客戶端需自行補中間憑證")

        with open(os.path.join(outdir, "fullchain.cer"), "w", newline="") as fh:
            fh.write(chain)
        with open(os.path.join(outdir, "cert.cer"), "w", newline="") as fh:
            fh.write("-----BEGIN CERTIFICATE-----" + blocks[0])
        if len(blocks) > 1:
            with open(os.path.join(outdir, "chain.cer"), "w", newline="") as fh:
                fh.write("".join("-----BEGIN CERTIFICATE-----" + b for b in blocks[1:]))
        der = x509.load_pem_x509_certificate(chain.encode()).public_bytes(
            serialization.Encoding.DER)
        with open(os.path.join(outdir, "cert.der"), "wb") as fh:
            fh.write(der)

        info = parse_cert(chain)
        meta = {"domains": domains, "server": self.server, "kid": self.account.kid,
                "order_url": order_url, "cert_url": cert_url,
                "fingerprint_sha256": fingerprint(der),
                "not_after": info["not_after"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                "san": info["san"], "issuer": info["issuer"],
                "key_type": args.key_type, "challenge": want,
                "outdir": outdir, "issued_at": now()}

        # DNS TXT 清理（不清理不會弄壞憑證，但殘留記錄會越堆越多，
        # 而且有人拿旧 TXT 去重放驗證會造成混淆）
        for qname, value in pending_txt:
            # ident 就是 qname 去掉 _acme-challenge. 前綴（與寫入時對稱）
            _dom = qname[len("_acme-challenge."):] if qname.startswith("_acme-challenge.") else qname
            if args.dns_cmd and not args.keep_txt:
                try:
                    run_dns_cmd(args.dns_cmd, qname, "", 0, "rm")
                except SystemExit:
                    warn(f"TXT 清理失敗 {qname}（不影響憑證效力，請手動移除）")
            elif args.dns_webhook and not args.keep_txt:
                try:
                    dns_webhook(args.dns_webhook, qname, "", 0, _dom, "rm")
                except SystemExit:
                    warn(f"TXT 清理失敗 {qname}（不影響憑證效力，請手動移除）")
            elif not args.keep_txt and not args.dns_webhook:
                log(f"（手動模式）可移除殘留 TXT: {qname}")

        # PFX
        if args.pfx_pass:
            pfx = os.path.join(outdir, "cert.pfx")
            try:
                k = serialization.load_pem_private_key(
                    open(key_path, "rb").read(), password=None)
                leaf = x509.load_pem_x509_certificate(chain.encode())
                others = [x509.load_pem_x509_certificate(b.encode()) for b in blocks[1:]]
                blob = pkcs12.serialize_key_and_certificates(
                    b"sectigo", k, leaf, others,
                    serialization.BestAvailableEncryption(args.pfx_pass.encode()))
                write_secret(pfx, blob)
                meta["pfx"] = pfx
                log(f"PFX 已匯出 {pfx}")
                warn("PFX 密碼只是本地容器密碼，與 Sectigo 帳號無關；"
                     "IIS Central Certificate Store 多台共用時密碼必須統一")
            except Exception as exc:
                warn(f"PFX 匯出失敗（不影響 PEM）: {type(exc).__name__}: {exc}")

        with open(os.path.join(outdir, "issued.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2, ensure_ascii=False)
        return meta, key_path


# ---------------------------------------------------------------- 驗證輔助
def key_authorization(token, account):
    return f"{token}.{account.thumbprint()}"


def write_http01(webroot, token, kata):
    root = os.path.join(webroot, ".well-known", "acme-challenge")
    try:
        os.makedirs(root, exist_ok=True)
        path = os.path.join(root, token)
        with open(path, "w", newline="") as fh:
            fh.write(kata)
    except PermissionError as exc:
        die(f"無法寫入 {root}\n"
            f"        Linux  : sudo mkdir -p '{root}' && sudo chown -R $USER "
            f"'{os.path.join(webroot, '.well-known')}'\n"
            f"        Windows: icacls \"{root}\" /grant \"%USERNAME%\":(OI)(CI)F\n"
            f"        原始錯誤: {exc}")
    return path


def selfcheck_http(url, expect):
    """CA 抓不到時會白等幾十秒，先自己打一次並當場給解法"""
    try:
        st, _, body = HTTP.request(url, timeout=15, retries=1)
        got = body.decode("utf-8", "replace").strip()
    except Exception as exc:
        warn(f"本地自檢打不通 {url}: {type(exc).__name__}: {exc}")
        warn("  代表公網 CA 多半也打不通 -> 確認 80 對外，或改用 --dns-cmd 走 DNS-01")
        return False
    if st == 200 and got == expect.strip():
        log(f"本地自檢 OK  {url}")
        return True
    warn(f"本地自檢異常 {url} -> HTTP {st}，前 60 字 {got[:60]!r}")
    warn("  若 expect 沒出現常見原因：")
    warn("  - IIS: 站點要有明確 hostname 綁定（預設站/catch-all/萬用匹配 無法通過 HTTP-01）")
    warn("  - IIS: .well-known 需要 web.config，否則 404（win-acme 問你時要選 y）")
    warn("  - 有 CDN/WAF 快took 驗證檔：把 /.well-known/ 設為不快取")
    warn("  - 這台在 LB/NAT 後面不是公網入口：改走 DNS-01")
    return False


def run_dns_cmd(tpl, qname, value, ttl, action):
    cmd = (tpl.replace("%d", qname).replace("%v", value)
              .replace("%t", str(ttl)).replace("%a", action))
    log(f"DNS 指令: {cmd}")
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    except Exception as exc:
        die(f"--dns-cmd 無法執行: {exc}")
    if r.stdout.strip():
        print("        " + r.stdout.strip().replace("\n", "\n        "))
    if r.returncode != 0:
        die(f"--dns-cmd 回傳 {r.returncode}: {r.stderr.strip()[:400]}")


def dns_webhook(url, qname, value, ttl, domain, action):
    body = json.dumps({"action": action, "qname": qname, "value": value,
                       "ttl": ttl, "domain": domain})
    st, _, resp = HTTP.request(url, "POST", body,
                               {"Content-Type": "application/json"}, retries=1)
    if st >= 400:
        die(f"--dns-webhook 回 HTTP {st}: {resp[:300]!r}")
    log(f"dns-webhook OK [{action}] {qname}")


# ---- 自己發 DNS 查詢（不依賴 dig / nslookup 的難解析輸出） ----
def dns_query(qname, qtype=16, servers=("1.1.1.1", "8.8.8.8", "168.95.1.1")):
    """qtype 16=TXT（回字串 list），5=CNAME（回目標域名 list）。"""
    qname = qname.rstrip(".")
    tid = int.from_bytes(os.urandom(2), "big")
    pkt = (tid.to_bytes(2, "big") + (0x0100).to_bytes(2, "big")
           + (1).to_bytes(2, "big") + b"\0\0\0\0")
    for lb in qname.split("."):
        enc = lb.encode("idna") if not lb.isascii() else lb.encode("ascii")
        pkt += bytes([len(enc)]) + enc
    pkt += b"\0" + qtype.to_bytes(2, "big") + (1).to_bytes(2, "big")

    for ns in servers:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(4)
            s.sendto(pkt, (ns, 53))
            data, _ = s.recvfrom(65535)
            s.close()
            if len(data) < 12 or int.from_bytes(data[:2], "big") != tid:
                continue
            if int.from_bytes(data[2:4], "big") & 0x000F:      # TC -> 改 TCP 太重，跳過
                continue
            ancount = int.from_bytes(data[6:8], "big")
            if ancount == 0:
                continue
            i = 12
            while i < len(data) and data[i] != 0:              # 跳過 QNAME
                i += 1 + data[i]
            i += 5                                             # QTYPE+QCLASS
            out = []
            for _ in range(ancount):
                if i >= len(data):
                    break
                if data[i] & 0xC0:                             # 壓縮名稱
                    i += 2
                else:
                    while i < len(data) and data[i] != 0:
                        i += 1 + data[i]
                    i += 1
                if i + 10 > len(data):
                    break
                rtype = int.from_bytes(data[i:i + 2], "big")
                rdlen = int.from_bytes(data[i + 8:i + 10], "big")
                i += 10
                if rtype == 5 and i + rdlen <= len(data):   # CNAME
                    j, labels = i, []
                    while j < len(data):
                        ln = data[j]
                        if ln & 0xC0:                        # 壓縮指標
                            j += 2
                            break
                        if ln == 0:
                            j += 1
                            break
                        labels.append(data[j + 1:j + 1 + ln].decode("ascii", "replace"))
                        j += 1 + ln
                    if labels:
                        out.append(".".join(labels) + ".")
                if rtype == 16 and i + rdlen <= len(data):
                    j, txts = 0, []
                    while j < rdlen:
                        ln = data[i + j]
                        txts.append(data[i + j + 1:i + j + 1 + ln].decode("ascii", "replace"))
                        j += 1 + ln
                    out.append("".join(txts))
                i += rdlen
            if out:
                return out
        except Exception:
            continue
    return doh_query(qname, qtype)   # UDP 全部落空 -> DoH 備援


def doh_query(qname, qtype=16):
    """DoH (DNS over HTTPS) 備援：UDP/53 被攔截/封鎖時改用 HTTPS 解析。
    回傳值格式與 dns_query 一致：TXT 回字串 list，CNAME 回目標域名 list。"""
    import urllib.parse
    q = urllib.parse.quote(qname.rstrip("."))
    for url in ("https://1.1.1.1/dns-query", "https://dns.google/resolve",
                "https://dns.alidns.com/resolve"):
        try:
            st, _, resp = HTTP.request(f"{url}?name={q}&type={qtype}", "GET",
                                       None, {"Accept": "application/dns-json"},
                                       retries=1, timeout=6)
            if st != 200:
                continue
            j = json.loads(resp)
            if j.get("Status") not in (0, 3):     # 3=NXDOMAIN，繼續試下一家
                continue
            out = []
            for a in j.get("Answer", []):
                if a.get("type") != qtype:
                    continue
                v = a.get("data", "")
                if qtype == 16:                   # TXT: DoH 帶外層引號
                    v = v.strip('"')
                elif qtype == 5 and not v.endswith("."):
                    v += "."
                out.append(v)
            if out:
                return out
        except Exception:
            continue
    return []


def validation_qname(ident, cname_target=""):
    """DNS-01 驗證用的 TXT 名稱。
    一般：_acme-challenge.<域名>。
    CNAME 委派（--dns-cname-target）：使用者在 _acme-challenge.<域名> 建
    CNAME 指向 target，CA 會沿 CNAME 去查 _acme-challenge.<target>，
    所以 TXT 要寫在 target 那一側 —— 委派建一次，之後完全免碰。"""
    tgt = (cname_target or "").strip().strip(".")
    if tgt:
        return f"_acme-challenge.{tgt}"
    return f"_acme-challenge.{ident}"


def wait_dns(qname, expect, limit):
    deadline = time.time() + limit
    first = True
    while True:
        recs = dns_query(qname)
        if expect in recs:
            log(f"DNS 已生效  {qname} -> {expect[:20]}...")
            return True
        if first:
            log(f"等待 DNS 生效 {qname}（上限 {limit}s）目前: {recs or '無 TXT 紀錄'}")
            first = False
        if time.time() >= deadline:
            break
        time.sleep(5)
    warn(f"等待逾時仍未看到 TXT {qname} -> {expect}")
    warn("  - 委派/CNAME 情境請確認 _acme-challenge 的 CNAME 有指向你寫入的平台")
    warn("  - 或加 --dns-propagate 300 拉長等待；極端情況用 --no-dns-wait 跳過自檢")
    return False


def parse_cert(pem):
    c = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    san = []
    try:
        san = c.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass
    na = c.not_valid_after_utc
    nb = c.not_valid_before_utc
    try:
        sigalg = c.signature_algorithm_oid._name
    except Exception:
        sigalg = str(c.signature_algorithm_oid)
    return {"not_after": na, "not_before": nb, "san": san,
            "issuer": c.issuer.rfc4514_string(),
            "subject": c.subject.rfc4514_string(), "sig": sigalg,
            "serial": format(c.serial_number, "x")}


def build_csr(domains, key, cn=None):
    """SAN 只放非 wildcard 名稱；wildcard 由 order 的 identifiers 授權（CA 判定）"""
    non_wc = [d for d in domains if not d.startswith("*.")]
    cn = cn or (non_wc[0] if non_wc else domains[0][2:])
    b = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn[:64])])
    builder = x509.CertificateSigningRequestBuilder().subject_name(b)
    if non_wc:
        # 用 add_extension 纔會產生正確的 X.509v3 SubjectAlternativeName 擴充；
        # add_attribute 對 SAN 是無效的，會被 CA 拒掉
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in non_wc]),
            critical=False)
    return builder.sign(key, hashes.SHA256())


# ---------------------------------------------------------------- 主流程
def run(args, domains=None, reuse_outdir=None):
    domains = domains or args.domain
    if not domains:
        die("請用 --domain 指定至少一個域名（--help 有範例）")
    domains = sorted(set(domains))
    for d in domains:
        if not DOMAIN_RE.match(d):
            die(f"域名格式看起來不對: {d!r}")

    server, kid, hk, mail = load_config(args)
    os.makedirs(args.dir, exist_ok=True)
    acct = Account.load_or_create(os.path.join(args.dir, "account_key.pem"),
                                 args.account_key_type)
    acme = Acme(server, acct, args.dir)

    slug = domains[0].replace("*.", "star.")
    if len(domains) > 1:
        slug += f"+{len(domains) - 1}more"
    outdir = reuse_outdir or os.path.join(args.dir, "out", slug)

    mode = ("DNS-01" if (args.dns_cmd or args.dns_webhook or args.challenge == "dns-01")
            else "HTTP-01")
    log("=" * 62)
    log(f"ACME server : {server}")
    log(f"域名        : {', '.join(domains)}")
    log(f"驗證方式    : {mode}")
    log(f"輸出目錄    : {outdir}")
    log("=" * 62)

    acme.ensure_account(mail, kid, hk, args.force_new_account,
                        "base64" if args.eab_key_base64 else "raw",
                        "spaced" if args.eab_json_spaced else "compact")

    old_fp = None
    meta_path = os.path.join(outdir, "issued.json")
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                old_fp = json.load(fh).get("fingerprint_sha256")
        except Exception:
            pass

    try:
        meta, key_path = acme.issue(args, domains, outdir)
    except AcmeError as exc:
        print()
        die(f"ACME 流程失敗:\n        {exc}")

    left = (datetime.strptime(meta["not_after"], "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days

    print()
    print("=" * 62)
    print("  簽發成功")
    print(f"  域名      : {', '.join(meta['san'] or domains)}")
    print(f"  Issuer    : {meta['issuer']}")
    print(f"  到期      : {meta['not_after']}  (剩 {left} 天)")
    print(f"  金鑰類型  : {meta['key_type']} / {meta['challenge']}")
    print(f"  SHA256    : {meta['fingerprint_sha256']}")
    if old_fp:
        changed = old_fp != meta["fingerprint_sha256"]
        print(f"  指紋改變  : {'YES  <- 續約真的換掉了新憑證' if changed else 'NO  <- CA 回同一張（尚未進入續約窗口，屬正常）'}")
    print("  檔案      :")
    for f in sorted(os.listdir(outdir)):
        p = os.path.join(outdir, f)
        print(f"              {p}  ({os.path.getsize(p)} B)")
    print("=" * 62)
    print("  下一步（自己接，本腳本不做部署）：")
    nf = os.path.join(outdir, "fullchain.cer").replace("\\", "/")
    nk = key_path.replace("\\", "/")
    print(f"    nginx  ssl_certificate      {nf};")
    print(f"    nginx  ssl_certificate_key  {nk};")
    print(f"    nginx  nginx -t && nginx -s reload")
    print(f"    IIS    Import-PfxCertificate -FilePath <cert.pfx> "
          f"-CertStoreLocation Cert:\\LocalMachine\\My")
    print("    排程   schtasks /create ... 或 crontab -e 定期跑: "
          f"python {os.path.basename(__file__)} --renew-all")
    print()
    return 0


def renew_all(args):
    """對 <dir>/out 下每張憑證檢查剩餘天數，進入窗口就重簽。
    註：真正的 ACME client 會比對剩餘期；此處刻意透明 —— 你也可以用 --force 強制。"""
    base = os.path.join(args.dir, "out")
    if not os.path.isdir(base):
        die(f"沒有 {base}，先簽一張再說")
    found, rc = [], 0
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name, "issued.json")
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    found.append((os.path.join(base, name), json.load(fh)))
            except Exception as exc:
                rc = 1
                warn(f"{p} 讀不了（{type(exc).__name__}），略過這一張")
                notify_fail(args, f"憑證續約：{p} 損毀無法讀取，這張不會被續約")
    if not found:
        die(f"{base} 下沒有任何可讀的 issued.json")

    log(f"找到 {len(found)} 張憑證，續約窗口 = 剩餘 < {args.renew_days} 天")

    def days_left(m):
        try:
            return (datetime.strptime(m["not_after"], "%Y-%m-%dT%H:%M:%SZ")
                    .replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
        except Exception:
            return None

    for outdir, meta in found:
        left = days_left(meta)
        label = ", ".join(meta.get("domains") or [os.path.basename(outdir)])
        print(f"--- {os.path.basename(outdir)}  剩 {left} 天  "
              f"(到期 {meta.get('not_after')})")
        if left is not None and left > args.renew_days and not args.force:
            print("    尚未進入續約窗口，跳過")
            continue
        failed = None
        try:
            run(args, domains=meta.get("domains"), reuse_outdir=outdir)
        except SystemExit as exc:
            if exc.code not in (0, None):
                failed = f"結束碼 {exc.code}"
        except Exception as exc:                      # 網路等非 ACME 例外，也不要中斷其他憑證
            failed = f"{type(exc).__name__}: {exc}"
        if failed:
            rc = 1
            warn(f"{os.path.basename(outdir)} 續約失敗（{failed}）")
            notify_fail(args, f"憑證續約失敗：{label}（{failed}）。到期 {meta.get('not_after')}，"
                              f"剩 {left} 天；詳見 renew.log")
            continue
        # 續約後再讀一次，確認真的有換新、而且不是快到期
        try:
            with open(os.path.join(outdir, "issued.json"), encoding="utf-8") as fh:
                left2 = days_left(json.load(fh))
        except Exception:
            left2 = None
        if left2 is not None and left2 < 14:
            rc = 1
            notify_fail(args, f"憑證 {label} 續約後仍只剩 {left2} 天，請檢查")
    return rc


# ---------------------------------------------------------------- 離線自測
def self_test(args):
    print("=" * 62)
    print("  離線自測（完全不連 ACME 伺服器）")
    print("=" * 62)
    fails = []

    def ck(name, cond, detail=""):
        print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
        if not cond:
            fails.append(name)

    # base64url
    ck("base64url 使用 -_ 且去 padding", b64(b"\xfb\xff\xbf") == "-_-_")
    ck("base64url 把 +/ 換成 -_", b64(b"\xfa\xfb\xfc") == "-vv8"
       and "+" not in b64(bytes(range(256))) and "/" not in b64(bytes(range(256))))
    ck("base64url 可還原", b64d(b64(b"\x00\x10\x20\xff")) == b"\x00\x10\x20\xff")
    ck("base64url 去 padding 後長度符合 ceil(4n/3) 規則",
       (len(b64(b"a")), len(b64(b"ab")), len(b64(b"abc"))) == (2, 3, 4))
    ck("JWS JSON 為排序緊湊格式", b64o({"b": 1, "a": 2}) == "eyJhIjoyLCJiIjoxfQ")

    # RSA JWS
    acct = Account(rsa.generate_private_key(65537, 2048))
    j = json.loads(acct.sign({"x": 1}, "https://x/y", "NONCE123"))
    ck("JWS 三段結構正確", set(j) == {"protected", "payload", "signature"})
    prot = json.loads(b64d(j["protected"]))
    ck("未註冊時用 jwk 而非 kid", "jwk" in prot and "kid" not in prot)
    ck("nonce 正確帶入 protected", prot.get("nonce") == "NONCE123")
    ck("url 正確帶入 protected（ACME 會驗）", prot.get("url") == "https://x/y")
    ck("alg = RS256", prot.get("alg") == "RS256")
    try:
        acct.key.public_key().verify(b64d(j["signature"]),
                                     f"{j['protected']}.{j['payload']}".encode(),
                                     padding.PKCS1v15(), hashes.SHA256())
        ck("RS256 簽章可驗回", True)
    except Exception as exc:
        ck("RS256 簽章可驗回", False, str(exc))

    # 已註冊後改用 kid
    acct.kid = "https://acme/acct/1"
    p2 = json.loads(b64d(json.loads(acct.sign({}, "https://x/y", "N"))["protected"]))
    ck("註冊後改用 kid 且不再外洩 jwk", p2.get("kid") == "https://acme/acct/1"
       and "jwk" not in p2)
    ck("空 payload 簽章 = 僅 protected 為空字串 payload",
       json.loads(acct.sign({}, "https://x/y", "N"))["payload"] == "eyJ9"[:0] + "e30")

    # ECDSA JWS
    acpte = Account(ec.generate_private_key(ec.SECP256R1()))
    je = json.loads(acpte.sign({"x": 1}, "https://x/y", "N"))
    pe = json.loads(b64d(je["protected"]))
    ck("EC 帳號使用 ES256", pe.get("alg") == "ES256")
    ck("EC jwk = P-256，x/y 各 43 字元",
       pe["jwk"] == {"kty": "EC", "crv": "P-256",
                     "x": pe["jwk"]["x"], "y": pe["jwk"]["y"]}
       and len(pe["jwk"]["x"]) == 43 and len(pe["jwk"]["y"]) == 43)
    try:
        acpte.key.public_key().verify(b64d(je["signature"]),
                                      f"{je['protected']}.{je['payload']}".encode(),
                                      ec.ECDSA(hashes.SHA256()))
        ck("ES256 簽章可驗回", True)
    except Exception as exc:
        ck("ES256 簽章可驗回", False, str(exc))

    # ---- 測試向量 ----
    # 這些值不是手抄的：全部由 fx/ 下的 fixture 金鑰經過 openssl 獨立復核後寫入。
    # 要重產：python make-fixtures.py   （會重算並報出新的向量）
    FIX_DIR = os.environ.get("GETCERT_FX") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "fx")
    FIX_KEY = os.path.join(FIX_DIR, "fixture-rsa-key.pem")
    FIX_CER = os.path.join(FIX_DIR, "fixture-cert.pem")
    FIX_DER = os.path.join(FIX_DIR, "fixture-cert.der")
    FIX_TP = "ug_4ek16GYsHZkBYwkdtxWJ6grLYr1N0n2kcByouzf0"
    FIX_FP = "1168BCE8063D5F7EE293C710EFB9157D97D3D7AFF6FE9AE216A0AD25722373D7"
    FIX_MSG = json.dumps(
        {"e": "AQAB", "kty": "RSA",
         "n": "uGf2uDM3WIgCwBaWEo5dnDfJTXZfkoRHG4S5GPdgeuADkpskdlGZijUh"
              "ishGQAPgnU3YVXDufwt7QRD9kDfwKAwRwZL89I5SsI5RY2sRvkzhhd5YPH"
              "rQkAM76fdAEpS2SbXMuW0SdqYgRuEj5LsQTyED0XbwLidHmmNRbFXM5EUB"
              "F3oGVS8QXpjBQU2ARspXHwJZpd1uo89Bo3d38nuoDQGSOnkGydckrTkei4"
              "BJIgPq8BEHOpZ7hcVCb4ELtON7f9yIRfw6eBLMdJmi2poiYna2rxft6J32"
              "3rzRxC58tq_EEp2GFHwSRnc-yJ121mZbdRjajkGkxLDA4Em8oNsrWw"},
        sort_keys=True, separators=(",", ":")).encode("ascii")
    FIX_SIG = (
        "o9HsqVKQajEnr9FFjBkRlX5KfI5ZuDVoJ77IKB4JaB3dPL-m5VjroQuiT8vml"
        "eimHO6G-i_3M3721Ip1eCOxc1sasBk1OD5pTN9kHeUTB-Jtrwd2BvJavIUq8QT"
        "fS1UfGZ9tVHubVzQWsXNU_UQqon6xMXcKiUTWdDOmeEOlNjYSkSqcaBUBzwexZ"
        "9JqU2z-v6itQN71BigQbto3j1d3vktpGpQ6LNt59UQPGbH57j_2t7KMU7p5-O4"
        "LTCYBnB-D67Tstpp_vdJBbfGLXbKGB2E84TxYTP2-2Ls8m67WvhCyeuvdxlspA"
        "pnrhw0FX_Q8jdcWUwyYoe1g9bsUSebgCw")

    # JWK Thumbprint：固定 JWK 必得固定值（openssl dgst 已交差核對）
    jwk_vec = json.loads(FIX_MSG)
    tpv = jwk_thumbprint(jwk_vec)
    ck("JWK Thumbprint 等於 openssl 交差算出的向量", tpv == FIX_TP, tpv)
    ck("JWK Thumbprint 為 43 字元 base64url 無 padding",
       bool(re.fullmatch(r"[A-Za-z0-9_-]{43}", tpv)))
    ck("JWK Thumbprint 穩定可重現", tpv == jwk_thumbprint(jwk_vec))
    ck("JWK Thumbprint 會隨金鑰改變（不是常數）",
       tpv != jwk_thumbprint({"kty": "EC", "crv": "P-256", "x": "A" * 43, "y": "B" * 43}))

    fixture_ok = all(os.path.isfile(p) for p in (FIX_KEY, FIX_CER, FIX_DER))
    if fixture_ok:
        with open(FIX_KEY, "rb") as fh:
            vk = serialization.load_pem_private_key(fh.read(), password=None)
        ck("RS256 對固定訊息的簽章等於 openssl 驗證過的向量",
           b64(vk.sign(FIX_MSG, padding.PKCS1v15(), hashes.SHA256())) == FIX_SIG)
        try:
            vk.public_key().verify(b64d(FIX_SIG), FIX_MSG,
                                   padding.PKCS1v15(), hashes.SHA256())
            ck("能驗回 openssl 產出的簽章（交叉確認 padding）", True)
        except Exception as exc:
            ck("能驗回 openssl 產出的簽章（交叉確認 padding）", False, str(exc))
        ck("指紋演算法與 openssl -fingerprint -sha256 一致",
           hashlib.sha256(open(FIX_DER, "rb").read()).hexdigest().upper() == FIX_FP)
        info = parse_cert(open(FIX_CER, encoding="utf-8").read())
        ck("parse_cert 到期日正確（fixture = 2026-03-31）",
           info["not_after"].strftime("%Y-%m-%d") == "2026-03-31",
           str(info["not_after"]))
        ck("parse_cert SAN 正確",
           set(info["san"]) == {"fixture.test", "*.fixture.test"}, str(info["san"]))
        ck("parse_cert 讀到 Issuer", "fixture.test" in info["issuer"], info["issuer"])
    else:
        warn(f"跳過 fixture 測試（找不到 {FIX_KEY}）")

    # key authorization / dns-01 值
    # 註：acct 是本次隨機生成的金鑰，thumbprint 不會等於 fixture 的 tpv，
    #     所以這裡驗「結構」而不驗 tpv 值（tpv 已單獨用向量驗過）
    kata = key_authorization("tok", acct)
    ck("key authorization = token.JWKThumbprint",
       kata.startswith("tok.") and kata.endswith("." + acct.thumbprint())
       and kata.count(".") == 1)
    ck("key authorization 用的是本帳號自己的 thumbprint，不是任何常數",
       acct.thumbprint() != tpv and len(acct.thumbprint()) == 43)
    val = b64(hashlib.sha256(kata.encode()).digest())
    ck("dns-01 TXT 值為 43 字元（單一 TXT 字串可容納，不會撞 255 上限）",
       len(val) == 43)
    ck("dns-01 TXT 值會隨 token 改變", val != b64(hashlib.sha256(
        key_authorization("other", acct).encode()).digest()))

    # EAB —— 只做 RFC 8555 標準內層 JWS（Sectigo 實測只收這種，見函式 docstring）
    eab = eab_object(acct, "secretkey", "https://acme/new-acct", "KID123")
    ck("EAB 三段結構正確", set(eab) == {"protected", "payload", "signature"})
    ck("EAB 三個欄位都是 base64url（無 padding、無 +//）",
       all(re.fullmatch(r"[A-Za-z0-9_-]+", eab[k]) for k in eab))
    ep = json.loads(b64d(eab["protected"]))
    ck("EAB 內層 alg=HS256", ep.get("alg") == "HS256")
    ck("EAB 內層 kid 帶 EAB KeyID", ep.get("kid") == "KID123")
    ck("EAB 內層 url 必須綁 newAccount URL（Sectigo 沒帶就 400 拒收）",
       ep.get("url") == "https://acme/new-acct")
    ck("EAB 內層不得帶 nonce（Sectigo 實測會回 Replay Nonce MUST NOT be present）",
       "nonce" not in ep)
    ck("EAB payload 解回來就是 JWK 本身（放 DER 會被 Sectigo 拒收）",
       json.loads(b64d(eab["payload"])) == acct.public_jwk()
       and json.loads(b64d(eab["payload"])).get("kty") in ("RSA", "EC"))
    ck("EAB Signing Input = BASE64URL(protected).BASE64URL(payload)",
       eab["signature"] == b64(hmac_mod.new(
           b"secretkey",
           f"{eab['protected']}.{eab['payload']}".encode("ascii"),
           hashlib.sha256).digest()))
    ck("EAB 密鑰不同就會得到不同簽章（確認 HMAC 真的有用到 key）",
       eab_object(acct, "k1", "https://a", "K")["signature"]
       != eab_object(acct, "k2", "https://a", "K")["signature"])
    ck("EAB url 不同就會得到不同簽章（綁請求 URL，防跨請求重放）",
       eab_object(acct, "k", "https://a/new-acct", "K")["signature"]
       != eab_object(acct, "k", "https://a/other", "K")["signature"])

    # 與第三方參考實作（certbot 的 acme / josepy）逐位元對照。
    # 沒裝 acme 套件時跳過，不影響離線自測。
    try:
        import josepy as _jose
        from acme import messages as _amsg
        from josepy.util import ComparableRSAKey as _CRK, ComparableECKey as _CEK
    except ImportError:
        _jose = None
        warn("未安裝 acme/josepy，跳過與 certbot 參考實作的交叉驗證")
    if _jose:
        acct_pub = acct.key.public_key()
        is_rsa = isinstance(acct_pub, rsa.RSAPublicKey)
        jpub = (_jose.JWKRSA(key=_CRK(acct_pub)) if is_rsa
                else _jose.ECKey(key=_CEK(acct_pub)))

        # (1) 我的 outer JWS 能被 josepy 驗簽 —— 代表 JWS 格式/編碼互通
        pload = {"termsOfServiceAgreed": True, "contact": ["mailto:a@b.c"]}
        sgn = json.loads(acct.sign(pload, "https://acme/new-acct", "N1"))
        try:
            jsig = _jose.Signature.from_json(sgn)
            ok_sig = jsig.verify(json.dumps(pload, sort_keys=True,
                                            separators=(",", ":")).encode("ascii"),
                                 jpub) is True
            ck("outer JWS 能被 josepy（certbot 同款）驗簽通過", ok_sig)
        except Exception as exc:
            ck("outer JWS 能被 josepy（certbot 同款）驗簽通過", False,
               f"{type(exc).__name__}: {exc}")

        # (2)(3) 我的 EAB 與 certbot/acme 逐位元對照
        hk = "c2VjcmV0a2V5"                 # 合法 base64url，免 padding 干擾
        url_na = "https://acme/new-acct"
        official = _amsg.ExternalAccountBinding.from_data(
            account_public_key=jpub, kid="KID123", hmac_key=hk,
            directory={"newAccount": url_na})
        # certbot 用預設 json.dumps（含空格）+ base64 解碼的 key
        mine = eab_object(acct, hk, url_na, "KID123",
                          "base64", "spaced")
        for fld in ("protected", "payload", "signature"):
            ck(f"EAB[{fld}] 與 certbot/acme 逐位元相同",
               mine[fld] == official[fld],
               "" if mine[fld] == official[fld] else
               f"mine={str(mine[fld])[:44]}\n     theirs={str(official[fld])[:44]}")
        # 反面：JSON 分隔符差一個空格，簽章就完全不同（必須能切）
        ck("JSON 分隔符（空格有/無）會改變 EAB 簽章 —— 所以必須可切",
           eab_object(acct, hk, url_na, "K", "base64",
                      "compact")["signature"]
           != eab_object(acct, hk, url_na, "K", "base64",
                         "spaced")["signature"])

        # (4) HMAC key 的 base64url 解碼要跟 josepy 一樣（含 padding 規則）
        for probe in ("ab", "abc", "abcd", "_-_-"):
            ck(f"--eab-key-base64 解碼行為等於 josepy（'{probe}'）",
               b64d(probe) == _jose.b64.b64decode(probe))

        # 黃金標準就是 certbot 本身：拿它的 protected/payload 當輸入，
        # 看自己的 HMAC 能否算出同一個 signature
        def _ref(key_str, style):
            kb = (_jose.b64.b64decode(key_str) if style == "base64"
                  else key_str.encode("ascii"))
            inp = f"{official['protected']}.{official['payload']}".encode("ascii")
            return b64(hmac_mod.new(kb, inp, hashlib.sha256).digest())

        ck("EAB[rfc8555,key=base64,json=spaced] 簽章等於 certbot 的 signature",
           eab_object(acct, hk, url_na, "KID123", "base64",
                      "spaced")["signature"] == official["signature"])
        ck("EAB HMAC 可用同密鑰重算驗證（同輸入同結果）",
           eab_object(acct, hk, url_na, "KID123", "base64",
                      "spaced")["signature"] == _ref(hk, "base64"))

        # 反面：raw 與 base64 兩種密鑰解法簽章不同 —— 兩條路都得留
        hk_raw = "Zm9vYmFyMTIzNA"          # 合法 base64url 且 ASCII-safe
        ck("raw 與 base64 兩種密鑰解碼得到的簽章不同（兩種 CA 實作都存在）",
           eab_object(acct, hk_raw, url_na, "KID123", "raw",
                      "spaced")["signature"]
           != eab_object(acct, hk_raw, url_na, "KID123", "base64",
                         "spaced")["signature"])

    # CSR
    key = ec.generate_private_key(ec.SECP256R1())
    doms = ["api.example.com", "example.com", "*.example.com"]
    c = build_csr(doms, key)
    ck("CSR 自我簽章可驗證", c.is_signature_valid)
    names = c.extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    ck("CSR SAN 含全部非 wildcard 域名",
       set(names) == {"api.example.com", "example.com"})
    ck("CSR SAN 不含 wildcard（wildcard 由 order identifiers 授權）",
       "*.example.com" not in names)
    ck("CSR 可走 DER _roundtrip", x509.load_der_x509_csr(
        c.public_bytes(serialization.Encoding.DER)) is not None)

    # webroot 寫檔
    with tempfile.TemporaryDirectory() as td:
        p = write_http01(td, "TOKEN123", kata)
        rel = os.path.relpath(p, td).replace("\\", "/")
        ck("webroot 寫入 .well-known/acme-challenge/<token>",
           rel == ".well-known/acme-challenge/TOKEN123")
        ck("驗證檔內容就是 key authorization", open(p).read().strip() == kata)

    # 域名驗證
    ck("域名驗證接受 wildcard", bool(DOMAIN_RE.match("*.example.com")))
    ck("域名驗證拒絕非法輸入",
       not any(DOMAIN_RE.match(x) for x in ["not a domain", "-bad.com", "*.com", ""]))

    # 錯誤診斷
    for urn, kw in [("urn:ietf:params:acme:error:unauthorized", "CaaS"),
                    ("urn:ietf:params:acme:error:accountDoesNotExist", "EAB"),
                    ("urn:ietf:params:acme:error:connection", "80")]:
        e = str(AcmeError(urn, "x", "", 403))
        ck(f"錯誤 {urn.split(':')[-1]} 會給可操作提示", kw in e)

    # 憑證解析（自簽一張 90 天的來測）
    k2 = ec.generate_private_key(ec.SECP256R1())
    sub = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.local")])
    cert = (x509.CertificateBuilder()
            .subject_name(sub).issuer_name(sub)
            .public_key(k2.public_key())
            .serial_number(1234)
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc)
                             + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("test.local")]), False)
            .sign(k2, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    info = parse_cert(pem)
    ck("parse_cert 可讀到期日", abs((info["not_after"]
                                     - datetime.now(timezone.utc)).days - 90) <= 1)
    ck("parse_cert 可讀 SAN", info["san"] == ["test.local"])

    # DNS 查詢器（有網就會真的有結果；沒網至少不能崩潰）
    ck("自建 DNS 查詢器回傳 list 且不拋例外",
       isinstance(dns_query("example.com"), list))

    # PFX 匯出鏈路（IIS 那條路）
    with tempfile.TemporaryDirectory() as td:
        kp = os.path.join(td, "k.pem")
        with open(kp, "wb") as fh:
            fh.write(k2.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        blob = pkcs12.serialize_key_and_certificates(
            b"t", k2, cert, [], serialization.BestAvailableEncryption(b"pw"))
        fp = os.path.join(td, "t.pfx")
        with open(fp, "wb") as fh:
            fh.write(blob)
        ck("PFX 可匯出且可被同密碼載回",
         pkcs12.load_key_and_certificates(open(fp, "rb").read(), b"pw")[0] is not None)

    print("=" * 62)
    if fails:
        print(f"  {len(fails)} 項失敗：")
        for f in fails:
            print(f"    - {f}")
        return 1
    print("  全部通過：JWS / EAB / JWK Thumbprint / CSR / 驗證檔 / 憑證解析 實作正確")
    print("  還需要網路才能驗的只有：與 Sectigo 實際往來（帳號、域名授權範圍）")
    print("=" * 62)
    return 0


# ---------------------------------------------------------------- CLI
def build_parser():
    p = argparse.ArgumentParser(
        prog="get-cert.py",
        description="Sectigo CaaS 最小 ACME client（只拿憑證，不做部署）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""範例：
  # 1) 單域名、站就在这台機器、對外 80 可達 -> HTTP-01
  python get-cert.py --eab-kid XXX --eab-hmac YYY --email a@b.com ^
      --domain www.example.com --webroot C:/inetpub/wwwroot

  # 2) Wildcard -> DNS-01，用外部指令寫 TXT（%d 完整名稱 %v 值 %t TTL %a set/rm）
  python get-cert.py --domain example.com --domain "*.example.com" ^
      --dns-cmd "pwsh -File set-txt.ps1 %d %v %t"

  # 3) 沒有 DNS API，先手動加 TXT（腳本會印出要加什麼然後等你按 Enter）
  python get-cert.py --domain "*.example.com" --challenge dns-01

  # 4) 續約排程（建議每天一次；進入剩餘 <30 天才會真的重簽）
  python get-cert.py --renew-all

  # 5) 先驗腳本本身，不連網路
  python get-cert.py --self-test

機密來源優先序： 參數 > 環境變數(ACME_EAB_KID/ACME_EAB_HMAC/ACME_SERVER/ACME_EMAIL) > <dir>/config.json
""")
    p.add_argument("--domain", action="append",
                   help="可重複；wildcard 寫成 \"*.example.com\"")
    p.add_argument("--server", help=f"ACME directory，預設 {DEFAULT_SERVER}")
    p.add_argument("--eab-kid", dest="eab_kid")
    p.add_argument("--eab-hmac", dest="eab_hmac")
    p.add_argument("--email")
    p.add_argument("--config", help="指定 config.json 路徑")
    p.add_argument("--dir", default="./acme-work", help="工作目錄（預設 ./acme-work）")
    p.add_argument("--webroot", help="HTTP-01 網站根目錄")
    p.add_argument("--challenge", choices=["http-01", "dns-01"],
                   help="強制指定驗證方式；wildcard 一律 dns-01")
    p.add_argument("--dns-cmd",
                   help='寫 TXT 的外部指令範本，例: "set-txt.cmd %%d %%v %%t"')
    p.add_argument("--dns-webhook",
                   help="POST JSON {action,qname,value,ttl,domain} 到自己的 DNS 服務")
    p.add_argument("--dns-ttl", type=int, default=120)
    p.add_argument("--dns-cname-target",
                   help="CNAME 委派：_acme-challenge.<域名> 已 CNAME 到此目標，"
                        "TXT 改寫在 _acme-challenge.<目標>（委派一次，之後免碰）")
    p.add_argument("--dns-propagate", type=int, default=DNS_PROPAGATE_WAIT,
                   help="寫入 TXT 後等待生效秒數，0 = 跳過")
    p.add_argument("--no-dns-wait", action="store_true", dest="skip_dns_wait")
    p.add_argument("--keep-txt", action="store_true", help="驗證後不清 TXT")
    p.add_argument("--key-type",
                   choices=["ec256", "ec384", "rsa3072", "rsa4096", "rsa2048", "ecc", "rsa"],
                   default="ec256",
                   help="域名私鑰類型（預設 ec256；RSA 建議 rsa3072 或 rsa4096，舊設備才用 rsa2048）")
    p.add_argument("--account-key-type", choices=["ecc", "rsa"], default="ecc")
    p.add_argument("--csr-file", help="用外部 CSR（PEM 或 DER）")
    p.add_argument("--private-key", help="搭配 --csr-file 記錄對應私鑰位置")
    p.add_argument("--pfx-pass", help="額外匯出 PFX 用的密碼（僅本地容器用途）；"
                        "建議改放 config.json 的 pfx_pass 或環境變數 ACME_PFX_PASS，避免出現在命令列")
    p.add_argument("--force-new-account", action="store_true")
    p.add_argument("--eab-key-base64", action="store_true",
                   help="把 EAB HMAC key 先做 base64url 解碼（certbot 作風；Sectigo 預設不用加）")
    p.add_argument("--eab-json-spaced", action="store_true",
                   help="EAB 的 JWK JSON 改用預設分隔符（含空格，certbot 作風）")
    p.add_argument("--no-selfcheck", action="store_true")
    p.add_argument("--renew-all", action="store_true")
    p.add_argument("--renew-days", type=int, default=30,
                   help="剩餘天數少於此值才續（預設 30；90 天憑證約 1/3）")
    p.add_argument("--force", action="store_true",
                   help="無視窗口強制重簽（會消耗 CA 限流，別反覆跑）")
    p.add_argument("--ca-bundle",
                   help="自訂 CA 根憑證 PEM 路徑（企業內網有自簽 Root CA / SSL Proxy 時使用）")
    p.add_argument("--self-test", action="store_true")
    return p


def main():
    args = build_parser().parse_args()
    if args.ca_bundle:
        HTTP.set_ca_bundle(args.ca_bundle)
    if args.skip_dns_wait:
        args.dns_propagate = 0
    if args.self_test:
        return self_test(args)
    if args.renew_all:
        return renew_all(args)
    try:
        return run(args)
    except SystemExit as exc:
        if exc.code not in (0, None):
            notify_fail(args, f"憑證簽發失敗：{', '.join(args.domain or [])}（結束碼 {exc.code}）")
        raise
    except Exception as exc:
        notify_fail(args, f"憑證簽發發生例外：{type(exc).__name__}: {exc}")
        raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        die("使用者中斷", 130)
