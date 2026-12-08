"""極小的假 ACME 伺服器，只用來讓 get-cert.py 走完整端到端流程。
故意把 Sectigo 實測到的 EAB 硬規則實作出來，當作行為迴歸測試。"""
import base64, hashlib, hmac as H, json, re, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

KID, KEY = "TESTKID", "c2VjcmV0S0VZ"
CA_KEY = rsa.generate_private_key(65537, 2048)
state = {"orders": {}, "authz": {}, "vald": set()}

def d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def e(s):
    if isinstance(s,str): s=s.encode()
    return base64.urlsafe_b64encode(s).decode().rstrip("=")

class H_(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj=None, extra=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Replay-Nonce", "MOCKNONCE1")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def _err(self, code, urn, detail):
        self._send(code, {"type": f"urn:ietf:params:acme:error:{urn}", "detail": detail})
    def do_HEAD(self): self._send(200)
    def do_GET(self):
        if self.path.startswith("/challoc/"):
            tok = self.path.split("/")[-1]
            state["vald"].add(tok)
            return self._send(200, {"status": "valid", "token": tok,
                                    "url": self.path, "type": "dns-01"})
        if self.path == "/dir":
            b = "http://127.0.0.1:%d" % self.server.server_address[1]
            return self._send(200, {"newNonce": b + "/nonce", "newAccount": b + "/new-acct",
                                    "newOrder": b + "/new-order", "revokeCert": b + "/revoke",
                                    "keyChange": b + "/key-change",
                                    "meta": {"termsOfService": "http://x/tos"}})
        if self.path.startswith("/authz/"):
            tok = self.path.split("/")[-1]
            return self._send(200, {"status": "valid" if tok in state["vald"] else "pending",
                                    "identifier": state["authz"].get(tok, {"type": "dns", "value": "x"}),
                                    "challenges": [{"type": state["authz"].get(tok, {}).get("ct", "dns-01"),
                                                    "url": f"http://127.0.0.1:{self.server.server_address[1]}/challoc/{tok}",
                                                    "token": tok, "status": "pending"}]})
        if self.path.startswith("/order/"):
            o = state["orders"][self.path.split("/")[-1]]
            return self._send(200, o)
        if self.path.startswith("/chal/"):  # 直接 POST 到 /chal 的路徑（相容）
            tok = self.path.split("/")[-1]
            state["vald"].add(tok)
            return self._send(200, {"status": "valid", "token": tok,
                                    "url": self.path, "type": "dns-01"})
        if self.path.startswith("/cert/"):
            ident = state["orders"][self.path.split("/")[-1]]["identifiers"][0]["value"]
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ident)])
            now = datetime(2026, 1, 1, tzinfo=timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(state.get("pubkey") or CA_KEY.public_key()).serial_number(7)
                    .not_valid_before(now).not_valid_after(now + timedelta(days=90))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(ident)]), False)
                    .sign(CA_KEY, hashes.SHA256()))
            body = cert.public_bytes(serialization.Encoding.PEM)
            self.send_response(200); self.send_header("Content-Type",
                "application/pem-certificate-chain"); self.send_header("Replay-Nonce","N")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
            return
        self._send(404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        j = json.loads(self.rfile.read(n))
        prot = json.loads(d(j["protected"]))
        pay = d(j["payload"]) if j["payload"] else b""
        if self.path == "/new-acct":
            body = json.loads(pay) if pay else {}
            eab = body.get("externalAccountBinding")
            if not eab: return self._err(400, "malformed", 'The request must include a value for the "externalAccountBinding" field')
            ip = json.loads(d(eab["protected"]))
            if ip.get("alg") != "HS256": return self._err(400, "malformed", "alg must be HS256")
            if "url" not in ip: return self._err(400, "malformed", "[External Account Binding] The JWS Protected Header MUST contain the Request URL")
            url = "http://127.0.0.1:%d/new-acct" % self.server.server_address[1]
            if ip["url"] != url: return self._err(401, "unauthorized", "[External Account Binding] The Request URL in the JWS Protected Header does not match the actual Request")
            if "nonce" in ip: return self._err(400, "malformed", "[External Account Binding] A Replay Nonce MUST NOT be present")
            if ip.get("kid") != KID: return self._err(400, "malformed", "[External Account Binding] The Key Identifier was not recognized")
            jwk = json.loads(d(eab["payload"]))
            if "kty" not in jwk: return self._err(400, "malformed", "[External Account Binding] A Key Type MUST be specified")
            sig_in = f"{eab['protected']}.{eab['payload']}".encode()
            for k in (KEY.encode(), d(KEY)):
                if e(H.new(k, sig_in, hashlib.sha256).digest()) == eab["signature"]: break
            else:
                return self._err(400, "malformed", "[External Account Binding] MAC mismatch")
            return self._send(201, {"status": "valid", "orders": "/accts/1/orders"},
                              {"Location": "http://127.0.0.1:%d/acct/1" % self.server.server_address[1]})
        if self.path == "/new-order":
            body = json.loads(pay)
            idents = body["identifiers"]
            oid = "o1"; aid = "t1"
            state["authz"][aid] = {"type": "dns", "value": idents[0]["value"], "ct": "dns-01"}
            base = "http://127.0.0.1:%d" % self.server.server_address[1]
            state["orders"][oid] = {"status": "ready", "identifiers": idents,
                                    "authorizations": [f"{base}/authz/{aid}"],
                                    "finalize": f"{base}/finalize/{oid}",
                                    "certificate": f"{base}/cert/{oid}"}
            return self._send(201, state["orders"][oid], {"Location": f"{base}/order/{oid}"})
        if self.path.startswith("/challoc/") or self.path.startswith("/chal/"):
            # 真實 CA 收到 challenge POST 就會去驗證並標記 valid
            tok = self.path.split("/")[-1]
            state["vald"].add(tok)
            return self._send(200, {"status": "valid", "token": tok,
                                    "url": self.path, "type": "dns-01"})
        if self.path.startswith("/finalize/"):
            # 真實 CA 的 finalize 之後，order 狀態會轉為 valid（用戶端會輪詢確認）
            # 並用 CSR 裡的公鑰簽憑證（用戶端下載後要能跟自己的私鑰配對成 PFX）
            try:
                raw = d(j["payload"])          # {"csr": base64url(DER)}
                import base64 as _b
                payload = json.loads(raw)
                if isinstance(payload, dict) and "csr" in payload:
                    s2 = payload["csr"]
                    raw = _b.urlsafe_b64decode(s2 + "=" * (-len(s2) % 4))
                csr = (x509.load_der_x509_csr(raw) if raw[:1] != b"-"
                       else x509.load_pem_x509_csr(raw))
                state["pubkey"] = csr.public_key()
            except Exception as ex:
                print("finalize CSR 解析失敗:", ex)
            state["orders"]["o1"]["status"] = "valid"
            return self._send(200, state["orders"]["o1"],
                              {"Location": "http://127.0.0.1:%d/finalize/o1"
                               % self.server.server_address[1]})
        self._send(200, {"status": "valid"})

srv = HTTPServer(("127.0.0.1", 0), H_)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
print(port)
import time
while True: time.sleep(3600)
