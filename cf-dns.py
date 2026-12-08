# -*- coding: utf-8 -*-
"""Cloudflare DNS-01 TXT 記錄寫入器（供 get-cert.py --dns-cmd 使用）
====================================================================
只依賴 Python 標準庫。Token 來源優先序：
    --token > --token-file <路徑> > 環境變數 CLOUDFLARE_TOKEN
（排程環境下建議 --token-file，密鑰不进命令列）

用法：
    cf-dns.py set <記錄名> <值> [TTL] [--zone example.com] [--token-file ...]
    cf-dns.py rm  <記錄名>          [--zone ...] [--token-file ...]
    cf-dns.py --check --zone example.com --token-file ...   （驗證 Token 與 zone）

get-cert.py 的 --dns-cmd 模板接法（%a=set/rm %d=記錄名 %v=值 %t=TTL）：
    "python.exe" "D:\\dev\\cf-dns.py" --token-file "D:\\acme\\cf_token.txt" --zone example.com %a %d %v %t

Cloudflare API Token 申請：
    Dashboard -> 右上頭像 -> My Profile -> API Tokens -> Create Token
    用模板「Edit and view DNS zones」，或自訂权限：
        Zone / DNS / Edit + Zone / Zone / Read（Include -> 你的 zone）
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"


def die(m):
    print(f"cf-dns: !! {m}", file=sys.stderr)
    sys.exit(1)


def api(method, path, token, body=None, attempts=4):
    data = json.dumps(body).encode() if body is not None else None
    j = None
    for i in range(attempts):
        req = urllib.request.Request(API + path, method=method)
        req.add_header("Authorization", "Bearer " + token)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, data, timeout=20) as r:
                j = json.loads(r.read())
            break
        except urllib.error.HTTPError as e:
            retriable = e.code == 429 or e.code >= 500
            try:
                j = json.loads(e.read() or b"{}")
            except Exception:
                j = None
            if retriable and i < attempts - 1:
                time.sleep(2 ** (i + 1))          # 2s, 4s, 8s
                continue
            if j is None:
                die(f"Cloudflare 回 HTTP {e.code}（非 JSON）")
            break
        except Exception as e:
            if i < attempts - 1:
                time.sleep(2 ** (i + 1))
                continue
            die(f"連不上 Cloudflare API: {e}")
    if not j.get("success", False):
        errs = j.get("errors") or []
        msg = "; ".join(f"[{e.get('code')}] {e.get('message')}" for e in errs)
        die(f"Cloudflare API 錯誤: {msg or 'unknown'}"
            + ("（Token 問題：檢查是否整串複製無空白/換行；"
               "確認權限含 Zone/DNS/Edit 且 Include 了這個 zone）"
               if any(e.get("code") in (10000, 6003, 9109, 10001) for e in errs)
               else ""))
    return j.get("result")


def get_token(args):
    if args.token:
        return args.token.strip()
    if args.token_file:
        with open(args.token_file, encoding="utf-8") as fh:
            t = fh.read().strip()
        if t:
            return t
    t = os.environ.get("CLOUDFLARE_TOKEN", "").strip()
    if t:
        return t
    die("找不到 API Token（用 --token / --token-file / 環境變數 CLOUDFLARE_TOKEN 任一）")


def zone_id(token, zone):
    res = api("GET", f"/zones?name={zone}&status=active&per_page=1", token)
    if not res:
        die(f"帳號底下找不到作用中的 zone {zone!r}"
            "（確認域名確實托管在這個 Cloudflare 帳號）")
    return res[0]["id"]


def txt_records(token, zid, name):
    recs = api("GET",
               f"/zones/{zid}/dns_records?type=TXT&name={name}&per_page=100",
               token) or []
    return [r for r in recs if r.get("type") == "TXT"]


def main():
    ap = argparse.ArgumentParser(description="Cloudflare DNS-01 TXT 寫入器")
    ap.add_argument("action", nargs="?", choices=["set", "rm"])
    ap.add_argument("qname", nargs="?")
    ap.add_argument("value", nargs="?", default="")
    ap.add_argument("ttl", nargs="?", default="0")
    ap.add_argument("--zone", required=True)
    ap.add_argument("--token")
    ap.add_argument("--token-file")
    ap.add_argument("--check", action="store_true",
                    help="只驗證 Token 與 zone 是否存在")
    args = ap.parse_args()

    if not args.check:
        if not args.action or not args.qname:
            die("需要 action(set/rm) 與記錄名；或用 --check 測試設定")
        name = args.qname.rstrip(".").lower()
        zl = args.zone.strip(".").lower()
        if not name.startswith("_acme-challenge."):
            die(f"拒絕操作 {name!r}：本工具只處理 _acme-challenge. 開頭的驗證記錄"
                "（避免誤刪 SPF/DKIM 等其他 TXT）")
        if not (name == zl or name.endswith("." + zl)):
            die(f"記錄名 {name!r} 不在 zone {args.zone!r} 之下")

    token = get_token(args)
    zid = zone_id(token, args.zone)

    if args.check:
        print(f"cf-dns: OK Token 有效，zone {args.zone} -> {zid}")
        return

    recs = txt_records(token, zid, name)
    if args.action == "set":
        # 避免刪除同一筆 order 的另一組 TXT（例如 *.example.com + example.com 共用同一 _acme-challenge）
        if any((r.get("content") or "").strip('"') == args.value for r in recs):
            print(f"cf-dns: {name} 已存在相同 TXT 值，跳過新增")
            return
        ttl = int(args.ttl) if args.ttl and int(args.ttl) > 0 else 120
        api("POST", f"/zones/{zid}/dns_records", token,
            {"type": "TXT", "name": name, "content": args.value, "ttl": ttl})
        print(f"cf-dns: set {name} = {args.value[:24]}... (TTL {ttl})")
    else:  # rm
        targets = [r for r in recs if not args.value or (r.get("content") or "").strip('"') == args.value]
        for r in targets:
            api("DELETE", f"/zones/{zid}/dns_records/{r['id']}", token)
        print(f"cf-dns: rm {name}（移除 {len(targets)} 筆）")


if __name__ == "__main__":
    main()