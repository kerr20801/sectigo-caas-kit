# -*- coding: utf-8 -*-
"""失敗 / 到期通知（只用標準庫；失敗時絕不丟例外，避免通知壞掉反而中斷續約）
====================================================================
設定寫在 <工作目錄>/config.json（精靈會問，也可手動加）：
    "notify_telegram_token": "<bot token>",
    "notify_telegram_chat":  "<chat id>",
    "notify_webhook":        "https://你的服務/hook",   # 以 POST JSON {"text":..., "host":...} 送出
    "notify_name":           "顯示在訊息開頭的名稱（預設主機名）"
也可用環境變數 ACME_NOTIFY_TELEGRAM_TOKEN / ACME_NOTIFY_TELEGRAM_CHAT / ACME_NOTIFY_WEBHOOK。

用法：
    python notify.py --dir <工作目錄> --test            送一則測試訊息
    python notify.py --dir <工作目錄> "任意訊息"
程式內：  import notify; notify.send(workdir, "訊息")  -> True/False
"""
import argparse
import json
import os
import socket
import sys
import urllib.parse
import urllib.request


def _load(workdir):
    cfg = {}
    p = os.path.join(workdir or ".", "config.json")
    try:
        with open(p, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception:
        pass
    env = os.environ.get
    return {
        "tg_token": env("ACME_NOTIFY_TELEGRAM_TOKEN") or cfg.get("notify_telegram_token") or "",
        "tg_chat": env("ACME_NOTIFY_TELEGRAM_CHAT") or cfg.get("notify_telegram_chat") or "",
        "webhook": env("ACME_NOTIFY_WEBHOOK") or cfg.get("notify_webhook") or "",
        "name": cfg.get("notify_name") or socket.gethostname(),
    }


def configured(workdir):
    c = _load(workdir)
    return bool((c["tg_token"] and c["tg_chat"]) or c["webhook"])


def _post(url, data, headers, timeout=15):
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def send(workdir, text):
    """送到所有已設定的管道；任一成功回 True。從不丟例外。"""
    ok = False
    try:
        c = _load(workdir)
        msg = f"[{c['name']}] {text}"
        if c["tg_token"] and c["tg_chat"]:
            try:
                st = _post(f"https://api.telegram.org/bot{c['tg_token']}/sendMessage",
                           urllib.parse.urlencode({"chat_id": c["tg_chat"], "text": msg}).encode(),
                           {"Content-Type": "application/x-www-form-urlencoded"})
                ok = ok or (200 <= st < 300)
            except Exception as exc:
                print(f"notify: Telegram 送出失敗: {type(exc).__name__}", file=sys.stderr)
        if c["webhook"]:
            try:
                st = _post(c["webhook"],
                           json.dumps({"text": msg, "host": c["name"]}, ensure_ascii=False).encode("utf-8"),
                           {"Content-Type": "application/json"})
                ok = ok or (200 <= st < 300)
            except Exception as exc:
                print(f"notify: webhook 送出失敗: {type(exc).__name__}", file=sys.stderr)
    except Exception:
        pass
    return ok


def main():
    ap = argparse.ArgumentParser(description="送出憑證自動化通知")
    ap.add_argument("--dir", default=".", help="工作目錄（讀 config.json）")
    ap.add_argument("--test", action="store_true")
    ap.add_argument("text", nargs="?")
    a = ap.parse_args()
    if not configured(a.dir):
        print("notify: 沒有任何通知管道設定（config.json 的 notify_* 或環境變數）")
        return 2
    text = "憑證自動化通知測試（收到代表通知管道正常）" if a.test else (a.text or "")
    if not text:
        ap.error("需要訊息或 --test")
    ok = send(a.dir, text)
    print("notify: 已送出" if ok else "notify: 送出失敗")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
