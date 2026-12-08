# -*- coding: utf-8 -*-
"""ACME 憑證一鍵設定精靈（Sectigo CaaS / 通用 ACME CA）
==========================================================
像安裝程式一樣逐題回答，最後自動完成：
  - 寫 <工作目錄>/config.json（EAB 密鑰、PFX 密碼、通知設定都在這，不出現在命令列；
    工作目錄與機密檔會限制成只有 SYSTEM／管理員／目前使用者可讀）
  - 産生 <工作目錄>/renew.cmd（續約 → 部署，排程只執行這個檔）
  - 可選：立即簽第一張憑證
  - 可選：註冊 Windows 工作排程（每天自動續約，以 SYSTEM 身分執行，不必有人登入）
  - 可選：失敗通知（Telegram / Webhook）

用法：雙擊 setup.bat，或 python setup-wizard.py

關於「外部驗證」：ACME 的 CA 一定要求驗證域名控制權（DNS TXT 或 HTTP 檔），
這无法取消；但 CNAME 委派可以把每次續約的 DNS 動作固定到一個委派目標，
搭配指令/webhook 寫入後，日常完全零人工。
"""
import getpass
import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

HERE = os.path.dirname(os.path.abspath(__file__))


def load_gc():
    spec = importlib.util.spec_from_file_location("gc", os.path.join(HERE, "get-cert.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


GC = None  # 於 main() 載入

DOMAIN_RE = re.compile(
    r"^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


def ask(prompt, default="", allow_empty=False, validator=None):
    """輸入一句；空值用 default（或 allow_empty 時回空字串）。"""
    while True:
        tip = f"  {prompt}" + (f"（預設 {default}）" if default and not allow_empty else "") + ": "
        try:
            s = input(tip).strip()
        except EOFError:
            print("\n（輸入結束）")
            sys.exit(1)
        if not s:
            if allow_empty:
                return ""
            s = default
        if not s and not allow_empty:
            print("    !! 不可留空")
            continue
        if validator:
            ok, msg = validator(s)
            if not ok:
                print(f"    !! {msg}")
                continue
        return s


def ask_yn(prompt, default=True):
    d = "Y/n" if default else "y/N"
    while True:
        try:
            s = input(f"  {prompt}（{d}）: ").strip().lower()
        except EOFError:
            return default
        if not s:
            return default
        if s in ("y", "yes", "是"):
            return True
        if s in ("n", "no", "否"):
            return False
        print("    !! 請輸入 y 或 n")


def ask_choice(prompt, options):
    print(f"  {prompt}")
    for k, desc in options:
        print(f"      [{k}] {desc}")
    while True:
        try:
            s = input("  請選擇: ").strip().lower()
        except EOFError:
            sys.exit(1)
        if s in [k for k, _ in options]:
            return s
        print("    !! 無效選項")


def v_domain_list(s):
    parts = [p for p in re.split(r"[,;\s]+", s.strip()) if p]
    if not parts:
        return False, "不可留空"
    for p in parts:
        if not DOMAIN_RE.match(p):
            return False, f"{p!r} 不像合法域名（萬用字元請寫 *.example.com）"
    return True, ""


def v_host(s):
    s = s.strip().strip(".")
    return (True, "") if "." in s else (False, "請填完整網域名稱，例如 dns.hoster.net")


def v_url(s):
    return (True, "") if s.startswith("http") else (False, "要以 http 開頭")


def v_cmd_tpl(s):
    return (True, "") if ("%d" in s and "%v" in s) else (False, "模板至少要含 %d 與 %v 佔位符")


def verify_cname(name, expected, retries=5):
    """查 CNAME 是否指向 expected（Enter 驱动重試；DNS 生效需要時間）。"""
    expected = expected.strip().strip(".").lower()
    print(f"    開始查詢 {name} 的 CNAME...")
    for i in range(1, retries + 1):
        recs = GC.dns_query(name, qtype=5)
        hit = [r for r in recs if r.strip(".").lower() == expected]
        if hit:
            print(f"    OK CNAME 已生效: {name} -> {hit[0]}")
            return True
        print(f"    [{i}/{retries}] 目前: {recs[0] if recs else '（尚無記錄）'}")
        if i < retries:
            try:
                input("    （DNS 生效需數分鐘）建好後按 Enter 重查，Ctrl-C 中止: ")
            except EOFError:
                return False
    return False


CREATED = []          # 這次精靈新建的檔案；Ctrl-C 時清掉，不留半成品（含 Token）
CREATED_DIRS = []


def track(path):
    CREATED.append(path)
    return path


def secret_input(prompt):
    """機密輸入不回顯；沒有終端機（getpass 失敗）時退回一般輸入。"""
    try:
        s = getpass.getpass(f"  {prompt}（輸入時不顯示）: ").strip()
    except Exception:
        s = input(f"  {prompt}: ").strip()
    if not s:
        print("    !! 不可留空")
        return secret_input(prompt)
    return s


def lock_path(path, is_dir=False):
    """限制成只有 SYSTEM / 管理員 / 目前使用者可存取。Windows 用 icacls（SID，與語系無關）。"""
    try:
        if os.name == "nt":
            perm = "(OI)(CI)F" if is_dir else "F"
            cmd = ["icacls", path, "/inheritance:r",
                   "/grant:r", "*S-1-5-18:" + perm, "/grant:r", "*S-1-5-32-544:" + perm]
            user = os.environ.get("USERNAME")
            if user:
                cmd += ["/grant:r", f"{user}:{perm}"]
            subprocess.run(cmd, capture_output=True, text=True, check=True)
        else:
            os.chmod(path, 0o700 if is_dir else 0o600)
    except Exception as exc:
        print(f"    !! 無法限制 {path} 的存取權限（{type(exc).__name__}）；"
              "請手動設定只有管理員可讀")


def write_private(path, text, encoding="utf-8"):
    """機密檔：建立時即 0600，再補 Windows ACL。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding=encoding, newline="") as fh:
        fh.write(text)
    lock_path(path)
    track(path)


def cq(arg):
    """組 .cmd 用的單一參數：含空白或 cmd 特殊字元就整個加雙引號。"""
    if arg and not re.search(r'[\s&|^<>()!"]', arg):
        return arg
    return '"' + arg.replace('"', '\\"') + '"'


def cmdline(args):
    return " ".join(cq(a) for a in args)


def batch_escape(s):
    """字串放進 .cmd 檔時，% 要寫成 %%（否則被當變數展開）。"""
    return s.replace("%", "%%")


def main():
    global GC
    GC = load_gc()
    print("=" * 62)
    print("  ACME 憑證一鍵設定精靈（Sectigo CaaS / 通用 ACME CA）")
    print("  全程精靈式提問；Ctrl-C 中止不會留下半成品")
    print("=" * 62)

    # ---- 1. 工作目錄 ----
    print("\n[1/7] 工作目錄（放密鑰、憑證、設定、紀錄）")
    default_workdir = os.path.join(HERE, "acme_work")
    workdir = os.path.abspath(ask("工作目錄路徑", default=default_workdir))
    if not os.path.isdir(workdir):
        os.makedirs(workdir, exist_ok=True)
        CREATED_DIRS.append(workdir)
    lock_path(workdir, is_dir=True)
    print(f"      已限制 {workdir} 只有 SYSTEM／管理員／目前使用者可存取")

    # ---- 2. 域名與金鑰演算法 ----
    print("\n[2/7] 要簽發的域名（FQDN）與私鑰規格")
    print("      多張用逗號分隔；萬用字元寫 *.example.com（強制走 DNS-01）")
    dom_raw = ask("域名", validator=v_domain_list)
    domains = [p for p in re.split(r"[,;\s]+", dom_raw) if p]
    kt_choice = ask_choice("憑證私鑰演算法（搭配 PQC Nginx 建議 ECDSA 或 RSA 3072+）", [
        ("1", "ECDSA P-256（ec256，效能最佳、現代系統首選）"),
        ("2", "ECDSA P-384（ec384，高強度橢圓曲線）"),
        ("3", "RSA 3072（rsa3072，NIST 128-bit 標準、AWS/IIS/Sectigo 全相容）"),
        ("4", "RSA 4096（rsa4096，最高強度 RSA）"),
        ("5", "RSA 2048（rsa2048，僅限極舊設備相容）"),
    ])
    key_type = {"1": "ec256", "2": "ec384", "3": "rsa3072", "4": "rsa4096", "5": "rsa2048"}[kt_choice]

    # ---- 3. EAB 機密 ----
    print("\n[3/7] Sectigo CaaS 的 EAB 憑證（向 Sectigo 業務/presale 取得的兩組金鑰）")
    print(f"      會寫進 {os.path.join(workdir, 'config.json')}，排程命令列看不到")
    kid = ask("EAB Key ID")
    hk = secret_input("EAB HMAC Key")
    mail = ask("通知 email", allow_empty=True)
    server = ask("ACME server URL", default="https://acme.sectigo.com/v2/DV",
                 validator=v_url)

    # ---- 4. 驗證方式 ----
    print("\n[4/7] 驗證方式（CA 一定要外部驗證；差在哪個最省事）")
    use_dns = ask_choice("CA 用哪種方式驗證你", [
        ("1", "DNS-01（加 TXT 記錄；萬用字元憑證唯一解，80 端口不通也能用）"),
        ("2", "HTTP-01（這台 80 端口公網可達時最簡單）"),
    ]) == "1"

    cname_target = ""
    dns_cmd = ""
    dns_webhook = ""
    webroot = ""

    if use_dns:
        # ---- 5a. CNAME 委派（可選）----
        print("\n[5/7] DNS 設定")
        if ask_yn("要不要用 CNAME 委派？（在主域名建一次 CNAME，之後驗證都固定指向委派目標；"
                  "主域名 DNS 沒有 API、或想長期固定時推薦）", default=False):
            cname_target = ask("CNAME 委派目標（你長期控制的網域）", validator=v_host)
            for d in domains:
                base = d.lstrip("*.")
                qname = f"_acme-challenge.{base}"
                print(f"\n  >>> 請到你的 DNS 管理頁新增:")
                print(f"      名稱  {qname}")
                print(f"      類型  CNAME")
                print(f"      值    {cname_target}")
                ok = verify_cname(qname, cname_target)
                if not ok:
                    if not ask_yn("CNAME 尚未生效，仍要继续嗎？", default=False):
                        print("  已中止。建好 CNAME 後重跑精靈即可。")
                        sys.exit(1)
                    break
        # ---- 5b. TXT 寫入方式 ----
        print("\n  每次續約都要寫一筆 TXT 驗證記錄到 DNS，用什麼方式寫？")
        wmode = ask_choice("TXT 寫入方式", [
            ("1", "Cloudflare（全自動：本機附帶 cf-dns.py，只需 API Token）"),
            ("2", "指令（本機 CLI 工具，例如 nsupdate、其他雲端商 CLI、自建 API 腳本）"),
            ("3", "webhook（POST JSON 給你的服務）"),
            ("4", "手動（程式顯示要加哪筆 TXT，你貼到 DNS 後按 Enter；排程無法全自動）"),
        ])
        if wmode == "1":
            zone = ask("Cloudflare zone（頂層域名，例：example.com）", validator=v_host)
            print("\n      Token 申請：Dashboard -> 右上頭像 -> API Tokens -> Create Token")
            print("      用模板「Edit and view DNS zones」即可（或自訂：Zone/DNS/Edit）")
            token = secret_input("Cloudflare API Token")
            tok_path = os.path.join(workdir, "cf_token.txt")
            write_private(tok_path, token.strip() + "\n", encoding="ascii")
            dns_cmd = (f'"{sys.executable}" "{os.path.join(HERE, "cf-dns.py")}"'
                       f' --token-file "{tok_path}" --zone {zone} %a %d %v %t')
            print(f"      Token -> {tok_path}（不进命令列）  dns-cmd 已自動設定")
            r = subprocess.run(
                [sys.executable, os.path.join(HERE, "cf-dns.py"),
                 "--token-file", tok_path, "--zone", zone, "--check"],
                capture_output=True, text=True,
                encoding="utf-8", errors="replace")
            out = ((r.stdout or "") + (r.stderr or "")).strip()
            if out:
                print("      " + out.replace("\n", "\n      "))
            if r.returncode != 0 and not ask_yn("Token/zone 驗證失敗，仍要继续嗎？",
                                                default=False):
                print("  已中止。修好 Token 後重跑精靈即可。")
                sys.exit(1)
        elif wmode == "2":
            print("      佔位符: %d=記錄名 %v=值 %t=TTL %a=set或rm")
            dns_cmd = ask("指令模板", validator=v_cmd_tpl)
        elif wmode == "3":
            dns_webhook = ask("webhook URL", validator=v_url)
        else:
            print("      （手動模式：排程無法全自動，每次續約要人在場貼 TXT）")
    else:
        print("\n[5/7] HTTP-01 設定")
        print("      CA 會到 http://<域名>/.well-known/acme-challenge/<token> 抓驗證檔")
        webroot = ask("網站根目錄（絕對路徑）",
                      validator=lambda s: (True, "") if os.path.isabs(s)
                      else (False, "請給絕對路徑，例如 C:\\wwwroot"))
        wk = os.path.join(webroot, ".well-known", "acme-challenge")
        if os.path.isdir(webroot):
            os.makedirs(wk, exist_ok=True)
            print(f"      已確認/建立 {wk}")
        else:
            print(f"    !! {webroot} 不存在（仍繼續，請自行確認 80 端口對應到這裡）")

    # ---- 6. 部署目標 ----
    print("\n[6/7] 部署目標（簽好/續約後自動放到哪裡）")
    tmode = ask_choice("部署到",
        [("1", "NGINX（自動改寫 nginx.conf 憑證路徑 + reload）"),
         ("2", "IIS（Import-PfxCertificate 匯入；可順手綁定站台 443）"),
         ("3", "Apache（自動改寫 httpd.conf + restart）"),
         ("4", "暫不部署（只簽發；檔案集中在 <工作目錄>\\deploy\\）")])
    deploy_cfg = {"target": {"1": "nginx", "2": "iis",
                             "3": "apache", "4": "none"}[tmode]}
    # IIS / 僅匯出 需要 PFX：密碼自動產生（隨機、不含 cmd 特殊字元），只存在受限的 config.json
    pfx_pass = secrets.token_urlsafe(18) if tmode in ("2", "4") else ""
    if pfx_pass:
        print("      PFX 密碼已自動產生並存入 config.json（pfx_pass），不會出現在命令列")
    if tmode == "1":
        deploy_cfg["nginx_exe"] = ask("nginx.exe 完整路徑（留空＝只改 conf 不重載）",
                                      allow_empty=True)
        deploy_cfg["nginx_conf"] = ask("nginx.conf 完整路徑（留空＝只列出手動兩行）",
                                       allow_empty=True)
    elif tmode == "2":
        deploy_cfg["iis_site"] = ask("IIS 站台名稱（如 Default Web Site；留空＝只匯入憑證）",
                                     allow_empty=True)
    elif tmode == "3":
        deploy_cfg["apache_exe"] = ask("httpd.exe 完整路徑（留空＝只改 conf 不重啟）",
                                       allow_empty=True)
        deploy_cfg["apache_conf"] = ask("httpd.conf 完整路徑", allow_empty=True)
    dpath = os.path.join(workdir, "deploy.json")
    write_private(dpath, json.dumps(deploy_cfg, ensure_ascii=False, indent=2))
    print(f"      deploy.json -> {dpath}")

    # ---- 失敗通知（可選）----
    notify_cfg = {}
    print("\n  失敗通知：續約或部署失敗時主動通知你（強烈建議；否則憑證過期前沒人知道）")
    nm = ask_choice("通知方式", [("1", "Telegram bot"), ("2", "Webhook（POST JSON）"),
                                 ("3", "暫不設定（只寫 renew.log）")])
    if nm == "1":
        notify_cfg["notify_telegram_token"] = secret_input("Telegram bot token")
        notify_cfg["notify_telegram_chat"] = ask("Telegram chat id")
    elif nm == "2":
        notify_cfg["notify_webhook"] = ask("Webhook URL", validator=v_url)

    # ---- 7. 落地 ----
    print("\n[7/7] 寫入設定並完成安裝")
    cfg_path = os.path.join(workdir, "config.json")
    cfg = {"server": server, "eab_kid": kid, "eab_hmac": hk}
    if mail:
        cfg["email"] = mail
    if cname_target:
        cfg["dns_cname_target"] = cname_target
    if pfx_pass:
        cfg["pfx_pass"] = pfx_pass
    cfg.update(notify_cfg)
    write_private(cfg_path, json.dumps(cfg, ensure_ascii=False, indent=2))
    print(f"      config.json -> {cfg_path}")
    if notify_cfg:
        sys.path.insert(0, HERE)
        import notify
        print("      通知測試：" + ("已送出，請確認收到" if notify.send(workdir, "憑證自動化設定完成（測試通知）")
                                  else "!! 送出失敗，請檢查 token / URL（之後可用 notify.py --test）"))

    cmd = [sys.executable, os.path.join(HERE, "get-cert.py"),
           "--dir", workdir, "--key-type", key_type,
           "--challenge", "dns-01" if use_dns else "http-01"]
    for d in domains:
        cmd += ["--domain", d]
    if cname_target:
        cmd += ["--dns-cname-target", cname_target]
    if dns_cmd:
        cmd += ["--dns-cmd", dns_cmd]
    if dns_webhook:
        cmd += ["--dns-webhook", dns_webhook]
    if webroot:
        cmd += ["--webroot", webroot]
    full_cmd = cmdline(cmd)      # PFX 密碼由 config.json 讀，不放命令列

    renew_path = os.path.join(workdir, "renew.cmd")
    lines = ["@echo off", "chcp 65001 >nul", "set PYTHONIOENCODING=utf-8", "set RC=0",
             f'cd /d "{workdir}"',
             batch_escape(full_cmd + " --renew-all --renew-days 30") + " >> renew.log 2>&1",
             "if errorlevel 1 set RC=1"]
    if deploy_cfg["target"] != "none":
        # 部署器自己比對指紋：憑證沒換新就什麼都不做（不會每天 reload / 重啟）
        lines += [batch_escape(cmdline([sys.executable, os.path.join(HERE, "deploy-certs.py"),
                                        "--dir", workdir])) + " >> deploy.log 2>&1",
                  "if errorlevel 1 set RC=1"]
    lines.append("exit /b %RC%")
    with open(renew_path, "w", encoding="utf-8", newline="") as fh:
        fh.write("\r\n".join(lines) + "\r\n")
    track(renew_path)
    print(f"      renew.cmd   -> {renew_path}")

    if ask_yn("現在立即簽第一張憑證？", default=True):
        issue_cmd = [sys.executable, os.path.join(HERE, "get-cert.py"),
                     "--dir", workdir, "--key-type", key_type, "--challenge",
                     "dns-01" if use_dns else "http-01", "--force"]
        for d in domains:
            issue_cmd += ["--domain", d]
        if cname_target:
            issue_cmd += ["--dns-cname-target", cname_target]
        if dns_cmd:
            issue_cmd += ["--dns-cmd", dns_cmd]
        if dns_webhook:
            issue_cmd += ["--dns-webhook", dns_webhook]
        if webroot:
            issue_cmd += ["--webroot", webroot]
        r = subprocess.run(issue_cmd)
        if r.returncode == 0:
            print("      第一張憑證簽發完成！")
            if deploy_cfg["target"] != "none":
                print("      → 執行部署...")
                subprocess.run([sys.executable,
                                os.path.join(HERE, "deploy-certs.py"),
                                "--dir", workdir])
        else:
            print(f"      !! 簽發失敗（rc={r.returncode}），詳情看上方日誌；修好後可重跑 renew.cmd")

    if ask_yn("註冊 Windows 工作排程（每天 03:30 自動續約）？", default=True):
        if use_dns and not dns_cmd and not dns_webhook:
            print("    !! 注意：排程是非互動環境，手動模式無法全自動；")
            print("       仍要建立排程嗎？（失敗時只會在 renew.log 留下提示）")
            if not ask_yn("確定建立？", default=False):
                raise SystemExit(0)
        tn = "ACME-Cert-Renew"
        # SYSTEM 身分：沒人登入也會跑，並且有權限匯入憑證庫／重載服務
        r = subprocess.run(["schtasks", "/create", "/tn", tn, "/sc", "daily",
                            "/st", "03:30", "/ru", "SYSTEM", "/rl", "HIGHEST",
                            "/tr", f'"{renew_path}"', "/f"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            print(f"      排程已建立：{tn}（工作管理員 -> 工作排程器程式庫 可看）")
            print(f"      手動測試： schtasks /run /tn {tn}")
        else:
            print("      !! 排程建立失敗，請以系統管理員身份手動執行:")
            print(f'         schtasks /create /tn {tn} /sc daily /st 03:30 /ru SYSTEM /rl HIGHEST '
                  f'/tr "{renew_path}" /f')

    print("\n" + "=" * 62)
    print("  完成。日常操作:")
    print(f"    看狀態    : type {os.path.join(workdir, 'renew.log')}")
    print(f"    手動續約  : {renew_path}")
    print(f"    改設定    : {cfg_path}")
    print(f"    憑證輸出  : {os.path.join(workdir, 'out')}\\<域名>\\ (cert/fullchain/pfx)")
    if deploy_cfg["target"] != "none":
        print(f"    部署紀錄  : {os.path.join(workdir, 'deploy.log')}（目標 {deploy_cfg['target']}）")
        print(f"    部署檔    : {os.path.join(workdir, 'deploy')}\\ (fullchain.pem/privkey.pem/cert.pfx)")
    print("=" * 62)


def _cleanup():
    for pth in CREATED:
        try:
            os.remove(pth)
        except OSError:
            pass
    for d in CREATED_DIRS:
        try:
            os.rmdir(d)          # 只在空的時候才會成功；不會動到使用者原有內容
        except OSError:
            pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        _cleanup()
        print("\n已中止；這次精靈建立的檔案（含 Token / 設定）已清除。")
        sys.exit(130)
    except SystemExit as exc:
        if exc.code not in (0, None):        # 中途放棄（EOF、選擇不繼續…）也不留半成品
            _cleanup()
        raise