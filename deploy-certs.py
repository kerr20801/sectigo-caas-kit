# -*- coding: utf-8 -*-
"""憑證部署器：把 <工作目錄>/out/ 下「最新簽發」的憑證部署到 nginx / IIS / Apache。
==========================================================
由 setup-wizard.py 產生 <工作目錄>/deploy.json 後使用：
    python deploy-certs.py --dir D:\\acme

deploy.json 範例：
    {"target": "nginx", "pfx_pass": "xxx",
     "nginx_exe": "C:\\nginx\\nginx.exe", "nginx_conf": "C:\\nginx\\conf\\nginx.conf",
     "iis_site": "Default Web Site",
     "apache_exe": "C:\\Apache24\\bin\\httpd.exe", "apache_conf": "C:\\Apache24\\conf\\httpd.conf"}

行為：
  - 自動挑 out/ 之下 issued.json 最新的一份憑證（不管幾張、萬用字元與否）
  - 複製到 <工作目錄>\\deploy\\（固定檔名，web server 指過來就不怕覆蓋）
  - nginx/apache：自動改寫 conf 內的憑證路徑（先備份 .bak）；找不到指令就列出手動貼的兩行
  - IIS：Import-PfxCertificate 匯入本機凭证檔；有填站台名稱就順手綁定 443
  - 續約後重跑本腳本即完成重新部署（冪等，重复跑無害）
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")


def log(m):
    print(time.strftime("[%Y-%m-%d %H:%M:%SZ] ", time.gmtime()) + m)


def die(m):
    log("!! " + m)
    sys.exit(1)


def latest_issued(workdir):
    """挑 out/ 下最新的 issued.json（依 issued_at 欄位，退而求其次用檔案修改時間）。"""
    cands = glob.glob(os.path.join(workdir, "out", "*", "issued.json"))
    if not cands:
        return None
    def key(p):
        try:
            with open(p, encoding="utf-8") as fh:
                return json.load(fh).get("issued_at") or ""
        except Exception:
            return ""
    cands.sort(key=lambda p: (key(p), os.path.getmtime(p)))
    return cands[-1]


def find_cert_dir(workdir):
    ij = latest_issued(workdir)
    if not ij:
        die(f"{workdir}\\out 之下沒有 issued.json；先簽一張憑證（跑 get-cert.py 或精靈）")
    return os.path.dirname(ij), json.load(open(ij, encoding="utf-8"))


def edit_conf(conf_path, directives, deploy_dir, domains):
    """在 conf 內把 directives 的 Value 換成 deploy_dir 內的檔案。
    directives: [(正規式開頭, 新值), ...]；回傳 (changed, missing)。"""
    if not conf_path:
        return False, []
    conf_path = conf_path.strip().strip('"')
    if not os.path.isfile(conf_path):
        log(f"   （{conf_path} 不存在，跳過自動改寫）")
        return False, [d for d, _ in directives]
    with open(conf_path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    missing = []
    changed = False
    for head, val in directives:
        # 注意：[^;] 會跨行吃換行，必須限縮 [^;\r\n] 才不會把下一行一起換掉；
        # 尾端分號可選（nginx 有、Apache Windows 沒有）
        pat = re.compile(rf"^(\s*{head}\s+)([^;\r\n]*?)(;?)[ \t]*$", re.M | re.I)
        v = f'"{val}"' if " " in val else val
        if pat.search(text):
            text = pat.sub(lambda m: f"{m.group(1)}{v}{m.group(3)}", text)
            changed = True
        else:
            missing.append((head, val))
    if changed:
        bak = conf_path + ".bak-" + time.strftime("%Y%m%d%H%M%S")
        shutil.copy2(conf_path, bak)
        with open(conf_path, "w", encoding="utf-8", errors="replace", newline="") as fh:
            fh.write(text)
        log(f"   已改寫 {conf_path}（備份 {os.path.basename(bak)}）")
    return changed, missing


def deploy_nginx(cfg, deploy_dir):
    fullchain = os.path.join(deploy_dir, "fullchain.pem")
    privkey = os.path.join(deploy_dir, "privkey.pem")
    exe = (cfg.get("nginx_exe") or "").strip()
    conf = (cfg.get("nginx_conf") or "").strip()
    _, missing = edit_conf(
        conf,
        [("ssl_certificate", fullchain), ("ssl_certificate_key", privkey)],
        deploy_dir, None)
    for head, val in missing:
        print(f"       手動加入:  {head} {val};")
    if exe:
        cwd = os.path.dirname(exe) or "."
        r = subprocess.run([exe, "-t"], cwd=cwd, capture_output=True, text=True)
        if r.returncode != 0:
            log(f"   !! nginx -t 失敗，不重載：{(r.stderr or r.stdout).strip()[:300]}")
            return
        subprocess.run([exe, "-s", "reload"], cwd=cwd, capture_output=True, text=True)
        log("   nginx -t OK，已 reload")
    else:
        print("       （未填 nginx.exe 路徑；改好 conf 後自行 nginx -t && nginx -s reload）")


def deploy_apache(cfg, deploy_dir):
    fullchain = os.path.join(deploy_dir, "fullchain.pem")
    privkey = os.path.join(deploy_dir, "privkey.pem")
    conf = (cfg.get("apache_conf") or "").strip()
    _, missing = edit_conf(
        conf,
        [("SSLCertificateFile", fullchain), ("SSLCertificateKeyFile", privkey)],
        deploy_dir, None)
    for head, val in missing:
        print(f"       手動加入:  {head} {val}")
    exe = (cfg.get("apache_exe") or "").strip()
    if exe and os.path.isfile(exe):
        cwd = os.path.dirname(exe) or "."
        r = subprocess.run([exe, "-t"], cwd=cwd, capture_output=True, text=True)
        if r.returncode != 0:
            log(f"   !! httpd -t 失敗，不重啟：{(r.stderr or r.stdout).strip()[:300]}")
            return
        subprocess.run([exe, "-k", "restart"], cwd=cwd, capture_output=True, text=True)
        log("   httpd -t OK，已 restart")
    elif exe:
        log(f"   !! 找不到 {exe}")


def deploy_iis(cfg, deploy_dir):
    pfx = os.path.join(deploy_dir, "cert.pfx")
    pw = cfg.get("pfx_pass") or ""
    if not os.path.isfile(pfx):
        die(f"缺少 {pfx}；重新簽發時要加 --pfx-pass 才會產 PFX")
    ps = [
        "$ErrorActionPreference='Stop'",
        f"$pw = ConvertTo-SecureString -String '{pw.replace(chr(39), chr(39)*2)}' -AsPlainText -Force",
        f"$c = Import-PfxCertificate -FilePath '{pfx}' -CertStoreLocation Cert:\\LocalMachine\\My -Password $pw",
        "Write-Output ('THUMB=' + $c.Thumbprint)",
    ]
    site = (cfg.get("iis_site") or "").strip()
    if site:
        ps += [
            "Import-Module WebAdministration",
            f"New-WebBinding -Name '{site.replace(chr(39), chr(39)*2)}' -Protocol https -Port 443 -ErrorAction SilentlyContinue",
            f"$b = Get-WebBinding -Name '{site.replace(chr(39), chr(39)*2)}' -Protocol https -Port 443 | Select-Object -First 1",
            "$b.AddSslCertificate($c.Thumbprint, 'My')",
            "Write-Output 'BOUND=OK'",
        ]
    r = subprocess.run(["powershell", "-NoProfile", "-Command", "; ".join(ps)],
                       capture_output=True, text=True)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        die(f"IIS 部署失敗（需系統管理員權限）：{out.strip()[:400]}")
    thumb = ""
    for line in out.splitlines():
        if line.startswith("THUMB="):
            thumb = line[6:].strip()
    log(f"   IIS 匯入 OK{('，指紋 ' + thumb) if thumb else ''}"
        f"{'，已綁定站台 ' + site + ' :443' if site and 'BOUND=OK' in out else ''}")
    if site and "BOUND=OK" not in out:
        log("   !! 站台綁定未確認，請到 IIS 管理員手動綁定憑證")


def main():
    ap = argparse.ArgumentParser(description="部署最新簽發的憑證（nginx/IIS/Apache）")
    ap.add_argument("--dir", required=True, help="工作目錄（含 out/ 與 deploy.json）")
    args = ap.parse_args()

    dj = os.path.join(args.dir, "deploy.json")
    if not os.path.isfile(dj):
        die(f"沒有 {dj}；請先跑 setup-wizard.py 設定部署目標")
    with open(dj, encoding="utf-8") as fh:
        cfg = json.load(fh)
    target = (cfg.get("target") or "none").lower()
    if target in ("", "none", "0", "4"):
        log("deploy.json target=none，跳過部署")
        return

    cert_dir, info = find_cert_dir(args.dir)
    domains = info.get("domains", [])
    log(f"部署目標: {target}   憑證: {', '.join(domains)}   (來源 {cert_dir})")

    deploy_dir = os.path.join(args.dir, "deploy")
    os.makedirs(deploy_dir, exist_ok=True)
    shutil.copy2(os.path.join(cert_dir, "fullchain.cer"),
                 os.path.join(deploy_dir, "fullchain.pem"))
    shutil.copy2(os.path.join(cert_dir, "privkey.pem"),
                 os.path.join(deploy_dir, "privkey.pem"))
    pfx_src = os.path.join(cert_dir, "cert.pfx")
    if os.path.isfile(pfx_src):
        shutil.copy2(pfx_src, os.path.join(deploy_dir, "cert.pfx"))
    elif target == "iis":
        die("憑證目錄沒有 cert.pfx；簽發時需加 --pfx-pass（精靈會問）")
    log(f"   已複製到 {deploy_dir}")

    if target == "nginx":
        deploy_nginx(cfg, deploy_dir)
    elif target == "apache":
        deploy_apache(cfg, deploy_dir)
    elif target == "iis":
        deploy_iis(cfg, deploy_dir)
    else:
        die(f"未知部署目標 {target!r}（支援 nginx/iis/apache/none）")
    log("部署完成")


if __name__ == "__main__":
    main()