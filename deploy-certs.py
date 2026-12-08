# -*- coding: utf-8 -*-
"""憑證部署器：把 <工作目錄>/out/ 下「最新簽發」的憑證部署到 nginx / IIS / Apache。
==========================================================
由 setup-wizard.py 產生 <工作目錄>/deploy.json 後使用：
    python deploy-certs.py --dir D:\\acme [--force]

deploy.json 範例：
    {"target": "nginx",
     "nginx_exe": "C:\\nginx\\nginx.exe", "nginx_conf": "C:\\nginx\\conf\\nginx.conf",
     "iis_site": "Default Web Site",
     "apache_exe": "C:\\Apache24\\bin\\httpd.exe", "apache_conf": "C:\\Apache24\\conf\\httpd.conf"}
（PFX 密碼放在 config.json 的 pfx_pass；deploy.json 內若仍有 pfx_pass 也會讀，但不建議）

行為（v1.1 起）：
  - 自動挑 out/ 之下 issued.json 最新的一份憑證
  - 只在「憑證指紋與上次部署成功的不同」時才動作（每天跑也不會每天 reload/重啟）；--force 可強制
  - 複製到 <工作目錄>/deploy/（私鑰與 PFX 一律 0600）
  - nginx/apache：只改寫 server_name / ServerName 涵蓋憑證網域的區塊，其他站台不動；
    先備份，`-t` 檢查失敗就**還原備份**、不重載、回傳非 0 並發通知
  - IIS：Import-PfxCertificate；有填站台名稱就綁定 443（已綁過會先移除舊綁定）；
    PFX 密碼走環境變數，不出現在命令列
  - 任何失敗：exit code 1、寫紀錄、並透過 notify.py 通知（若有設定）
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

HERE = os.path.dirname(os.path.abspath(__file__))
KEEP_BACKUPS = 10


class DeployError(Exception):
    pass


def log(m):
    print(time.strftime("[%Y-%m-%d %H:%M:%SZ] ", time.gmtime()) + m, flush=True)


def die(m):
    raise DeployError(m)


def notify_fail(workdir, text):
    try:
        sys.path.insert(0, HERE)
        import notify
        notify.send(workdir, text)
    except Exception:
        pass


# ---------------------------------------------------------------- 檔案
def write_secret(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def copy_secret(src, dst):
    with open(src, "rb") as fh:
        write_secret(dst, fh.read())


def latest_issued(workdir):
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
        die(f"{os.path.join(workdir, 'out')} 之下沒有 issued.json；先簽一張憑證")
    with open(ij, encoding="utf-8") as fh:
        return os.path.dirname(ij), json.load(fh)


def prune_backups(conf_path):
    baks = sorted(glob.glob(conf_path + ".bak-*"))
    for old in baks[:-KEEP_BACKUPS]:
        try:
            os.remove(old)
        except OSError:
            pass


# ---------------------------------------------------------------- 站台比對 / 設定改寫
def names_cover(names, domains):
    """server_name / ServerName+ServerAlias 的名稱是否涵蓋任一憑證網域。"""
    for n in names:
        n = n.strip().lower().rstrip(".")
        if not n or n.startswith("~") or n == "_":
            continue
        for d in domains:
            d = d.strip().lower()
            if n == d:
                return True
            if d.startswith("*.") and n.endswith(d[1:]):
                return True
            if n.startswith("*.") and (d == n or d.endswith(n[1:])):
                return True
    return False


def _nginx_blocks(text):
    """回傳 server { ... } 區塊的 (start, end)；忽略註解與引號內的大括號。"""
    blocks = []
    for m in re.finditer(r"^[ \t]*server[ \t\r\n]*\{", text, re.M):
        i = m.end()          # 在 '{' 之後
        depth, j, n = 1, i, len(text)
        quote = None
        while j < n and depth:
            c = text[j]
            if quote:
                if c == quote and text[j - 1] != "\\":
                    quote = None
            elif c in "\"'":
                quote = c
            elif c == "#":
                while j < n and text[j] != "\n":
                    j += 1
                continue
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            j += 1
        blocks.append((m.start(), j))
    return blocks


def _apache_blocks(text):
    return [(m.start(), m.end()) for m in
            re.finditer(r"<VirtualHost\b[^>]*>.*?</VirtualHost>", text, re.I | re.S)]


def _block_names(kind, blk):
    names = []
    if kind == "nginx":
        for m in re.finditer(r"^[ \t]*server_name[ \t]+([^;]+);", blk, re.M):
            names += m.group(1).split()
    else:
        for m in re.finditer(r"^[ \t]*ServerName[ \t]+(\S+)", blk, re.M | re.I):
            names.append(m.group(1))
        for m in re.finditer(r"^[ \t]*ServerAlias[ \t]+(.+)$", blk, re.M | re.I):
            names += m.group(1).split()
    return names


def _rewrite_directives(text, directives):
    """在 text 內把各指令的值換掉；回傳 (新文字, 有換到的指令集合)。"""
    hit = set()
    for head, val in directives:
        pat = re.compile(rf"^([ \t]*{head}[ \t]+)([^;\r\n]*?)(;?)[ \t]*(?=\r?$)", re.M | re.I)
        v = f'"{val}"' if " " in val else val
        if pat.search(text):
            text = pat.sub(lambda m: f"{m.group(1)}{v}{m.group(3)}", text)
            hit.add(head)
    return text, hit


def edit_conf(conf_path, kind, directives, domains):
    """只改涵蓋 domains 的站台區塊。回傳 (backup_path 或 None, 改了幾個區塊, 找到區塊總數)。
    內容沒有實際變動就不寫檔、不備份。"""
    if not conf_path:
        return None, 0, 0
    conf_path = conf_path.strip().strip('"')
    if not os.path.isfile(conf_path):
        log(f"   （{conf_path} 不存在，跳過自動改寫）")
        return None, 0, 0
    with open(conf_path, encoding="utf-8", errors="strict", newline="") as fh:
        try:
            text = fh.read()
        except UnicodeDecodeError:
            die(f"{conf_path} 不是 UTF-8 編碼；為避免改壞中文註解，不自動改寫。"
                "請手動把憑證路徑改成上面列出的兩行，或先轉存為 UTF-8")
    blocks = _nginx_blocks(text) if kind == "nginx" else _apache_blocks(text)
    new, changed_blocks = text, 0
    if blocks:
        pieces = []
        for s, e in blocks:
            blk = text[s:e]
            if not names_cover(_block_names(kind, blk), domains):
                continue
            nb, hit = _rewrite_directives(blk, directives)
            if hit:
                changed_blocks += 1
            pieces.append((s, e, nb))
        for s, e, nb in reversed(pieces):
            new = new[:s] + nb + new[e:]
    elif kind == "apache":
        # 沒有任何 <VirtualHost>：全域設定，照舊整份改
        new, hit = _rewrite_directives(text, directives)
        changed_blocks = 1 if hit else 0
    if new == text:
        return None, changed_blocks, len(blocks)
    bak = conf_path + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    shutil.copy2(conf_path, bak)
    with open(conf_path, "w", encoding="utf-8", newline="") as fh:
        fh.write(new)
    prune_backups(conf_path)
    log(f"   已改寫 {conf_path}（{changed_blocks} 個站台區塊；備份 {os.path.basename(bak)}）")
    return bak, changed_blocks, len(blocks)


def _restore(conf_path, bak):
    if bak and os.path.isfile(bak):
        shutil.copy2(bak, conf_path.strip().strip('"'))
        log(f"   已還原 {conf_path}（從 {os.path.basename(bak)}）")


def _run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def _deploy_webserver(kind, cfg, deploy_dir, domains):
    fullchain = os.path.join(deploy_dir, "fullchain.pem")
    privkey = os.path.join(deploy_dir, "privkey.pem")
    if kind == "nginx":
        exe, conf = (cfg.get("nginx_exe") or "").strip(), (cfg.get("nginx_conf") or "").strip()
        dirs = [("ssl_certificate", fullchain), ("ssl_certificate_key", privkey)]
        test_cmd, reload_cmd, label = [exe, "-t"], [exe, "-s", "reload"], "nginx"
    else:
        exe, conf = (cfg.get("apache_exe") or "").strip(), (cfg.get("apache_conf") or "").strip()
        dirs = [("SSLCertificateFile", fullchain), ("SSLCertificateKeyFile", privkey)]
        test_cmd, reload_cmd, label = [exe, "-t"], [exe, "-k", "graceful"], "httpd"

    bak, changed, nblocks = edit_conf(conf, kind, dirs, domains)
    conf_path = conf.strip().strip('"')
    manual = [f"       {head} {val}{';' if kind == 'nginx' else ''}" for head, val in dirs]
    if not conf_path or not os.path.isfile(conf_path):
        print("       手動加入:")
        print("\n".join(manual))
    elif changed == 0:
        log(f"   !! {conf_path} 裡沒有 server_name/ServerName 涵蓋 {', '.join(domains)} "
            "且含憑證指令的區塊，未改寫。請在對應站台手動設定：")
        print("\n".join(manual))

    if not exe:
        print(f"       （未填 {label} 路徑；改好 conf 後自行 {label} -t 再重載）")
        return
    if not os.path.isfile(exe) and os.sep in exe:
        _restore(conf, bak)
        die(f"找不到 {exe}")
    cwd = os.path.dirname(exe) or "."
    r = _run(test_cmd, cwd)
    if r.returncode != 0:
        _restore(conf, bak)
        die(f"{label} -t 失敗，已還原設定、不重載：{(r.stderr or r.stdout).strip()[:300]}")
    r = _run(reload_cmd, cwd)
    if r.returncode != 0:
        die(f"{label} 重載指令失敗（設定檢查已過，未還原）：{(r.stderr or r.stdout).strip()[:300]}")
    log(f"   {label} -t OK，已{'平滑重載' if kind == 'apache' else '重載'}")


def deploy_iis(cfg, deploy_dir):
    pfx = os.path.join(deploy_dir, "cert.pfx")
    pw = cfg.get("pfx_pass") or ""
    if not os.path.isfile(pfx):
        die(f"缺少 {pfx}；config.json 要有 pfx_pass 才會產 PFX（精靈選 IIS 會自動設定）")
    site = (cfg.get("iis_site") or "").strip()
    ps = [
        "$ErrorActionPreference='Stop'",
        "$pw = ConvertTo-SecureString -String $env:ACME_PFX_PW -AsPlainText -Force",
        "$c = Import-PfxCertificate -FilePath $env:ACME_PFX_PATH "
        "-CertStoreLocation Cert:\\LocalMachine\\My -Password $pw",
        "Write-Output ('THUMB=' + $c.Thumbprint)",
    ]
    if site:
        ps += [
            "Import-Module WebAdministration",
            "$site = $env:ACME_IIS_SITE",
            "if (-not (Get-WebBinding -Name $site -Protocol https -Port 443)) "
            "{ New-WebBinding -Name $site -Protocol https -Port 443 }",
            "$b = Get-WebBinding -Name $site -Protocol https -Port 443 | Select-Object -First 1",
            # 已綁過憑證時 AddSslCertificate 會丟例外 -> 先移除舊綁定
            "try { $b.RemoveSslCertificate() } catch {}",
            "$b.AddSslCertificate($c.Thumbprint, 'My')",
            "Write-Output 'BOUND=OK'",
        ]
    env = dict(os.environ, ACME_PFX_PW=pw, ACME_PFX_PATH=pfx, ACME_IIS_SITE=site)
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "; ".join(ps)],
                       capture_output=True, text=True, env=env)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        die(f"IIS 部署失敗（需系統管理員權限）：{out.strip()[:400]}")
    thumb = next((ln[6:].strip() for ln in out.splitlines() if ln.startswith("THUMB=")), "")
    log(f"   IIS 匯入 OK{('，指紋 ' + thumb) if thumb else ''}"
        f"{'，已綁定站台 ' + site + ' :443' if site and 'BOUND=OK' in out else ''}")
    if site and "BOUND=OK" not in out:
        die("站台綁定未確認，請到 IIS 管理員手動綁定憑證")


# ---------------------------------------------------------------- 主流程
def load_cfg(workdir):
    dj = os.path.join(workdir, "deploy.json")
    if not os.path.isfile(dj):
        die(f"沒有 {dj}；請先跑 setup-wizard.py 設定部署目標")
    with open(dj, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not cfg.get("pfx_pass"):
        try:
            with open(os.path.join(workdir, "config.json"), encoding="utf-8") as fh:
                cfg["pfx_pass"] = json.load(fh).get("pfx_pass") or ""
        except Exception:
            pass
    return cfg


def deploy(args):
    cfg = load_cfg(args.dir)
    target = (cfg.get("target") or "none").lower()
    if target in ("", "none", "0", "4"):
        log("deploy.json target=none，跳過部署")
        return 0

    cert_dir, info = find_cert_dir(args.dir)
    domains = info.get("domains", [])
    fp = info.get("fingerprint_sha256") or ""
    deploy_dir = os.path.join(args.dir, "deploy")
    state_path = os.path.join(deploy_dir, "deployed.json")
    if not args.force and fp and os.path.isfile(state_path):
        try:
            with open(state_path, encoding="utf-8") as fh:
                last = json.load(fh)
            if last.get("fingerprint") == fp and last.get("target") == target:
                log(f"憑證沒有更新（{fp[:23]}…），不需部署")
                return 0
        except Exception:
            pass

    log(f"部署目標: {target}   憑證: {', '.join(domains)}   (來源 {cert_dir})")
    os.makedirs(deploy_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(deploy_dir, 0o700)
    except OSError:
        pass
    shutil.copyfile(os.path.join(cert_dir, "fullchain.cer"), os.path.join(deploy_dir, "fullchain.pem"))
    copy_secret(os.path.join(cert_dir, "privkey.pem"), os.path.join(deploy_dir, "privkey.pem"))
    pfx_src = os.path.join(cert_dir, "cert.pfx")
    if os.path.isfile(pfx_src):
        copy_secret(pfx_src, os.path.join(deploy_dir, "cert.pfx"))
    elif target == "iis":
        die("憑證目錄沒有 cert.pfx；config.json 要有 pfx_pass 並重新簽發")
    log(f"   已複製到 {deploy_dir}")

    if target in ("nginx", "apache"):
        _deploy_webserver(target, cfg, deploy_dir, domains)
    elif target == "iis":
        deploy_iis(cfg, deploy_dir)
    else:
        die(f"未知部署目標 {target!r}（支援 nginx/iis/apache/none）")

    write_secret(state_path, json.dumps(
        {"fingerprint": fp, "target": target, "domains": domains,
         "deployed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        indent=2, ensure_ascii=False).encode("utf-8"))
    log("部署完成")
    return 0


def main():
    ap = argparse.ArgumentParser(description="部署最新簽發的憑證（nginx/IIS/Apache）")
    ap.add_argument("--dir", required=True, help="工作目錄（含 out/ 與 deploy.json）")
    ap.add_argument("--force", action="store_true", help="即使憑證沒更新也重新部署")
    args = ap.parse_args()
    args.dir = os.path.abspath(args.dir)
    try:
        return deploy(args)
    except DeployError as exc:
        log(f"!! 部署失敗: {exc}")
        notify_fail(args.dir, f"憑證部署失敗: {exc}")
        return 1
    except Exception as exc:
        log(f"!! 部署發生未預期錯誤: {type(exc).__name__}: {exc}")
        notify_fail(args.dir, f"憑證部署發生未預期錯誤: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
