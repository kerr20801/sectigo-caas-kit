# 🔐 Sectigo CaaS Kit (`sectigo-caas-kit`)

**Lightweight Python ACME v2 + EAB Certificate Automation Kit for Sectigo CaaS & Commercial ACME CAs (Cloudflare DNS-01 / CNAME / HTTP-01 → NGINX / IIS / Apache Auto-Deploy)**

極簡 Python 打造的企業級 **Sectigo CaaS / 通用 ACME v2 + EAB 憑證自動化工具組**。雙擊 `setup.bat` 跟著 7 步互動精靈，即可完成 **自動簽發（支援 ECDSA P-256/384、RSA 3072/4096/2048）、自動續約、自動部署（NGINX / IIS / Apache）與 Windows 每日排程**，並因應 200 天／90 天／47 天短效期憑證（預設剩餘 < 30 天才續約，每日排程）。

---

## ✨ 核心特色 (Features)

- **🚀 極簡依賴**：僅需 `cryptography` 單一密碼學套件（`cf-dns.py`、`deploy-certs.py`、`setup-wizard.py` 皆純 Python 標準庫）。
- **🔑 專為商用 ACME + EAB 設計**：依 **Sectigo CaaS** 的 EAB 規則實作（RFC 8555 JWK EAB、內層不帶 nonce、URL/KID 嚴格綁定），EAB 簽章與 certbot 使用的 `acme`/josepy **逐位元比對一致**（見 `--self-test`）。其他 ACME CA（ZeroSSL、DigiCert、Google Trust Services 等）理論上相容 RFC 8555 + EAB，但**尚未逐一實測**；請先用測試帳號驗證。
- **🛡️ 彈性私鑰規格**：支援自選 **`ECDSA P-256` / `ECDSA P-384` / `RSA 3072` / `RSA 4096` / `RSA 2048`**（RSA 預設升級至 NIST 128-bit `3072`）。
- **🧙‍♂️ 雙擊設定精靈 (`setup.bat` / `setup-wizard.py`)**：
  1. 工作目錄設定（預設建於專案同層 `acme_work\`；目錄會被限制為只有 SYSTEM／管理員／目前使用者可存取）
  2. 網域清單與私鑰規格選擇（支援單網域、多網域與萬用字元 `*.example.com`）
  3. Sectigo CaaS EAB Key ID / HMAC Key（輸入不回顯）與 ACME Server URL
  4. 驗證方式選擇：**DNS-01**（支援 Wildcard）或 **HTTP-01**（Webroot）
  5. DNS 自動寫入：內建 **Cloudflare API (`cf-dns.py`)**（支援同網域 Wildcard＋裸域多筆 TXT 並存不互蓋）、**CNAME 委派即時生效檢查**、自訂 CLI、Webhook 或手動模式
  6. **自動部署目標 (`deploy-certs.py`)**：
     - 只在**憑證指紋變了**（真的續約）才動作；每天排程不會每天重載／重啟
     - **NGINX**：只改寫 `server_name` 涵蓋憑證網域的 `server {}` 區塊（其他站台不動）→ 備份 → `nginx -t` → `reload`；**`-t` 失敗會還原備份、不重載、回傳錯誤並通知**
     - **Apache**：同上，改寫對應 `<VirtualHost>` → `httpd -t` → `-k graceful`
     - **IIS**：`Import-PfxCertificate` 匯入並綁定 443（已綁過會先移除舊綁定）；PFX 密碼自動產生，走環境變數不上命令列
     - **僅匯出模式 (`none`)**：集中產出 `cert / fullchain / privkey / pfx` 供自訂腳本接管
     - 私鑰與 PFX 一律 `0600`
  7. **失敗通知**（Telegram 或 Webhook，建議設定）：續約失敗、部署失敗、續約後仍快到期都會主動通知
  8. 產生 `renew.cmd`（續約 → 部署，回傳錯誤碼）並註冊 Windows 每日排程（**以 SYSTEM 身分**，沒人登入也會跑）
- **🧪 內建離線自測與 Mock CA**：無須購買正式帳號，下載後即可執行 67 項離線密碼學與協議自測；另有 `tests/` 回歸測試涵蓋部署還原、權限、通知等。

---

## 🏗️ 運作流程 (Workflow)

```mermaid
flowchart LR
    W["setup.bat / setup-wizard.py<br/>7 步互動設定精靈"] --> CFG["config.json & deploy.json<br/>+ renew.cmd (每日排程)"]
    CFG --> GC["get-cert.py<br/>ACME v2 + EAB 簽發/續約"]
    GC --> DNS["cf-dns.py (Cloudflare DNS-01)<br/>或 CNAME / Webhook / HTTP-01"]
    DNS --> CA["Sectigo CaaS / ACME CA"]
    GC -. 失敗 .-> NT["notify.py<br/>Telegram / Webhook"]
    DEP -. 失敗 .-> NT
    CA --> OUT["輸出 PEM / Fullchain / PFX"]
    OUT --> DEP["deploy-certs.py<br/>自動備份 + 套用 + 測試重載"]
    DEP --> SRV["NGINX / IIS / Apache"]
```

---

## ⚡ 快速開始 (Quick Start)

### 1. 環境需求
- Python 3.8+
- `pip install cryptography`（僅 `get-cert.py` 簽章與 CSR/PFX 產生使用）

### 2. 離線自測（免 CA 帳號即可驗證）
```bash
git clone https://github.com/kerr20801/sectigo-caas-kit.git
cd sectigo-caas-kit
python get-cert.py --self-test          # 67 項
python -m unittest discover -s tests -v # 回歸測試（部署還原、權限、通知…）
```

### 3. 啟動互動設定精靈
- **Windows**：直接雙擊 `setup.bat`，或於終端機執行：
  ```powershell
  python setup-wizard.py
  ```
- **Linux / CLI 進階用法**（精靈與排程註冊是 Windows 專用；Linux 請自己設 cron）：
  ```bash
  python3 get-cert.py --help
  python3 cf-dns.py --check --zone example.com --token-file /path/to/cf_token.txt
  # /etc/cron.d 範例（每天 03:30；失敗會依 config.json 的 notify_* 通知）
  # 30 3 * * * root cd /opt/sectigo-caas-kit && python3 get-cert.py --dir /etc/acme --renew-all && python3 deploy-certs.py --dir /etc/acme
  ```
  Linux 上 Sectigo 官方也提供 acme.sh / certbot 方案（同樣支援 EAB），若不需要本套件的精靈／IIS 部署，優先用它們即可。

---

## 📁 檔案結構 (Project Structure)

```text
sectigo-caas-kit/
├── setup.bat          # Windows 雙擊啟動精靈入口
├── setup-wizard.py    # 7 步互動設定精靈（產生 config/deploy/renew.cmd/排程）
├── get-cert.py        # ACME v2 + EAB 核心引擎（含 --self-test）
├── cf-dns.py          # Cloudflare DNS-01 TXT 自動寫入器（只處理 _acme-challenge.，含重試）
├── deploy-certs.py    # NGINX / IIS / Apache：比對指紋、改寫對應站台、失敗還原、重載
├── notify.py          # 失敗通知（Telegram / Webhook）
├── tests/             # 回歸測試（python -m unittest discover -s tests）
├── fx/
│   ├── mock_ca.py     # 本地模擬 ACME Server（含 Sectigo EAB 嚴格規則）
│   └── fixture-*      # OpenSSL 交叉驗證測試向量
├── .gitignore
└── LICENSE
```

---

## 🔒 安全性提醒 (Security Notes)

- 精靈會把工作目錄限制為只有 SYSTEM／管理員／目前使用者可存取（Windows 用 `icacls`，Linux 用 `chmod`）；`config.json`（EAB 密鑰、PFX 密碼、通知 token）、`cf_token.txt`、私鑰、PFX 一律 `0600`。切勿提交至版本控制。
- 機密不放命令列：PFX 密碼自動產生並存於 `config.json`；EAB 與 Cloudflare token 走設定檔／token 檔。手動執行時請用 `config.json` 或環境變數（`ACME_EAB_HMAC`、`ACME_PFX_PASS`），不要用 `--eab-hmac` / `--pfx-pass` 參數。
- `.gitignore` 已排除 `config.json`、`cf_token.txt`、私鑰、憑證；`fx/` 內的測試私鑰是**拋棄式測試用**（CN=fixture.test），與任何正式憑證無關。

### ⚠️ 已知限制（請在你的環境驗證）

- **Windows 專屬功能（icacls 鎖權限、`schtasks /ru SYSTEM`、IIS 匯入與綁定）作者沒有在真實 Windows 環境測試**，上線前請先在測試機走完整流程，特別是 IIS 續約後綁定是否真的換成新憑證。
- **尚未對 Sectigo 正式端點做過「簽出憑證」的完整驗證**；目前驗證到的是 EAB 簽章與協議層（離線＋模擬 CA）。請先用你的 EAB 帳號在測試網域跑一次。
- 續約**預設沿用同一把網域私鑰**（沒有輪替）；需要輪替請刪除 `out/<網域>/privkey.pem` 後重簽。
- nginx／Apache 自動改寫要求設定檔是 **UTF-8**，且對應站台的 `server_name`／`ServerName` 要涵蓋憑證網域；否則只會印出要手動加入的指令，不會亂改。`include` 進來的子設定檔不會被掃描。
- `renew.log`／`deploy.log` 不會自動輪替，請自行處理。
- CNAME 委派搭配 Cloudflare 自動寫入的組合**未實測**；Cloudflare 不允許在 CNAME 的同名處新增 TXT，若遇到衝突請把 `--zone` 設成委派目標所在的 zone。

### 📝 v1.1 變更

修正：nginx/Apache `-t` 失敗不還原且回報成功；所有站台被改成同一張憑證；私鑰與機密檔權限過寬；續約/部署失敗沒有任何通知；每天無條件 reload／硬重啟並累積 `.bak`；排程預設需登入才執行；PFX 密碼出現在命令列；精靈中止會留下 Token；`cf-dns` 可能誤刪非驗證用 TXT 且無重試；`renew_all` 遇壞檔整批中斷；自測預設路徑寫死導致只跑 61/67 項。
