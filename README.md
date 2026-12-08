# 🔐 Sectigo CaaS Kit (`sectigo-caas-kit`)

**Lightweight Python ACME v2 + EAB Certificate Automation Kit for Sectigo CaaS & Commercial ACME CAs (Cloudflare DNS-01 / CNAME / HTTP-01 → NGINX / IIS / Apache Auto-Deploy)**

極簡 Python 打造的企業級 **Sectigo CaaS / 通用 ACME v2 + EAB 憑證自動化工具組**。雙擊 `setup.bat` 跟著 7 步互動精靈，即可完成 **自動簽發（支援 ECDSA P-256/384、RSA 3072/4096/2048）、自動續約、自動部署（NGINX / IIS / Apache）與 Windows 每日排程**，從容應對 200 天／90 天／47 天短效期憑證時代。

---

## ✨ 核心特色 (Features)

- **🚀 極簡依賴**：僅需 `cryptography` 單一密碼學套件（`cf-dns.py`、`deploy-certs.py`、`setup-wizard.py` 皆純 Python 標準庫）。
- **🔑 專為商用 ACME + EAB 調校**：針對 **Sectigo CaaS** 實測驗證 EAB 規範（支援標準 RFC 8555 JWK EAB、無 nonce 內層、URL/KID 嚴格驗證），同時相容 ZeroSSL、DigiCert、Google Trust Services 與 Let's Encrypt。
- **🛡️ 彈性私鑰規格**：支援自選 **`ECDSA P-256` / `ECDSA P-384` / `RSA 3072` / `RSA 4096` / `RSA 2048`**（RSA 預設升級至 NIST 128-bit `3072`）。
- **🧙‍♂️ 7 步雙擊設定精靈 (`setup.bat` / `setup-wizard.py`)**：
  1. 工作目錄設定（預設自動建於專案同層 `acme_work\`，不綁死特定磁碟機；EAB 密鑰安全落地於 `config.json`）
  2. 網域清單與私鑰規格選擇（支援單網域、多網域與萬用字元 `*.example.com`）
  3. Sectigo CaaS EAB Key ID / HMAC Key 與 ACME Server URL
  4. 驗證方式選擇：**DNS-01**（支援 Wildcard）或 **HTTP-01**（Webroot）
  5. DNS 自動寫入：內建 **Cloudflare API (`cf-dns.py`)**（支援同網域 Wildcard＋裸域多筆 TXT 並存不互蓋）、**CNAME 委派即時生效檢查**、自訂 CLI、Webhook 或手動模式
  6. **自動部署目標 (`deploy-certs.py`)**：
     - **NGINX**：自動備份 `.bak`、精準改寫 `ssl_certificate` / `ssl_certificate_key` → `nginx -t` → `reload`
     - **IIS**：匯出 PFX 並呼叫 `Import-PfxCertificate` 匯入憑證庫與自動更新 HTTPS 443 Binding
     - **Apache**：自動備份並改寫 `httpd.conf` → `httpd -t` → `restart`
     - **僅匯出模式 (`none`)**：集中產出 `cert / fullchain / privkey / pfx` 供自訂腳本接管
  7. 自動產生兩段式 `renew.cmd`（續約 → 部署）並註冊 Windows 每日排程
- **🧪 內建離線自測與 Mock CA**：無須購買正式帳號，下載後 10 秒即可執行 `67+` 項完整離線密碼學與協議自測。

---

## 🏗️ 運作流程 (Workflow)

```mermaid
flowchart LR
    W["setup.bat / setup-wizard.py<br/>7 步互動設定精靈"] --> CFG["config.json & deploy.json<br/>+ renew.cmd (每日排程)"]
    CFG --> GC["get-cert.py<br/>ACME v2 + EAB 簽發/續約"]
    GC --> DNS["cf-dns.py (Cloudflare DNS-01)<br/>或 CNAME / Webhook / HTTP-01"]
    DNS --> CA["Sectigo CaaS / ACME CA"]
    CA --> OUT["輸出 PEM / Fullchain / PFX"]
    OUT --> DEP["deploy-certs.py<br/>自動備份 + 套用 + 測試重載"]
    DEP --> SRV["NGINX / IIS / Apache"]
```

---

## ⚡ 快速開始 (Quick Start)

### 1. 環境需求
- Python 3.8+
- `pip install cryptography`（僅 `get-cert.py` 簽章與 CSR/PFX 產生使用）

### 2. 10 秒離線自測（免 CA 帳號即可驗證）
```bash
git clone https://github.com/kerr20801/sectigo-caas-kit.git
cd sectigo-caas-kit
python get-cert.py --self-test
```

### 3. 啟動互動設定精靈
- **Windows**：直接雙擊 `setup.bat`，或於終端機執行：
  ```powershell
  python setup-wizard.py
  ```
- **Linux / CLI 進階用法**：
  ```bash
  python3 get-cert.py --help
  python3 cf-dns.py --check --zone example.com --token-file /path/to/cf_token.txt
  ```

---

## 📁 檔案結構 (Project Structure)

```text
sectigo-caas-kit/
├── setup.bat          # Windows 雙擊啟動精靈入口
├── setup-wizard.py    # 7 步互動設定精靈（產生 config/deploy/renew.cmd/排程）
├── get-cert.py        # 零依賴 ACME v2 + EAB 核心引擎（含 --self-test）
├── cf-dns.py          # Cloudflare DNS-01 TXT 自動寫入器（支援 Wildcard+裸域並存）
├── deploy-certs.py    # NGINX / IIS / Apache 自動備份、改寫設定與重載工具
├── fx/
│   ├── mock_ca.py     # 本地模擬 ACME Server（含 Sectigo EAB 嚴格規則）
│   └── fixture-*      # OpenSSL 交叉驗證測試向量
├── .gitignore
└── LICENSE
```

---

## 🔒 安全性提醒 (Security Notes)

- 請務必將工作目錄中的 `config.json`、`cf_token.txt` 與私鑰（`*.key`、`*.pfx`）設定嚴格存取權限（Linux `chmod 600`、Windows 使用 `icacls` 僅限管理員／SYSTEM 可讀），切勿提交至版本控制。
- 建議先於測試環境驗證 `renew.cmd` 與部署重載流程，確認無誤後再套用至正式機。
