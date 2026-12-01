# 郵件排程台 Mail Scheduler

簡易的 SMTP 排程寄信 + POP3 收信自動轉寄平台。後端只用 Python 標準庫（沒有第三方套件），前端是單一 HTML 檔。

## 功能

- **郵件伺服器**：SMTP（必填）+ POP3（選填）；同一組伺服器可以掛多個帳號，各自使用不同帳密
- **排程寄信**：多個收件者、自訂標題與內容；只寄一次、每小時、每天、每週或自訂間隔
- **收信轉寄**：POP3 每 15 分鐘收信，新信透過同一個帳號的 SMTP 自動轉寄（原信夾成附件）
- **寄送紀錄**：每次寄信、轉寄和收信錯誤都會記錄，可依類型篩選、只看失敗、搜尋，也能只看某個排程
- 測試連線（只登入不寄信）、立即寄送、立即收信
- 常見信箱（Gmail、Microsoft 365、Yahoo）一鍵套用設定
- 深色模式、手機版版面

## 快速開始（Docker）

```bash
git clone https://github.com/choupeanut/mail-scheduler.git
cd mail-scheduler
docker compose up -d
```

開啟 `http://<這台機器的內網 IP>:8025`。

資料庫存在 Docker volume `mail-scheduler_mailer-data`，重建或更新容器都不會遺失。更新版本：

```bash
git pull && docker compose up -d --build
```

## 不用 Docker

```bash
python3 app.py
```

只需要 Python 3（在 3.12 測試過），資料庫預設存在程式旁邊的 `mailer.db`。

## 環境變數

| 變數 | 預設值 | 說明 |
|---|---|---|
| `PORT` | `8025` | 監聽的 port |
| `HOST` | `0.0.0.0` | 監聽的位址 |
| `DB_PATH` | `./mailer.db`（Docker 內是 `/data/mailer.db`） | SQLite 資料庫位置 |
| `TZ` | Docker 內是 `Asia/Taipei` | 排程使用的時區，請設成你所在的時區 |
| `BASIC_AUTH` | 無 | 格式 `帳號:密碼`；設定後整個網站都需要登入 |
| `ALLOWED_HOSTS` | 無 | 額外允許的網域名稱，用逗號分隔 |

Docker 的環境變數寫在 `docker-compose.yml` 的 `environment` 區塊。

## 存取與安全

- 只接受內網來源的連線（10.x、172.16–31.x、192.168.x 和本機）。
- 可以用 IP、單一主機名稱（例如 `my-pc`），或 `.local`、`.lan`、`.home.arpa`、`.internal` 結尾的網域連線。其他網域名稱要加到 `ALLOWED_HOSTS`，這是為了防止 DNS rebinding 攻擊。
- 沒有內建帳號系統，**內網裡任何人都能使用**，包括用你的帳號寄信、修改轉寄目的地。建議設定 `BASIC_AUTH`。
- 郵件帳號的密碼以明文存在 SQLite（檔案權限 600），API 不會把密碼回傳給前端。
- 請不要直接開放到網際網路。

## 使用須知

- Gmail、Yahoo 需要使用「應用程式密碼」；Gmail 收信還要在 Gmail 設定中開啟 POP。
- 開啟收信轉寄後，第一次收信只會記錄信箱裡現有的信，之後進來的新信才會轉寄。信件會留在伺服器上。
- 同一個排程的多個收件者會在同一封信的「收件者」欄，彼此看得到。
- 排程寄送失敗時（例如 SMTP 連不上），每 10 分鐘自動重試，最多 2 小時（不超過下一次排程）；仍失敗就略過這次。
- 服務停機期間錯過的排程不會補寄，會直接跳到下一次。

## 測試

```bash
python3 test_app.py
```

會啟動假的 SMTP 和 POP3 伺服器，跑完排程、轉寄、紀錄與存取限制的完整流程。
