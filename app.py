#!/usr/bin/env python3
"""簡易 SMTP 排程寄信 + POP3 收信轉寄平台（純 Python 標準庫）。  python3 app.py → http://<本機或內網 IP>:8025"""
import base64, hmac, ipaddress, json, os, poplib, re, smtplib, sqlite3, ssl, threading, time
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formataddr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("DB_PATH") or os.path.join(DIR, "mailer.db")
HOST, PORT = os.environ.get("HOST", "0.0.0.0"), int(os.environ.get("PORT", 8025))
FMT = "%Y-%m-%dT%H:%M"
POP_EVERY = timedelta(minutes=15)
RETRY_EVERY, RETRY_FOR = timedelta(minutes=10), timedelta(hours=2)  # 排程寄送失敗：每 10 分鐘重試，最多 2 小時
# 選填：BASIC_AUTH=帳號:密碼 → 整個網站需要登入
AUTH = "Basic " + base64.b64encode(os.environ["BASIC_AUTH"].encode()).decode() if os.environ.get("BASIC_AUTH") else ""
# 允許的 Host：IP、單一名稱（如 my-pc）、內網網域；其他名稱要加到 ALLOWED_HOSTS（逗號分隔）
LOCAL_NAME = re.compile(r"^[a-z0-9-]+$|\.(local|lan|home\.arpa|internal|localhost)$", re.I)
EXTRA_HOSTS = {h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()}

# 一組郵件伺服器（SMTP + 選填 POP3）可掛多個帳號（各自帳密），一個帳號可有多個排程
SCHEMA = """
CREATE TABLE IF NOT EXISTS servers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL,
  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
  security TEXT NOT NULL CHECK(security IN ('starttls','ssl','none')),
  pop_host TEXT NOT NULL DEFAULT '', pop_port INTEGER NOT NULL DEFAULT 995 CHECK(pop_port BETWEEN 1 AND 65535),
  pop_security TEXT NOT NULL DEFAULT 'ssl' CHECK(pop_security IN ('starttls','ssl','none')));
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY,
  server_id INTEGER NOT NULL REFERENCES servers ON DELETE CASCADE,
  username TEXT NOT NULL, password TEXT NOT NULL DEFAULT '',
  from_addr TEXT NOT NULL DEFAULT '', from_name TEXT NOT NULL DEFAULT '',
  forward_to TEXT NOT NULL DEFAULT '', pop_enabled INTEGER NOT NULL DEFAULT 0,
  pop_baseline INTEGER NOT NULL DEFAULT 0, pop_last_check TEXT, pop_status TEXT);
CREATE TABLE IF NOT EXISTS seen(account_id INTEGER NOT NULL REFERENCES accounts ON DELETE CASCADE,
  uid TEXT NOT NULL, PRIMARY KEY(account_id, uid));
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts ON DELETE CASCADE,
  recipients TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
  next_run TEXT NOT NULL, interval_min INTEGER NOT NULL DEFAULT 0 CHECK(interval_min >= 0),
  enabled INTEGER NOT NULL DEFAULT 1, last_run TEXT, last_status TEXT, retry_at TEXT);
-- 歷史紀錄存文字快照（不用外鍵），刪掉帳號或排程後紀錄仍保留
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, ts TEXT NOT NULL,
  kind TEXT NOT NULL, trigger TEXT NOT NULL, account TEXT NOT NULL, subject TEXT NOT NULL,
  recipients TEXT NOT NULL, status TEXT NOT NULL, job_id INTEGER);
"""
FIELDS = {
    "servers": {"name": str, "host": str, "port": int, "security": str,
                "pop_host": str, "pop_port": int, "pop_security": str},
    "accounts": {"server_id": int, "username": str, "password": str, "from_addr": str, "from_name": str,
                 "forward_to": str, "pop_enabled": int},
    "jobs": {"account_id": int, "recipients": str, "subject": str, "body": str,
             "next_run": str, "interval_min": int, "enabled": int},
}
OPTIONAL = {"password", "from_addr", "from_name", "interval_min", "enabled",
            "pop_host", "pop_port", "pop_security", "forward_to", "pop_enabled"}
EMAIL = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


@contextmanager
def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        with c:
            yield c
    finally:
        c.close()


def init():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    with db() as c:
        c.executescript(SCHEMA)
        with suppress(sqlite3.OperationalError):  # 舊資料庫補欄位（已存在會丟錯）
            c.execute("ALTER TABLE jobs ADD COLUMN retry_at TEXT")
    # ponytail: 密碼以明文存在 SQLite（SMTP/POP3 登入需要原文），靠檔案權限 600 + 不回傳給前端保護
    os.chmod(DB, 0o600)


def emails(s, field):
    rs = [x for x in re.split(r"[,;\s]+", s) if x]
    bad = [x for x in rs if not EMAIL.match(x)]
    if bad:
        raise ValueError(f"{field}格式錯誤: {', '.join(bad)}")
    return rs


def clean(table, data, create):
    """白名單欄位 + 型別轉換 + 驗證。"""
    d = {k: (int(data[k]) if typ is int else str(data[k]).strip())
         for k, typ in FIELDS[table].items() if k in data}
    if table == "accounts" and not create and not d.get("password"):
        d.pop("password", None)  # 編輯時密碼留空 = 不變更
    if create:
        missing = [k for k in FIELDS[table] if k not in OPTIONAL and d.get(k) in (None, "")]
        if missing:
            raise ValueError(f"必填欄位: {', '.join(missing)}")
    if "recipients" in d:
        rs = emails(d["recipients"], "收件信箱")
        if not rs:
            raise ValueError("收件信箱至少要一個")
        d["recipients"] = ", ".join(rs)
    if "forward_to" in d:
        rs = emails(d["forward_to"], "轉寄信箱")
        own = {d.get("username", "").lower(), d.get("from_addr", "").lower()}
        if any(x.lower() in own for x in rs):
            raise ValueError("不能轉寄給自己（會無限循環）")
        d["forward_to"] = ", ".join(rs)
    if d.get("pop_enabled") and "forward_to" in d and not d["forward_to"]:  # 只切換開關時不會帶 forward_to
        raise ValueError("啟用 POP3 轉寄需要填轉寄信箱")
    if table == "accounts" and d.get("pop_enabled") == 0:
        d["pop_baseline"] = 0  # 停用後再啟用：重新記錄現有信件，不補轉停用期間的信
    if "from_addr" in d and d["from_addr"] and not EMAIL.match(d["from_addr"]):
        raise ValueError("寄件地址格式錯誤")
    if table == "jobs" and not create:
        d["retry_at"] = None  # 編輯／停用排程 = 取消進行中的重試
    if "next_run" in d:
        d["next_run"] = datetime.fromisoformat(d["next_run"]).strftime(FMT)
    return d


def sender(r):
    return formataddr((r["from_name"], r["from_addr"] or r["username"]))


def smtp_login(r):
    ctx = ssl.create_default_context()
    if r["security"] == "ssl":
        smtp = smtplib.SMTP_SSL(r["host"], r["port"], context=ctx, timeout=30)
    else:
        smtp = smtplib.SMTP(r["host"], r["port"], timeout=30)
    try:
        if r["security"] == "starttls":
            smtp.starttls(context=ctx)
        if r["password"]:
            smtp.login(r["username"], r["password"])
    except smtplib.SMTPAuthenticationError as e:
        smtp.close()
        # 有些伺服器（例如台大）POP3 接受完整信箱，SMTP 卻只認 @ 前面的帳號
        hint = (f"；有些伺服器的帳號不含 @ 後面的網域，可試著把帳號改成「{r['username'].split('@')[0]}」、"
                "寄件地址填完整信箱") if "@" in r["username"] else ""
        raise ValueError(f"SMTP 登入失敗 ({e.smtp_code}, {e.smtp_error.decode(errors='replace')}){hint}") from None
    except Exception:
        smtp.close()
        raise
    return smtp


def smtp_send(r, msg):
    with smtp_login(r) as smtp:
        smtp.send_message(msg)


def pop_login(r):
    if not r["pop_host"]:
        raise ValueError("此伺服器沒有設定 POP3 主機")
    ctx = ssl.create_default_context()
    if r["pop_security"] == "ssl":
        pop = poplib.POP3_SSL(r["pop_host"], r["pop_port"], context=ctx, timeout=30)
    else:
        pop = poplib.POP3(r["pop_host"], r["pop_port"], timeout=30)
    try:
        if r["pop_security"] == "starttls":
            pop.stls(ctx)
        pop.user(r["username"])
        pop.pass_(r["password"])
    except Exception:
        with suppress(Exception):
            pop.quit()
        raise
    return pop


def account_row(account_id):
    with db() as c:
        r = c.execute("""SELECT a.*, s.host, s.port, s.security, s.pop_host, s.pop_port, s.pop_security
            FROM accounts a JOIN servers s ON s.id = a.server_id WHERE a.id = ?""", (account_id,)).fetchone()
    if not r:
        raise ValueError("帳號不存在")
    return r


def test_account(account_id):
    """只登入、不寄信，確認帳密與連線設定。"""
    r = account_row(account_id)
    out = []
    try:
        smtp_login(r).quit()
        out.append("SMTP 登入成功" if r["password"] else "SMTP 連線成功（沒有密碼，未登入）")
    except Exception as e:
        out.append(str(e) if str(e).startswith("SMTP") else f"SMTP 失敗: {e}")
    if r["pop_host"]:
        try:
            pop = pop_login(r)
            n = pop.stat()[0]
            pop.quit()
            out.append(f"POP3 登入成功（信箱有 {n} 封）")
        except Exception as e:
            out.append(f"POP3 失敗: {e}")
    return "；".join(out)


def log(kind, trigger, account, subject, recipients, status, job_id=None):
    # ponytail: 紀錄不自動清除；量大時加保留天數
    with db() as c:
        c.execute("INSERT INTO logs(ts, kind, trigger, account, subject, recipients, status, job_id) VALUES(?,?,?,?,?,?,?,?)",
                  (datetime.now().strftime("%Y-%m-%dT%H:%M:%S"), kind, trigger, account, subject, recipients, status, job_id))


def send(r):
    msg = EmailMessage()  # 標題含換行會直接丟 ValueError，擋掉 header injection
    msg["From"] = sender(r)
    msg["To"] = r["recipients"]
    msg["Subject"] = r["subject"]
    msg.set_content(r["body"])
    smtp_send(r, msg)


def run_job(job_id, reschedule):
    with db() as c:
        r = c.execute("""SELECT j.*, a.username, a.password, a.from_addr, a.from_name, s.host, s.port, s.security
            FROM jobs j JOIN accounts a ON a.id = j.account_id JOIN servers s ON s.id = a.server_id
            WHERE j.id = ?""", (job_id,)).fetchone()
    if not r:
        return "錯誤: 排程不存在"
    try:
        send(r)
        status = "OK"
    except Exception as e:
        status = f"錯誤: {e}"
    now, retry = datetime.now(), None
    if reschedule and status != "OK":  # 排程失敗：在重試期限內（且不超過下一次排程）稍後重試
        step = timedelta(minutes=r["interval_min"])
        retry = now + RETRY_EVERY
        if retry - datetime.fromisoformat(r["next_run"]) < (min(RETRY_FOR, step) if step else RETRY_FOR):
            status += f"（將於 {retry:%H:%M} 重試）"
        else:
            retry = None
            status += "（重試仍失敗，這次略過）" if r["retry_at"] else ""
    # 失敗放棄或成功 → 排下一次；重試期間手動寄成功也算這次寄過了，不會重複寄
    advance = (reschedule and not retry) or (status == "OK" and r["retry_at"])
    log("send", "schedule" if reschedule else "manual", r["username"], r["subject"], r["recipients"], status, job_id)
    with db() as c:
        c.execute("UPDATE jobs SET last_run = ?, last_status = ? WHERE id = ?", (now.strftime(FMT), status, job_id))
        if retry or advance:
            c.execute("UPDATE jobs SET retry_at = ? WHERE id = ?", (retry and retry.strftime(FMT), job_id))
        j = c.execute("SELECT next_run, interval_min FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if advance and j:
            if j["interval_min"]:  # 重複：跳到下一個未來的時間點（錯過的不補寄）
                nxt, step = datetime.fromisoformat(j["next_run"]), timedelta(minutes=j["interval_min"])
                nxt += step * ((now - nxt) // step + 1)
                c.execute("UPDATE jobs SET next_run = ? WHERE id = ?", (nxt.strftime(FMT), job_id))
            else:  # 只寄一次：寄完停用
                c.execute("UPDATE jobs SET enabled = 0 WHERE id = ?", (job_id,))
    return status


def forward(r, orig, subject):
    """把原信當附件（message/rfc822，含原附件）轉寄，正文附上原信摘要。"""
    body = orig.get_body(("plain",))
    fwd = EmailMessage()
    fwd["From"] = sender(r)
    fwd["To"] = r["forward_to"]
    fwd["Subject"] = f"Fwd: {subject}"
    fwd.set_content(f"---------- 轉寄郵件 ----------\n寄件者: {orig['From']}\n日期: {orig['Date']}\n"
                    f"主旨: {subject}\n收件者: {orig['To']}\n\n"
                    + (body.get_content() if body else "（原信沒有純文字內容，請看附件）"))
    fwd.add_attachment(orig, filename="original.eml")
    smtp_send(r, fwd)


def pop_forward(account_id, trigger):
    r = account_row(account_id)
    if not r["forward_to"]:
        raise ValueError("沒有設定轉寄信箱")
    with db() as c:
        seen = {x[0] for x in c.execute("SELECT uid FROM seen WHERE account_id = ?", (account_id,))}
    pop = pop_login(r)
    try:
        msgs = [line.decode().split()[:2] for line in pop.uidl()[1]]  # [編號, UIDL]，信件留在伺服器上
        if not r["pop_baseline"]:  # 第一次：只記錄現有信件，不轉寄舊信
            with db() as c:
                c.executemany("INSERT OR IGNORE INTO seen VALUES(?, ?)", [(account_id, uid) for _, uid in msgs])
                c.execute("UPDATE accounts SET pop_baseline = 1 WHERE id = ?", (account_id,))
            return f"初始化完成，略過現有 {len(msgs)} 封信，之後的新信才轉寄"
        ok, errs = 0, []
        for num, uid in msgs:
            if uid in seen:
                continue
            subject = f"（第 {num} 封信）"
            try:  # ponytail: 每封信開一次 SMTP 連線，新信量大時改成共用連線
                orig = BytesParser(policy=policy.default).parsebytes(b"\r\n".join(pop.retr(num)[1]))
                subject = " ".join(str(orig["Subject"] or "").split())
                forward(r, orig, subject)
            except Exception as e:  # 失敗的不標記，下次收信再試
                errs.append(str(e))
                log("forward", trigger, r["username"], subject, r["forward_to"], f"錯誤: {e}")
                continue
            log("forward", trigger, r["username"], subject, r["forward_to"], "OK")
            ok += 1
            with db() as c:
                c.execute("INSERT OR IGNORE INTO seen VALUES(?, ?)", (account_id, uid))
    finally:
        with suppress(Exception):
            pop.quit()
    if not ok and not errs:
        return "沒有新信"
    return f"轉寄 {ok} 封" + (f"，失敗 {len(errs)} 封: {errs[-1]}" if errs else "")


pop_lock = threading.Lock()


def fetch_mail(account_id, trigger="schedule"):
    with pop_lock:  # ponytail: 全域鎖，避免排程與「立即收信」同時跑造成重複轉寄；帳號很多時改成每帳號一把鎖
        try:
            status = pop_forward(account_id, trigger)
        except Exception as e:
            status = f"錯誤: {e}"
        with db() as c:
            c.execute("UPDATE accounts SET pop_last_check = ?, pop_status = ? WHERE id = ?",
                      (datetime.now().strftime(FMT), status, account_id))
            a = c.execute("SELECT username, forward_to FROM accounts WHERE id = ?", (account_id,)).fetchone()
        if a and status.startswith(("錯誤", "初始化")):  # 每封轉寄已各自記錄；「沒有新信」不記，免得洗版
            log("fetch", trigger, a["username"], "POP3 收信", a["forward_to"], status)
    return status


def tick():
    now = datetime.now()
    with db() as c:
        jobs = [r[0] for r in c.execute("SELECT id FROM jobs WHERE enabled = 1 AND COALESCE(retry_at, next_run) <= ?",
                                        (now.strftime(FMT),))]
        pops = [r[0] for r in c.execute("SELECT id FROM accounts WHERE pop_enabled = 1 AND "
                                        "(pop_last_check IS NULL OR pop_last_check <= ?)",
                                        ((now - POP_EVERY).strftime(FMT),))]
    for job_id in jobs:  # ponytail: 依序處理，大量排程同時到期時改成 thread pool
        run_job(job_id, reschedule=True)
    for account_id in pops:
        fetch_mail(account_id, "schedule")


def scheduler():
    while True:
        try:
            tick()
        except Exception as e:
            print("scheduler error:", e)
        time.sleep(20)


ACTIONS = {("jobs", "run"): lambda i: run_job(i, reschedule=False),
           ("accounts", "fetch"): lambda i: fetch_mail(i, "manual"), ("accounts", "test"): test_account}


class H(BaseHTTPRequestHandler):
    def reply(self, code, data, ctype="application/json; charset=utf-8"):
        body = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.denied():
            return
        if self.path == "/":
            with open(os.path.join(DIR, "index.html"), "rb") as f:
                return self.reply(200, f.read(), "text/html; charset=utf-8")
        self.api("GET")

    def do_POST(self): self.denied() or self.api("POST")
    def do_PUT(self): self.denied() or self.api("PUT")
    def do_DELETE(self): self.denied() or self.api("DELETE")

    def denied(self):
        """只允許內網來源；Host 檢查擋 DNS rebinding；有設 BASIC_AUTH 時要登入。"""
        ip = ipaddress.ip_address(self.client_address[0])
        host = self.headers.get("Host", "").rsplit(":", 1)[0].strip("[]")
        try:
            ipaddress.ip_address(host)
            host_ok = True  # 直接用 IP 連線不可能是 DNS rebinding
        except ValueError:
            host_ok = bool(LOCAL_NAME.search(host)) or host.lower() in EXTRA_HOSTS
        if not (ip.is_private or ip.is_loopback) or not host_ok:
            self.reply(403, {"error": "只允許內網存取（其他主機名稱請加到 ALLOWED_HOSTS）"})
            return True
        if AUTH and not hmac.compare_digest(self.headers.get("Authorization", "").encode(), AUTH.encode()):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="mailer", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        return False

    def api(self, method):
        # 強制 JSON → 跨站表單/simple request 無法 CSRF（會被 CORS preflight 擋）
        if method != "GET" and not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.reply(415, {"error": "需要 application/json"})
        p = self.path.split("?")[0].strip("/").split("/")
        if p == ["api", "logs"] and method == "GET":
            with db() as c:  # ponytail: 只回最近 1000 筆，需要更早的再加分頁
                return self.reply(200, [dict(r) for r in c.execute("SELECT * FROM logs ORDER BY ts DESC, id DESC LIMIT 1000")])
        if len(p) < 2 or p[0] != "api" or p[1] not in FIELDS:
            return self.reply(404, {"error": "not found"})
        t = p[1]
        rid = int(p[2]) if len(p) > 2 and p[2].isdigit() else None
        try:
            if method == "GET" and rid is None:
                with db() as c:
                    rows = [dict(r) for r in c.execute(f"SELECT * FROM {t} ORDER BY id")]
                for r in rows:
                    r.pop("password", None)  # 密碼永不回傳
                return self.reply(200, rows)
            if method == "POST" and rid and len(p) == 4 and (t, p[3]) in ACTIONS:
                return self.reply(200, {"status": ACTIONS[t, p[3]](rid)})
            if method == "POST" and rid is None:
                d = clean(t, self.body(), create=True)
                with db() as c:
                    cur = c.execute(f"INSERT INTO {t}({','.join(d)}) VALUES({','.join('?' * len(d))})", list(d.values()))
                    new_id = cur.lastrowid
                return self.reply(201, {"id": new_id})
            if method == "PUT" and rid:
                d = clean(t, self.body(), create=False)
                if d:
                    with db() as c:
                        c.execute(f"UPDATE {t} SET {','.join(k + '=?' for k in d)} WHERE id=?", [*d.values(), rid])
                return self.reply(200, {"ok": True})
            if method == "DELETE" and rid:
                with db() as c:
                    c.execute(f"DELETE FROM {t} WHERE id=?", (rid,))
                return self.reply(200, {"ok": True})
        except (ValueError, TypeError, KeyError, sqlite3.IntegrityError) as e:
            return self.reply(400, {"error": str(e)})
        self.reply(404, {"error": "not found"})

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")


if __name__ == "__main__":
    init()
    threading.Thread(target=scheduler, daemon=True).start()
    print(f"郵件排程平台: http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
