"""端對端自我檢查：假 SMTP + 假 POP3 伺服器 + API + 排程。  python3 test_app.py"""
import base64, json, os, socketserver, tempfile, threading, urllib.request
from datetime import datetime, timedelta
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from http.server import ThreadingHTTPServer
import app

got = []  # (登入帳號, 原始信件)
mailbox = []  # POP3 信箱: (UIDL, 原始信件 bytes)
down = False  # True = SMTP 伺服器拒絕連線


class FakePOP(socketserver.StreamRequestHandler):
    def handle(self):
        out = lambda b: self.wfile.write(b + b"\r\n")
        out(b"+OK fake")
        for line in self.rfile:
            cmd = line.decode().split() or [""]
            if cmd[0].upper() == "UIDL":
                out(b"+OK\r\n" + b"".join(f"{i} {uid}\r\n".encode() for i, (uid, _) in enumerate(mailbox, 1)) + b".")
            elif cmd[0].upper() == "RETR":
                raw = mailbox[int(cmd[1]) - 1][1]
                out(b"+OK\r\n" + b"\r\n".join(b"." + l if l.startswith(b".") else l for l in raw.split(b"\r\n")) + b"\r\n.")
            elif cmd[0].upper() == "STAT":
                out(f"+OK {len(mailbox)} 0".encode())
            elif cmd[0].upper() == "QUIT":
                return out(b"+OK bye")
            else:
                out(b"+OK")


def mail(uid, subject, body):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "someone@ext.com", "alice@x.com", subject
    m.set_content(body)
    mailbox.append((uid, m.as_bytes(policy=policy.SMTP)))


class FakeSMTP(socketserver.StreamRequestHandler):
    def handle(self):
        out = lambda s: self.wfile.write(s.encode() + b"\r\n")
        if down:
            return out("421 down")
        out("220 fake")
        user = None
        for line in self.rfile:
            cmd = line.decode().strip()
            if cmd.upper().startswith("EHLO"):
                out("250-fake\r\n250 AUTH PLAIN")
            elif cmd.upper().startswith("AUTH PLAIN"):
                user = base64.b64decode(cmd.split()[2]).split(b"\0")[1].decode()
                # 模擬台大：帳號帶 @網域 時 SMTP 認證失敗
                out("454 4.7.0 Temporary authentication failure" if user.startswith("full@") else "235 ok")
            elif cmd.upper() == "DATA":
                out("354 go")
                lines = []
                for l in self.rfile:
                    if l == b".\r\n":
                        break
                    lines.append(l[1:].decode() if l.startswith(b"..") else l.decode())
                got.append((user, "".join(lines)))
                out("250 queued")
            elif cmd.upper() == "QUIT":
                return out("221 bye")
            else:
                out("250 ok")


smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeSMTP)
threading.Thread(target=smtp.serve_forever, daemon=True).start()
pop = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakePOP)
threading.Thread(target=pop.serve_forever, daemon=True).start()
app.DB = os.path.join(tempfile.mkdtemp(), "t.db")
app.init()
web = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
threading.Thread(target=web.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{web.server_port}/api/"


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=body and json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


# 同一台 SMTP，兩組不同帳密
sid = call("POST", "servers", {"name": "fake", "host": "127.0.0.1", "port": smtp.server_address[1], "security": "none"})[1]["id"]
a1 = call("POST", "accounts", {"server_id": sid, "username": "alice@x.com", "password": "p1", "from_name": "Alice"})[1]["id"]
a2 = call("POST", "accounts", {"server_id": sid, "username": "bob@x.com", "password": "p2"})[1]["id"]
assert all("password" not in r for r in call("GET", "accounts")[1]), "密碼不該回傳"

# 驗證
assert call("POST", "jobs", {"account_id": a1, "recipients": "nope", "subject": "s", "body": "b", "next_run": "2020-01-01T00:00"})[0] == 400
assert call("POST", "jobs", {"account_id": a1, "recipients": "a@b.com", "subject": "x\nBcc: evil@e.com", "body": "b",
                             "next_run": "2099-01-01T00:00"})[0] == 201  # 存得進去，但寄送時會被擋
assert call("POST", "servers", {"name": "x", "host": "h", "port": 0, "security": "none"})[0] == 400

# 過期的每日排程 → tick 寄出並跳到未來；一次性排程 → 寄完停用
j1 = call("POST", "jobs", {"account_id": a1, "recipients": "t1@y.com, t2@y.com", "subject": "日報", "body": "內容",
                           "next_run": "2020-01-01T09:30", "interval_min": 1440})[1]["id"]
j2 = call("POST", "jobs", {"account_id": a2, "recipients": "t3@y.com", "subject": "once", "body": "b",
                           "next_run": "2020-01-01T00:00"})[1]["id"]
app.tick()
jobs = {r["id"]: r for r in call("GET", "jobs")[1]}
assert jobs[j1]["last_status"] == "OK" and jobs[j2]["last_status"] == "OK", jobs
assert jobs[j1]["next_run"] > datetime.now().strftime(app.FMT) and jobs[j1]["next_run"].endswith("09:30"), jobs[j1]
assert jobs[j1]["enabled"] == 1 and jobs[j2]["enabled"] == 0
assert sorted(u for u, _ in got) == ["alice@x.com", "bob@x.com"], got
assert any("To: t1@y.com, t2@y.com" in m and "Alice <alice@x.com>" in m for _, m in got)

# 立即寄送 + header injection 被擋
assert call("POST", f"jobs/{j2}/run")[1]["status"] == "OK"
bad = [r for r in jobs.values() if "\n" in r["subject"]][0]
assert call("POST", f"jobs/{bad['id']}/run")[1]["status"].startswith("錯誤")

# 排程寄送失敗 → 稍後重試（next_run 不動）；恢復後寄出並排下一次
now = datetime.now().strftime(app.FMT)
past = (datetime.now() - timedelta(minutes=30)).strftime(app.FMT)
j3 = call("POST", "jobs", {"account_id": a1, "recipients": "r@y.com", "subject": "retry", "body": "b",
                           "next_run": past, "interval_min": 1440})[1]["id"]
job = lambda: next(r for r in call("GET", "jobs")[1] if r["id"] == j3)


def retry_db(t):  # 模擬重試時間已到
    with app.db() as c:
        c.execute("UPDATE jobs SET retry_at = ? WHERE id = ?", (t, j3))


down = True
app.tick()
assert job()["retry_at"] > now and job()["next_run"] == past and "重試）" in job()["last_status"], job()
n = len(call("GET", "logs")[1])
app.tick()
assert len(call("GET", "logs")[1]) == n, "還沒到重試時間"
down = False
retry_db(past)
app.tick()
assert job()["last_status"] == "OK" and job()["retry_at"] is None and job()["next_run"] > now, job()
# 重試超過 2 小時 → 放棄這次，排下一次
down = True
call("PUT", f"jobs/{j3}", {"next_run": (datetime.now() - timedelta(hours=3)).strftime(app.FMT)})
retry_db(past)
app.tick()
assert "略過" in job()["last_status"] and job()["retry_at"] is None and job()["next_run"] > now, job()
# 編輯排程會取消重試；重試中手動寄成功 → 不再重試，排下一次
call("PUT", f"jobs/{j3}", {"next_run": past})
app.tick()
assert job()["retry_at"]
assert call("PUT", f"jobs/{j3}", {"enabled": 1})[0] == 200 and job()["retry_at"] is None
app.tick()
down = False
assert job()["retry_at"] and call("POST", f"jobs/{j3}/run")[1]["status"] == "OK"
assert job()["retry_at"] is None and job()["next_run"] > now, job()

# POP3 轉寄：驗證
acct = lambda fwd, on: call("PUT", f"accounts/{a1}", {"username": "alice@x.com", "forward_to": fwd, "pop_enabled": on})[0]
assert acct("alice@x.com", 1) == 400, "轉寄給自己會循環"
assert acct("", 1) == 400, "啟用要有轉寄信箱"
assert call("POST", f"accounts/{a1}/fetch")[1]["status"].startswith("錯誤")  # 伺服器還沒設 POP3
assert call("POST", f"accounts/{a1}/test")[1]["status"] == "SMTP 登入成功"
a3 = call("POST", "accounts", {"server_id": sid, "username": "full@ntu.edu.tw", "password": "p3"})[1]["id"]
msg = call("POST", f"accounts/{a3}/test")[1]["status"]
assert msg.startswith("SMTP 登入失敗 (454") and "改成「full」" in msg, msg
call("DELETE", f"accounts/{a3}")
call("PUT", f"servers/{sid}", {"pop_host": "127.0.0.1", "pop_port": pop.server_address[1], "pop_security": "none"})
assert call("POST", f"accounts/{a1}/test")[1]["status"] == "SMTP 登入成功；POP3 登入成功（信箱有 0 封）"
assert acct("boss@z.com", 1) == 200
# 列表上的開關只送單一欄位
assert call("PUT", f"accounts/{a1}", {"pop_enabled": 0})[0] == 200
assert call("PUT", f"accounts/{a1}", {"pop_enabled": 1})[0] == 200

# 第一次只記錄舊信，不轉寄
mail("u1", "舊信", "old")
n = len(got)
assert call("POST", f"accounts/{a1}/fetch")[1]["status"].startswith("初始化") and len(got) == n

# 新信 → 轉寄（原信當附件，正文含原文，點開頭的行沒壞）
mail("u2", "新信 中文主旨", "第一行\n.點開頭的行\n")
assert call("POST", f"accounts/{a1}/fetch")[1]["status"] == "轉寄 1 封"
fwd = BytesParser(policy=policy.default).parsebytes(got[-1][1].encode())
assert got[-1][0] == "alice@x.com" and fwd["To"] == "boss@z.com" and fwd["Subject"] == "Fwd: 新信 中文主旨", fwd
assert ".點開頭的行" in fwd.get_body(("plain",)).get_content()
att = next(fwd.iter_attachments())
assert att.get_content_type() == "message/rfc822" and att.get_content()["Subject"] == "新信 中文主旨"
assert call("POST", f"accounts/{a1}/fetch")[1]["status"] == "沒有新信"

# 排程：距上次收信滿 15 分鐘才收
mail("u3", "第三封", "x")
with app.db() as c:
    c.execute("UPDATE accounts SET pop_last_check = '2020-01-01T00:00' WHERE id = ?", (a1,))
app.tick()
assert BytesParser(policy=policy.default).parsebytes(got[-1][1].encode())["Subject"] == "Fwd: 第三封"
mail("u4", "第四封", "x")
n = len(got)
app.tick()
assert len(got) == n, "剛收過，不該再收"

# 停用再啟用 → 重新初始化，停用期間的信不補轉
acct("boss@z.com", 0)
acct("boss@z.com", 1)
assert call("POST", f"accounts/{a1}/fetch")[1]["status"].startswith("初始化") and len(got) == n

# 編輯帳號密碼留空 = 不變更；刪伺服器連帶刪帳號/排程
call("PUT", f"accounts/{a2}", {"username": "bob2@x.com", "password": ""})
assert call("POST", f"jobs/{j2}/run")[1]["status"] == "OK" and got[-1][0] == "bob2@x.com"
call("DELETE", f"servers/{sid}")
assert call("GET", "accounts")[1] == [] and call("GET", "jobs")[1] == []

# 寄送紀錄：寄信／轉寄／收信都有記錄，刪掉伺服器後紀錄仍保留
logs = call("GET", "logs")[1]
kinds = {(l["kind"], l["trigger"]) for l in logs}
assert {("send", "schedule"), ("send", "manual"), ("forward", "manual"), ("forward", "schedule"), ("fetch", "manual")} <= kinds, kinds
assert any(l["kind"] == "send" and l["status"].startswith("錯誤") for l in logs)  # header injection 那封
assert any(l["kind"] == "forward" and l["subject"] == "新信 中文主旨" and l["recipients"] == "boss@z.com" for l in logs)
assert logs[0]["id"] > logs[-1]["id"], "新的在前"


# 內網限制：陌生網域名稱擋下（DNS rebinding）；IP、單一名稱、.local 可用；BASIC_AUTH
def status(host, auth=None):
    req = urllib.request.Request(BASE + "servers", headers={"Host": host, **({"Authorization": auth} if auth else {})})
    try:
        return urllib.request.urlopen(req).status
    except urllib.error.HTTPError as e:
        return e.code


assert status("evil.com") == 403
assert status("192.168.0.10:8025") == status("my-pc:8025") == status("nas.local") == 200
app.AUTH = "Basic " + base64.b64encode(b"admin:pw").decode()
assert status("127.0.0.1") == 401 and status("127.0.0.1", app.AUTH) == 200
app.AUTH = ""
print("all ok")
