"""Fest pass & entry system. Run: python run.py"""
import base64, csv, hmac, hashlib, html, io, json, os, re, secrets, smtplib, sqlite3, time
from email.message import EmailMessage
from contextlib import contextmanager
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
import qrcode

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "fest.db")
STAFF_PIN = os.environ.get("FEST_PIN", "4821")          # volunteers: scan only. CHANGE before the event
ADMIN_PIN = os.environ.get("FEST_ADMIN_PIN", "9137")    # organizers: dashboard + editing. CHANGE
CAPACITY = 250                                           # default seats per workshop
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER)
SMTP_ON = bool(SMTP_HOST and SMTP_USER and SMTP_PASS)
ALLOWED_DOMAINS = [d.strip().lower() for d in os.environ.get("ALLOWED_EMAIL_DOMAINS", "").split(",") if d.strip()]
OTP_TTL, OTP_TRIES, OTP_GAP = 600, 5, 30                 # seconds valid, max wrong tries, min gap between sends

# id, name, session (FN = forenoon, AN = afternoon)
WORKSHOPS = [
    {"id": "W1", "name": "Workshop 1 - AI & Machine Learning", "session": "FN"},
    {"id": "W2", "name": "Workshop 2 - Web Development",       "session": "FN"},
    {"id": "W3", "name": "Workshop 3 - Cybersecurity",         "session": "AN"},
    {"id": "W4", "name": "Workshop 4 - IoT & Robotics",        "session": "AN"},
]
SEED = WORKSHOPS   # only used to fill the database the first time; after that the admin page edits them

# signing secret persisted so QR codes stay valid across restarts
_sp = os.path.join(BASE, ".secret")
if not os.path.exists(_sp):
    open(_sp, "w").write(secrets.token_hex(32))
SECRET = open(_sp).read().strip().encode()

app = FastAPI()
app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")


@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    try:
        yield con
    finally:
        con.close()


with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS students(
        pass_id TEXT PRIMARY KEY, roll TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
        email TEXT NOT NULL, phone TEXT NOT NULL, dept TEXT, year TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS registrations(
        pass_id TEXT NOT NULL, workshop_id TEXT NOT NULL, session TEXT NOT NULL,
        UNIQUE(pass_id, session));            -- one workshop per session per student
    CREATE TABLE IF NOT EXISTS checkins(
        pass_id TEXT NOT NULL, workshop_id TEXT NOT NULL, entered_at REAL NOT NULL,
        staff TEXT, method TEXT DEFAULT 'scan',
        UNIQUE(pass_id, workshop_id));        -- one entry per pass per workshop
    CREATE TABLE IF NOT EXISTS log(ts REAL, event TEXT, pass_id TEXT, workshop_id TEXT, note TEXT);
    CREATE TABLE IF NOT EXISTS workshops(
        id TEXT PRIMARY KEY, name TEXT NOT NULL, session TEXT NOT NULL, capacity INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS feedback(
        pass_id TEXT NOT NULL, workshop_id TEXT NOT NULL, overall INTEGER, content INTEGER, speaker INTEGER,
        recommend INTEGER, liked TEXT, improve TEXT, ts REAL, UNIQUE(pass_id, workshop_id));
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS pending(
        email TEXT PRIMARY KEY, data TEXT NOT NULL, code_hash TEXT NOT NULL,
        expires REAL NOT NULL, attempts INTEGER DEFAULT 0, last_sent REAL NOT NULL);
    """)
    if not c.execute("SELECT 1 FROM workshops").fetchone():
        for w in SEED:
            c.execute("INSERT INTO workshops VALUES(?,?,?,?)", (w["id"], w["name"], w["session"], CAPACITY))
    try:
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_email ON students(lower(email))")
    except sqlite3.IntegrityError:
        pass


def wsmap(con):
    """Live workshop list (id -> dict), in id order. Edited from the admin page."""
    return {r["id"]: dict(r) for r in con.execute("SELECT * FROM workshops ORDER BY id")}


def rollback(con):
    try:
        con.execute("ROLLBACK")
    except sqlite3.OperationalError:
        pass


DEFAULTS = {"fest_name": "Annual Tech Fest", "college": "Your College Name",
            "signatory": "Organizing Committee", "signatory_title": "Fest Convenor",
            "cert_open": "1", "cert_requires_feedback": "1", "public_url": ""}


def get_settings(c):
    d = dict(DEFAULTS)
    d.update({r["k"]: r["v"] for r in c.execute("SELECT k, v FROM settings")})
    return d


def send_mail(to, subject, body, png=None, pdf=None):
    if not SMTP_ON:
        print(f"\n[DEV - SMTP not configured] To: {to}\nSubject: {subject}\n{body}\n")
        return
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = SMTP_FROM, to, subject
    m.set_content(body)
    if png:
        m.add_attachment(png, maintype="image", subtype="png", filename="fest-pass.png")
    if pdf:
        m.add_attachment(pdf, maintype="application", subtype="pdf", filename="certificate.pdf")
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as s:
        s.starttls()
        s.login(SMTP_USER, SMTP_PASS)
        s.send_message(m)


def send_many(items):
    for to, subj, body in items:
        try:
            send_mail(to, subj, body)
        except Exception as e:
            print("mail failed for", to, e)


def otp_hash(email, code):
    return hmac.new(SECRET, f"{email}:{code}".encode(), hashlib.sha256).hexdigest()


def sign(pass_id: str) -> str:
    d = hmac.new(SECRET, pass_id.encode(), hashlib.sha256).digest()
    return base64.b32encode(d)[:8].decode()


def token_for(pass_id): return f"{pass_id}.{sign(pass_id)}"


def parse_token(tok: str):
    try:
        pid, sig = tok.strip().upper().split(".")
    except ValueError:
        return None
    return pid if hmac.compare_digest(sig, sign(pid)) else None


def need_pin(request: Request):          # scanning endpoints: staff or admin PIN
    if request.headers.get("x-pin") not in (STAFF_PIN, ADMIN_PIN):
        raise HTTPException(401, "Wrong PIN")


def need_admin(request: Request):        # dashboard / editing endpoints: admin PIN only
    if request.headers.get("x-pin") != ADMIN_PIN:
        raise HTTPException(401, "Wrong PIN")


def seats(con):
    rows = con.execute("SELECT workshop_id, COUNT(*) n FROM registrations GROUP BY workshop_id").fetchall()
    taken = {r["workshop_id"]: r["n"] for r in rows}
    return {wid: taken.get(wid, 0) for wid in wsmap(con)}


def page(name):
    return HTMLResponse(open(os.path.join(BASE, "static", name), encoding="utf-8").read())


@app.get("/")
def home(): return page("register.html")


@app.get("/scan")
def scan_page(): return page("scan.html")


@app.get("/admin")
def admin_page(): return page("admin.html")


@app.get("/api/workshops")
def workshops():
    with db() as c:
        taken, wm = seats(c), wsmap(c)
    return [{**w, "taken": taken[i], "full": taken[i] >= w["capacity"]} for i, w in wm.items()]


def clean_choices(wm, raw):
    choice = {k: v for k, v in (raw or {}).items() if v}          # {"FN": "W1", "AN": "W3"}
    if not choice:
        raise HTTPException(400, "Choose at least one workshop.")
    for sess, wid in choice.items():
        if wid not in wm or wm[wid]["session"] != sess:
            raise HTTPException(400, "Invalid workshop choice. Please refresh the page.")
    return choice


# ---- Registration step 1: validate, then email a 6-digit code (nothing is reserved yet) ----
@app.post("/api/register/start")
async def register_start(request: Request):
    d = await request.json()
    f = {k: (d.get(k) or "").strip() for k in ("name", "roll", "email", "phone", "dept", "year")}
    f["roll"], f["email"] = f["roll"].upper(), f["email"].lower()
    if not (f["name"] and f["roll"] and f["email"] and f["phone"]):
        raise HTTPException(400, "Name, roll number, email and phone are required.")
    if "@" not in f["email"] or "." not in f["email"].split("@")[-1]:
        raise HTTPException(400, "Enter a valid email address.")
    if ALLOWED_DOMAINS and f["email"].split("@")[-1] not in ALLOWED_DOMAINS:
        raise HTTPException(400, "Please use your college email (@" + ", @".join(ALLOWED_DOMAINS) + ").")
    now = time.time()
    code = f"{secrets.randbelow(10**6):06d}"
    with db() as c:
        f["choices"] = clean_choices(wsmap(c), d.get("choices"))
        if c.execute("SELECT 1 FROM students WHERE roll=?", (f["roll"],)).fetchone() or \
           c.execute("SELECT 1 FROM students WHERE lower(email)=?", (f["email"],)).fetchone():
            raise HTTPException(409, "This roll number or email is already registered. Use 'Get my pass again'.")
        wm, taken = wsmap(c), seats(c)
        for wid in f["choices"].values():
            if taken[wid] >= wm[wid]["capacity"]:
                raise HTTPException(409, f"{wm[wid]['name']} is full. Please pick another.")
        old = c.execute("SELECT last_sent FROM pending WHERE email=?", (f["email"],)).fetchone()
        if old and now - old["last_sent"] < OTP_GAP:
            raise HTTPException(429, f"Please wait {int(OTP_GAP - (now - old['last_sent'])) + 1}s before asking for another code.")
        c.execute("INSERT OR REPLACE INTO pending VALUES(?,?,?,?,0,?)",
                  (f["email"], json.dumps(f), otp_hash(f["email"], code), now + OTP_TTL, now))
    try:
        await run_in_threadpool(send_mail, f["email"], "Your fest registration code",
                                f"Hi {f['name']},\n\nYour verification code is {code}\n"
                                f"It is valid for {OTP_TTL // 60} minutes. If you didn't request it, ignore this email.")
    except Exception as e:
        print("SMTP error:", e)
        with db() as c:
            c.execute("DELETE FROM pending WHERE email=?", (f["email"],))
        raise HTTPException(502, "Couldn't send the email. Check the address and try again.")
    u, dom = f["email"].split("@")
    return {"email": u[0] + "***@" + dom, "dev": not SMTP_ON}


# ---- Registration step 2: check the code, then take the seats and create the pass ----
@app.post("/api/register/verify")
async def register_verify(request: Request, bg: BackgroundTasks):
    d = await request.json()
    email, code = (d.get("email") or "").strip().lower(), (d.get("code") or "").strip()
    err = None
    with db() as c:
        c.execute("BEGIN IMMEDIATE")          # one transaction: no two students can take the last seat together
        try:
            p = c.execute("SELECT * FROM pending WHERE email=?", (email,)).fetchone()
            if not p:
                err = (400, "No pending registration. Please start again.")
            elif time.time() > p["expires"]:
                c.execute("DELETE FROM pending WHERE email=?", (email,))
                err = (400, "That code has expired. Please register again.")
            elif p["attempts"] >= OTP_TRIES:
                c.execute("DELETE FROM pending WHERE email=?", (email,))
                err = (429, "Too many wrong attempts. Please register again.")
            elif not hmac.compare_digest(p["code_hash"], otp_hash(email, code)):
                c.execute("UPDATE pending SET attempts=attempts+1 WHERE email=?", (email,))
                err = (400, f"Wrong code. {OTP_TRIES - p['attempts'] - 1} tries left.")
            if err:
                c.execute("COMMIT")
            else:
                f = json.loads(p["data"])
                wm, taken = wsmap(c), seats(c)
                for sess, wid in f["choices"].items():
                    if wid not in wm or wm[wid]["session"] != sess:
                        err = (409, "A workshop was changed by the organizers. Please register again.")
                    elif taken[wid] >= wm[wid]["capacity"]:
                        err = (409, f"{wm[wid]['name']} just filled up. Please register again and pick another.")
                if c.execute("SELECT 1 FROM students WHERE roll=? OR lower(email)=?", (f["roll"], email)).fetchone():
                    err = (409, "Already registered. Use 'Get my pass again'.")
                if err:
                    c.execute("COMMIT")
                else:
                    pid = "P" + "".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(7))
                    c.execute("INSERT INTO students VALUES(?,?,?,?,?,?,?,?)",
                              (pid, f["roll"], f["name"], f["email"], f["phone"], f["dept"], f["year"], time.time()))
                    for sess, wid in f["choices"].items():
                        c.execute("INSERT INTO registrations VALUES(?,?,?)", (pid, wid, sess))
                    c.execute("DELETE FROM pending WHERE email=?", (email,))
                    base = base_for(c, request)
                    c.execute("COMMIT")
        except Exception:
            rollback(c)
            raise
    if err:
        raise HTTPException(*err)
    bg.add_task(email_pass, pid, base)
    return {"token": token_for(pid)}


def email_pass(pid, base_url):
    """Mail the pass (with the QR attached) as a backup copy. Failure here never blocks registration."""
    try:
        with db() as c:
            v = student_view(c, pid)
            to = c.execute("SELECT email FROM students WHERE pass_id=?", (pid,)).fetchone()["email"]
        png = io.BytesIO()
        qrcode.make(v["token"], box_size=10, border=3).save(png, format="PNG")
        lines = "\n".join(f"  {w['session']}: {w['name']}" for w in v["workshops"])
        send_mail(to, "Your fest entry pass", f"Hi {v['name']},\n\nYou're registered!\n{lines}\n\n"
                  f"Your QR pass is attached. You can also open it any time: {base_url}?t={v['token']}\n"
                  f"After the workshop, give feedback and download your certificate here: {base_url}my?t={v['token']}\n"
                  "It admits you once per workshop. Please don't share it.", png.getvalue())
    except Exception as e:
        print("pass email failed:", e)


@app.post("/api/retrieve")
async def retrieve(request: Request):
    d = await request.json()
    with db() as c:
        r = c.execute("SELECT pass_id FROM students WHERE roll=? AND phone=?",
                      (d.get("roll", "").strip().upper(), d.get("phone", "").strip())).fetchone()
    if not r:
        raise HTTPException(404, "No match for that roll number and phone.")
    return {"token": token_for(r["pass_id"])}


def student_view(c, pid):
    wm = wsmap(c)
    s = c.execute("SELECT * FROM students WHERE pass_id=?", (pid,)).fetchone()
    if not s:
        return None
    regs = c.execute("SELECT workshop_id FROM registrations WHERE pass_id=?", (pid,)).fetchall()
    return {"pass_id": pid, "token": token_for(pid), "name": s["name"], "roll": s["roll"],
            "dept": s["dept"], "workshops": [wm[r["workshop_id"]] for r in regs]}


@app.get("/api/pass/{tok}")
def get_pass(tok: str):
    pid = parse_token(tok)
    if not pid:
        raise HTTPException(404, "Pass not found")
    with db() as c:
        v = student_view(c, pid)
    if not v:
        raise HTTPException(404, "Pass not found")
    return v


@app.get("/qr/{token}.png")
def qr_png(token: str):
    if not parse_token(token):
        raise HTTPException(404)
    img = qrcode.make(token, box_size=10, border=3)
    buf = io.BytesIO(); img.save(buf, format="PNG")
    return Response(buf.getvalue(), media_type="image/png")


def fmt(ts): return time.strftime("%I:%M:%S %p", time.localtime(ts))


def do_checkin(c, pid, wid, staff, method="scan", ts=None):
    """Atomic: the UNIQUE(pass_id, workshop_id) constraint guarantees only one entry ever succeeds."""
    st = c.execute("SELECT name, roll, dept FROM students WHERE pass_id=?", (pid,)).fetchone()
    if not st:
        return {"status": "INVALID", "msg": "Pass not found"}
    info = {"name": st["name"], "roll": st["roll"], "dept": st["dept"]}
    wm = wsmap(c)
    sess = wm[wid]["session"]
    reg = c.execute("SELECT workshop_id FROM registrations WHERE pass_id=? AND session=?", (pid, sess)).fetchone()
    if not reg:
        return {"status": "DENIED", "msg": f"Not registered for any {sess} workshop", **info}
    if reg["workshop_id"] != wid:
        return {"status": "WRONG", "msg": f"Registered for: {wm[reg['workshop_id']]['name']}", **info}
    try:
        c.execute("INSERT INTO checkins(pass_id, workshop_id, entered_at, staff, method) VALUES(?,?,?,?,?)",
                  (pid, wid, ts or time.time(), staff, method))
    except sqlite3.IntegrityError:
        first = c.execute("SELECT entered_at, staff FROM checkins WHERE pass_id=? AND workshop_id=?",
                          (pid, wid)).fetchone()
        c.execute("INSERT INTO log VALUES(?,?,?,?,?)", (time.time(), "DUPLICATE", pid, wid, staff))
        return {"status": "USED", "msg": f"Already entered at {fmt(first['entered_at'])} (by {first['staff'] or '?'})", **info}
    return {"status": "OK", "msg": "Admit", **info}


@app.post("/api/scan")
async def scan(request: Request):
    need_pin(request)
    d = await request.json()
    pid = parse_token(d.get("token", ""))
    wid = d.get("workshop_id")
    if not pid:
        return {"status": "INVALID", "msg": "Fake or unreadable QR"}
    with db() as c:
        if wid not in wsmap(c):
            raise HTTPException(400, "Choose workshop")
        return do_checkin(c, pid, wid, d.get("staff", ""))


@app.get("/api/roster/{wid}")
def roster(wid: str, request: Request):
    """Everything a scanner phone needs to keep working if it loses the laptop."""
    need_pin(request)
    with db() as c:
        rows = c.execute("""SELECT s.pass_id, s.name, s.roll FROM registrations r
                            JOIN students s USING(pass_id) WHERE r.workshop_id=?""", (wid,)).fetchall()
        used = {r["pass_id"] for r in c.execute("SELECT pass_id FROM checkins WHERE workshop_id=?", (wid,))}
    return {"students": {token_for(r["pass_id"]): {"name": r["name"], "roll": r["roll"]} for r in rows},
            "used": [token_for(p) for p in used]}


@app.post("/api/sync")
async def sync(request: Request):
    """Phone uploads entries it recorded offline. Conflicts are reported, never silently dropped."""
    need_pin(request)
    d = await request.json()
    out = []
    with db() as c:
        for e in d.get("entries", []):
            pid = parse_token(e.get("token", ""))
            if not pid or e.get("workshop_id") not in wsmap(c):
                continue
            r = do_checkin(c, pid, e["workshop_id"], d.get("staff", ""), "offline", e.get("ts", 0) / 1000 or None)
            if r["status"] != "OK":
                out.append({"name": r.get("name"), "status": r["status"], "msg": r["msg"]})
                c.execute("INSERT INTO log VALUES(?,?,?,?,?)",
                          (time.time(), "SYNC_CONFLICT", pid, e["workshop_id"], r["msg"]))
    return {"conflicts": out}


@app.get("/api/stats")
def stats(request: Request):
    need_admin(request)
    with db() as c:
        taken, wm = seats(c), wsmap(c)
        ent = {r["workshop_id"]: r["n"] for r in c.execute(
            "SELECT workshop_id, COUNT(*) n FROM checkins GROUP BY workshop_id")}
        total = c.execute("SELECT COUNT(*) FROM students").fetchone()[0]
        dups = c.execute("SELECT COUNT(*) FROM log WHERE event='DUPLICATE'").fetchone()[0]
    return {"students": total, "duplicates_blocked": dups,
            "workshops": [{**w, "registered": taken[i], "entered": ent.get(i, 0)} for i, w in wm.items()]}


@app.get("/api/search")
def search(q: str, request: Request):
    need_admin(request)
    like = f"%{q.strip()}%"
    with db() as c:
        rows = c.execute("""SELECT pass_id FROM students WHERE roll LIKE ? OR name LIKE ? OR phone LIKE ?
                            LIMIT 15""", (like, like, like)).fetchall()
        res = []
        for r in rows:
            v = student_view(c, r["pass_id"])
            v["entered"] = [x["workshop_id"] for x in c.execute(
                "SELECT workshop_id FROM checkins WHERE pass_id=?", (r["pass_id"],))]
            res.append(v)
    return res


@app.post("/api/manual")
async def manual(request: Request):
    """Lost phone / damaged QR: volunteer finds the student and admits manually. Logged."""
    need_admin(request)
    d = await request.json()
    with db() as c:
        r = do_checkin(c, d["pass_id"], d["workshop_id"], d.get("staff", ""), "manual")
        c.execute("INSERT INTO log VALUES(?,?,?,?,?)",
                  (time.time(), "MANUAL", d["pass_id"], d["workshop_id"], r["status"]))
    return r


@app.delete("/api/admin/student/{pid}")
def delete_student(pid: str, request: Request):
    """Remove a student and their registrations, check-ins, and feedback. Logged."""
    need_admin(request)
    pid = pid.strip().upper()
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            st = c.execute("SELECT name, roll FROM students WHERE pass_id=?", (pid,)).fetchone()
            if not st:
                raise HTTPException(404, "Student not found")
            for tbl in ("registrations", "checkins", "feedback", "students"):
                c.execute(f"DELETE FROM {tbl} WHERE pass_id=?", (pid,))
            c.execute("INSERT INTO log VALUES(?,?,?,?,?)",
                      (time.time(), "DELETE_STUDENT", pid, "", f"{st['name']} ({st['roll']})"))
            c.execute("COMMIT")
        except Exception:
            rollback(c)
            raise
    return {"ok": True}


@app.get("/api/export")
def export(request: Request):
    need_admin(request)
    with db() as c:
        rows = c.execute("""SELECT s.roll, s.name, s.email, s.phone, s.dept, r.workshop_id, r.session,
                            ch.entered_at, ch.method, ch.staff FROM registrations r
                            JOIN students s USING(pass_id)
                            LEFT JOIN checkins ch ON ch.pass_id=r.pass_id AND ch.workshop_id=r.workshop_id
                            ORDER BY r.workshop_id, s.roll""").fetchall()
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["roll", "name", "email", "phone", "dept", "workshop", "session", "entered_at", "method", "staff"])
    for r in rows:
        w.writerow([r[0], r[1], r[2], r[3], r[4], r[5], r[6],
                    time.strftime("%H:%M:%S", time.localtime(r[7])) if r[7] else "", r[8] or "", r[9] or ""])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=fest_report.csv"})


@app.get("/api/pincheck")
def pincheck(request: Request):
    need_pin(request)
    return {"ok": True, "admin": request.headers.get("x-pin") == ADMIN_PIN}


# ---------------- Admin: edit / swap workshops ----------------
def affected_emails(c, wid, subject, body_fn):
    rows = c.execute("""SELECT s.email, s.name FROM registrations r JOIN students s USING(pass_id)
                        WHERE r.workshop_id=?""", (wid,)).fetchall()
    return [(r["email"], subject, body_fn(r["name"])) for r in rows]


@app.post("/api/admin/workshop")
async def edit_workshop(request: Request, bg: BackgroundTasks):
    """Rename a workshop (AI -> Blockchain), move it FN <-> AN, or change its seat limit."""
    need_admin(request)
    d = await request.json()
    wid, name = d.get("id"), (d.get("name") or "").strip()
    session, force, notify = d.get("session"), bool(d.get("force")), bool(d.get("notify"))
    try:
        cap = int(d.get("capacity"))
    except (TypeError, ValueError):
        raise HTTPException(400, "Capacity must be a number.")
    if not name or session not in ("FN", "AN"):
        raise HTTPException(400, "Give a name and choose FN or AN.")
    mails, dropped = [], []
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            wm = wsmap(c)
            old = wm.get(wid)
            if not old:
                raise HTTPException(404, "Unknown workshop")
            registered = seats(c)[wid]
            if cap < max(1, registered):
                raise HTTPException(409, f"{registered} students are already registered, so capacity can't go below that.")
            moved = session != old["session"]
            if moved:
                if c.execute("SELECT 1 FROM checkins WHERE workshop_id=?", (wid,)).fetchone():
                    raise HTTPException(409, "Entries were already recorded for this workshop, so it can't be moved now.")
                clash = c.execute("""SELECT s.pass_id, s.name, s.roll FROM registrations r JOIN students s USING(pass_id)
                                     WHERE r.workshop_id=? AND r.pass_id IN
                                     (SELECT pass_id FROM registrations WHERE session=?)""", (wid, session)).fetchall()
                if clash and not force:
                    raise HTTPException(409, json.dumps({"clash": len(clash), "names": [f"{r['name']} ({r['roll']})" for r in clash[:8]]}))
                for r in clash:   # they keep their workshop in the target session; lose this one
                    c.execute("DELETE FROM registrations WHERE pass_id=? AND workshop_id=?", (r["pass_id"], wid))
                    dropped.append(r["pass_id"])
                c.execute("UPDATE registrations SET session=? WHERE workshop_id=?", (session, wid))
            changed = moved or name != old["name"]
            if notify and changed:
                note = f"The workshop you registered for ({old['name']} - {old['session']}) has been updated by the organizers.\nNow: {name} - {session}."
                mails = affected_emails(c, wid, "Fest workshop update", lambda n: f"Hi {n},\n\n{note}\n\nYour QR pass stays the same.")
            c.execute("UPDATE workshops SET name=?, session=?, capacity=? WHERE id=?", (name, session, cap, wid))
            c.execute("INSERT INTO log VALUES(?,?,?,?,?)", (time.time(), "WORKSHOP_EDIT", "", wid,
                      f"{old['name']}|{old['session']} -> {name}|{session}|cap {cap}|dropped {len(dropped)}"))
            c.execute("COMMIT")
        except Exception:
            rollback(c)
            raise
    if mails:
        bg.add_task(send_many, mails)
    return {"ok": True, "dropped": len(dropped)}


@app.post("/api/admin/swap")
async def swap_workshops(request: Request, bg: BackgroundTasks):
    """Swap the sessions of two workshops (e.g. W1 FN<->W3 AN) without anyone losing a seat."""
    need_admin(request)
    d = await request.json()
    a, b = d.get("a"), d.get("b")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            wm = wsmap(c)
            if a not in wm or b not in wm or a == b or wm[a]["session"] == wm[b]["session"]:
                raise HTTPException(400, "Pick two workshops that are in different sessions.")
            if c.execute("SELECT 1 FROM checkins WHERE workshop_id IN (?,?)", (a, b)).fetchone():
                raise HTTPException(409, "Entries were already recorded, so these can't be swapped now.")
            sa, sb = wm[a]["session"], wm[b]["session"]
            clash = c.execute("""SELECT COUNT(*) FROM (
                SELECT pass_id FROM registrations WHERE workshop_id=? AND pass_id IN
                    (SELECT pass_id FROM registrations WHERE session=? AND workshop_id<>?)
                UNION
                SELECT pass_id FROM registrations WHERE workshop_id=? AND pass_id IN
                    (SELECT pass_id FROM registrations WHERE session=? AND workshop_id<>?))""",
                (a, sb, b, b, sa, a)).fetchone()[0]
            if clash:
                raise HTTPException(409, f"{clash} students would end up with two workshops in the same session "
                                         "(they picked one of these plus another workshop in the target session). "
                                         "Use the single-workshop Save instead and confirm removing them.")
            c.execute("UPDATE registrations SET session='TMP' WHERE workshop_id=?", (a,))
            c.execute("UPDATE registrations SET session=? WHERE workshop_id=?", (sa, b))
            c.execute("UPDATE registrations SET session=? WHERE workshop_id=?", (sb, a))
            c.execute("UPDATE workshops SET session=? WHERE id=?", (sb, a))
            c.execute("UPDATE workshops SET session=? WHERE id=?", (sa, b))
            c.execute("INSERT INTO log VALUES(?,?,?,?,?)", (time.time(), "WORKSHOP_SWAP", "", f"{a},{b}", f"{sa}<->{sb}"))
            mails = []
            if d.get("notify"):
                for wid, new in ((a, sb), (b, sa)):
                    mails += affected_emails(c, wid, "Fest workshop timing update", lambda n, wid=wid, new=new:
                        f"Hi {n},\n\n{wm[wid]['name']} has moved to the {new} session.\nYour QR pass stays the same.")
            c.execute("COMMIT")
        except Exception:
            rollback(c)
            raise
    if mails:
        bg.add_task(send_many, mails)
    return {"ok": True}


# =====================================================================
#  Feedback + attendance certificates
# =====================================================================
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas as rl_canvas


@app.get("/my")
def my_page(): return page("my.html")


def short_name(n):
    return re.sub(r"^Workshop\s*\d+\s*[-:]\s*", "", n)


def cert_sig(pid, wid):
    d = hmac.new(SECRET, f"cert:{pid}:{wid}".encode(), hashlib.sha256).digest()
    return base64.b32encode(d)[:10].decode()


def base_for(c, request):
    pub = get_settings(c)["public_url"].strip()
    return (pub.rstrip("/") + "/") if pub else str(request.base_url)


def student_from_token(c, tok):
    pid = parse_token(tok or "")
    if not pid:
        raise HTTPException(404, "Invalid link")
    st = c.execute("SELECT * FROM students WHERE pass_id=?", (pid,)).fetchone()
    if not st:
        raise HTTPException(404, "Invalid link")
    return pid, st


def cert_state(c, pid, wid, st):
    """not_attended | need_feedback | closed | ok"""
    if not c.execute("SELECT 1 FROM checkins WHERE pass_id=? AND workshop_id=?", (pid, wid)).fetchone():
        return "not_attended"
    if st["cert_requires_feedback"] == "1" and \
       not c.execute("SELECT 1 FROM feedback WHERE pass_id=? AND workshop_id=?", (pid, wid)).fetchone():
        return "need_feedback"
    if st["cert_open"] != "1":
        return "closed"
    return "ok"


@app.get("/api/my")
def my_data(t: str):
    with db() as c:
        pid, stu = student_from_token(c, t)
        st, wm = get_settings(c), wsmap(c)
        out = []
        for r in c.execute("SELECT workshop_id FROM registrations WHERE pass_id=? ORDER BY session DESC", (pid,)):
            w = wm[r["workshop_id"]]
            ch = c.execute("SELECT entered_at FROM checkins WHERE pass_id=? AND workshop_id=?", (pid, w["id"])).fetchone()
            fb = c.execute("SELECT 1 FROM feedback WHERE pass_id=? AND workshop_id=?", (pid, w["id"])).fetchone()
            out.append({"id": w["id"], "name": w["name"], "session": w["session"], "attended": bool(ch),
                        "feedback_done": bool(fb), "cert": cert_state(c, pid, w["id"], st)})
    return {"name": stu["name"], "roll": stu["roll"], "fest": st["fest_name"] if "fest_name" in st else "",
            "requires_feedback": st["cert_requires_feedback"] == "1", "workshops": out}


@app.post("/api/feedback")
async def submit_feedback(request: Request, bg: BackgroundTasks):
    d = await request.json()
    wid = d.get("workshop_id")

    def star(k):
        try:
            v = int(d.get(k))
        except (TypeError, ValueError):
            raise HTTPException(400, "Please give all the star ratings.")
        if not 1 <= v <= 5:
            raise HTTPException(400, "Ratings must be 1 to 5.")
        return v
    overall, content, speaker = star("overall"), star("content"), star("speaker")
    rec = 1 if d.get("recommend") else 0
    liked, improve = (d.get("liked") or "").strip()[:1000], (d.get("improve") or "").strip()[:1000]
    with db() as c:
        pid, stu = student_from_token(c, d.get("token"))
        if not c.execute("SELECT 1 FROM checkins WHERE pass_id=? AND workshop_id=?", (pid, wid)).fetchone():
            raise HTTPException(403, "Feedback is open only for workshops you attended.")
        try:
            c.execute("INSERT INTO feedback VALUES(?,?,?,?,?,?,?,?,?)",
                      (pid, wid, overall, content, speaker, rec, liked, improve, time.time()))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "You've already submitted feedback for this workshop. Thank you!")
        ok = cert_state(c, pid, wid, get_settings(c)) == "ok"
        base = base_for(c, request)
    if ok and SMTP_ON:
        bg.add_task(email_certificate, pid, wid, base)
    return {"ok": True, "certificate": ok}


def make_pdf(name, wname, session, date, st, verify_url, code):
    buf = io.BytesIO()
    W, H = landscape(A4)
    p = rl_canvas.Canvas(buf, pagesize=(W, H))
    navy, gold = (0.12, 0.17, 0.45), (0.76, 0.6, 0.2)
    p.setStrokeColorRGB(*navy); p.setLineWidth(4); p.rect(24, 24, W - 48, H - 48)
    p.setStrokeColorRGB(*gold); p.setLineWidth(1.5); p.rect(34, 34, W - 68, H - 68)
    p.setFillColorRGB(*navy)
    p.setFont("Helvetica-Bold", 16); p.drawCentredString(W / 2, H - 85, st["college"].upper())
    p.setFont("Helvetica", 13); p.drawCentredString(W / 2, H - 108, st["fest_name"])
    p.setFillColorRGB(*gold); p.setFont("Helvetica-Bold", 38)
    p.drawCentredString(W / 2, H - 170, "CERTIFICATE OF ATTENDANCE")
    p.setFillColorRGB(0.25, 0.25, 0.25); p.setFont("Helvetica", 14)
    p.drawCentredString(W / 2, H - 215, "This is to certify that")
    p.setFillColorRGB(*navy)
    size = 36
    while p.stringWidth(name, "Helvetica-BoldOblique", size) > W - 160 and size > 16:
        size -= 2
    p.setFont("Helvetica-BoldOblique", size); p.drawCentredString(W / 2, H - 265, name)
    p.setStrokeColorRGB(*gold); p.setLineWidth(1); p.line(W / 2 - 200, H - 275, W / 2 + 200, H - 275)
    p.setFillColorRGB(0.25, 0.25, 0.25); p.setFont("Helvetica", 14)
    p.drawCentredString(W / 2, H - 310, "has successfully attended the technical workshop")
    p.setFillColorRGB(*navy)
    size = 24
    while p.stringWidth(wname, "Helvetica-Bold", size) > W - 160 and size > 12:
        size -= 2
    p.setFont("Helvetica-Bold", size); p.drawCentredString(W / 2, H - 345, wname)
    p.setFillColorRGB(0.25, 0.25, 0.25); p.setFont("Helvetica", 13)
    p.drawCentredString(W / 2, H - 375, f"held on {date} ({'forenoon' if session == 'FN' else 'afternoon'} session)")
    # signature
    p.setStrokeColorRGB(0.3, 0.3, 0.3); p.line(90, 110, 290, 110)
    p.setFont("Helvetica-Bold", 12); p.drawCentredString(190, 94, st["signatory"])
    p.setFont("Helvetica", 11); p.drawCentredString(190, 79, st["signatory_title"])
    # verification QR + code
    q = qrcode.make(verify_url, box_size=4, border=1)
    qb = io.BytesIO(); q.save(qb, format="PNG"); qb.seek(0)
    p.drawImage(ImageReader(qb), W - 160, 62, 80, 80)
    p.setFont("Helvetica", 8); p.setFillColorRGB(0.4, 0.4, 0.4)
    p.drawCentredString(W - 120, 52, "Scan to verify")
    p.drawCentredString(W / 2, 52, f"Certificate ID: {code}")
    p.showPage(); p.save()
    return buf.getvalue()


def build_certificate(c, pid, wid, base):
    st, wm = get_settings(c), wsmap(c)
    stu = c.execute("SELECT name FROM students WHERE pass_id=?", (pid,)).fetchone()
    ch = c.execute("SELECT entered_at FROM checkins WHERE pass_id=? AND workshop_id=?", (pid, wid)).fetchone()
    w = wm[wid]
    code = f"{pid}.{wid}.{cert_sig(pid, wid)}"
    date = time.strftime("%d %B %Y", time.localtime(ch["entered_at"]))
    return make_pdf(stu["name"], short_name(w["name"]), w["session"], date, st, f"{base}verify/{code}", code)


@app.get("/certificate/{token}/{wid}.pdf")
def certificate(token: str, wid: str, request: Request):
    with db() as c:
        pid, _ = student_from_token(c, token)
        if wid not in wsmap(c):
            raise HTTPException(404)
        state = cert_state(c, pid, wid, get_settings(c))
        msgs = {"not_attended": "No entry was recorded for this workshop, so there is no certificate.",
                "need_feedback": "Please submit the feedback form first to unlock your certificate.",
                "closed": "Certificates are not open yet. Please check back later."}
        if state != "ok":
            raise HTTPException(403, msgs[state])
        pdf = build_certificate(c, pid, wid, base_for(c, request))
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="certificate-{wid}.pdf"'})


def email_certificate(pid, wid, base):
    try:
        with db() as c:
            stu = c.execute("SELECT name, email FROM students WHERE pass_id=?", (pid,)).fetchone()
            w = wsmap(c)[wid]
            pdf = build_certificate(c, pid, wid, base)
        send_mail(stu["email"], "Your attendance certificate",
                  f"Hi {stu['name']},\n\nThanks for attending {short_name(w['name'])}. Your certificate is attached.\n",
                  pdf=pdf)
    except Exception as e:
        print("certificate email failed:", e)


@app.get("/verify/{pid}/{wid}/{sig}")
def verify_certificate(pid: str, wid: str, sig: str):
    with db() as c:
        ok = hmac.compare_digest(sig, cert_sig(pid, wid))
        row = c.execute("SELECT s.name, ch.entered_at FROM students s JOIN checkins ch USING(pass_id) "
                        "WHERE s.pass_id=? AND ch.workshop_id=?", (pid, wid)).fetchone() if ok else None
        w, st = wsmap(c).get(wid), get_settings(c)
    if row and w:
        body = (f"<h1 style='color:#1f9d55'>&#10004; Valid certificate</h1><p><b>{html.escape(row['name'])}</b> attended "
                f"<b>{html.escape(short_name(w['name']))}</b> on {time.strftime('%d %B %Y', time.localtime(row['entered_at']))}.</p>"
                f"<p>{html.escape(st['fest_name'])} &middot; {html.escape(st['college'])}</p>")
    else:
        body = "<h1 style='color:#d12f2f'>&#10008; Certificate not valid</h1><p>This certificate could not be verified.</p>"
    return HTMLResponse("<meta name=viewport content='width=device-width,initial-scale=1'>"
                        "<body style='font-family:system-ui;max-width:480px;margin:40px auto;padding:0 16px;text-align:center'>"
                        + body + "</body>")


# ---------------- Admin: settings, feedback results, bulk mail ----------------
@app.get("/api/admin/settings")
def read_settings(request: Request):
    need_admin(request)
    with db() as c:
        return get_settings(c)


@app.post("/api/admin/settings")
async def write_settings(request: Request):
    need_admin(request)
    d = await request.json()
    with db() as c:
        for k in DEFAULTS:
            if k in d:
                v = str(d[k]).strip()
                if k in ("cert_open", "cert_requires_feedback"):
                    v = "1" if d[k] in (True, "1", 1, "true") else "0"
                c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v[:200]))
    return {"ok": True}


@app.get("/api/admin/feedback")
def feedback_summary(request: Request):
    need_admin(request)
    with db() as c:
        wm = wsmap(c)
        out = []
        for wid, w in wm.items():
            a = c.execute("""SELECT COUNT(*) n, AVG(overall) o, AVG(content) ct, AVG(speaker) sp, AVG(recommend)*100 rc
                             FROM feedback WHERE workshop_id=?""", (wid,)).fetchone()
            ent = c.execute("SELECT COUNT(*) FROM checkins WHERE workshop_id=?", (wid,)).fetchone()[0]
            cm = c.execute("""SELECT liked, improve, overall FROM feedback WHERE workshop_id=?
                              AND (liked<>'' OR improve<>'') ORDER BY ts DESC LIMIT 6""", (wid,)).fetchall()
            r = lambda v: round(v, 2) if v is not None else None
            out.append({"id": wid, "name": w["name"], "session": w["session"], "attended": ent, "responses": a["n"],
                        "overall": r(a["o"]), "content": r(a["ct"]), "speaker": r(a["sp"]),
                        "recommend_pct": round(a["rc"]) if a["rc"] is not None else None,
                        "comments": [dict(x) for x in cm]})
    return out


@app.get("/api/admin/feedback.csv")
def feedback_csv(request: Request):
    need_admin(request)
    with db() as c:
        rows = c.execute("""SELECT f.workshop_id, s.roll, s.name, f.overall, f.content, f.speaker, f.recommend,
                            f.liked, f.improve FROM feedback f JOIN students s USING(pass_id)
                            ORDER BY f.workshop_id, s.roll""").fetchall()
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["workshop", "roll", "name", "overall", "content", "speaker", "would_recommend", "liked", "improve"])
    for r in rows:
        w.writerow(list(r))
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=feedback.csv"})


def mail_feedback_links(base):
    with db() as c:
        wm = wsmap(c)
        rows = c.execute("""SELECT DISTINCT s.pass_id, s.name, s.email FROM checkins ch JOIN students s USING(pass_id)
                            WHERE NOT EXISTS (SELECT 1 FROM feedback f WHERE f.pass_id=ch.pass_id
                                              AND f.workshop_id=ch.workshop_id)""").fetchall()
    send_many([(r["email"], "How was the workshop? Share feedback + get your certificate",
                f"Hi {r['name']},\n\nThanks for coming! Please take 1 minute to rate your workshop and download "
                f"your certificate:\n{base}my?t={token_for(r['pass_id'])}\n") for r in rows])


@app.post("/api/admin/mail-feedback")
async def admin_mail_feedback(request: Request, bg: BackgroundTasks):
    need_admin(request)
    with db() as c:
        base = base_for(c, request)
        n = c.execute("""SELECT COUNT(DISTINCT pass_id) FROM checkins ch WHERE NOT EXISTS
                         (SELECT 1 FROM feedback f WHERE f.pass_id=ch.pass_id AND f.workshop_id=ch.workshop_id)""").fetchone()[0]
    bg.add_task(mail_feedback_links, base)
    return {"queued": n, "smtp": SMTP_ON}


def mail_all_certs(base):
    with db() as c:
        st = get_settings(c)
        todo = [(r["pass_id"], r["workshop_id"]) for r in c.execute("SELECT pass_id, workshop_id FROM checkins")
                if cert_state(c, r["pass_id"], r["workshop_id"], st) == "ok"]
    for pid, wid in todo:
        email_certificate(pid, wid, base)


@app.post("/api/admin/mail-certificates")
async def admin_mail_certs(request: Request, bg: BackgroundTasks):
    need_admin(request)
    with db() as c:
        st, base = get_settings(c), base_for(c, request)
        n = sum(1 for r in c.execute("SELECT pass_id, workshop_id FROM checkins")
                if cert_state(c, r["pass_id"], r["workshop_id"], st) == "ok")
    bg.add_task(mail_all_certs, base)
    return {"queued": n, "smtp": SMTP_ON}
