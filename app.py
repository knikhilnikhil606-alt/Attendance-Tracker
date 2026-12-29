import csv, hashlib, hmac, io, os, secrets, sqlite3, time
from datetime import datetime
import qrcode, qrcode.image.svg
from flask import Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("ATTENDANCE_DB", os.path.join(BASE, "attendance.db"))
QR_SECONDS = 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS teachers(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
CREATE TABLE IF NOT EXISTS students(id INTEGER PRIMARY KEY, roll TEXT UNIQUE, name TEXT, card_uid TEXT UNIQUE, password TEXT);
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, subject TEXT, started TEXT, ended TEXT);
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, student_id INTEGER, session_id INTEGER,
  time TEXT, method TEXT, UNIQUE(student_id, session_id));
"""

app = Flask(__name__)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def q(sql, *args):
    return db().execute(sql, args).fetchall()

def one(sql, *args):
    return db().execute(sql, args).fetchone()

def run(sql, *args):
    with db():
        return db().execute(sql, args)

def config(key):
    return one("SELECT value FROM config WHERE key=?", key)["value"]

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def setup():
    with sqlite3.connect(DB) as c:
        c.executescript(SCHEMA)
        for key in ("secret", "device_key"):
            c.execute("INSERT OR IGNORE INTO config VALUES(?,?)", (key, secrets.token_hex(16)))
        if not c.execute("SELECT 1 FROM teachers").fetchone():
            pw = secrets.token_urlsafe(8)
            c.execute("INSERT INTO teachers(username,password) VALUES(?,?)", ("admin", generate_password_hash(pw)))
            print(f"\n  Teacher login -> username: admin   password: {pw}   (shown only once)\n")
        app.secret_key = c.execute("SELECT value FROM config WHERE key='secret'").fetchone()[0]
        print("  ESP32 device key:", c.execute("SELECT value FROM config WHERE key='device_key'").fetchone()[0])

def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    return session["csrf"]
app.jinja_env.globals["csrf"] = csrf

@app.before_request
def check_csrf():
    if request.method == "POST" and request.path != "/api/scan":
        if not hmac.compare_digest(request.form.get("csrf", ""), session.get("csrf", "-")):
            abort(400, "Page expired. Go back and reload.")

def teacher_only():
    if not session.get("teacher"):
        abort(redirect(url_for("login")))

def clean_uid(v):
    return "".join(c for c in str(v).upper() if c.isalnum())

def active():
    return one("SELECT * FROM sessions WHERE ended IS NULL ORDER BY id DESC")

def mark(student_id, session_id, method):
    cur = run("INSERT OR IGNORE INTO attendance(student_id,session_id,time,method) VALUES(?,?,?,?)",
              student_id, session_id, now(), method)
    return cur.rowcount == 1

def token(session_id, step=None):
    step = int(time.time() // QR_SECONDS) if step is None else step
    sig = hmac.new(app.secret_key.encode(), f"{session_id}:{step}".encode(), hashlib.sha256).hexdigest()[:20]
    return f"{session_id}.{step}.{sig}"

def read_token(t):
    """Return the session id if the QR token is genuine and fresh, else None."""
    try:
        sid, step, _ = t.split(".")
        sid, step = int(sid), int(step)
    except ValueError:
        return None
    fresh = int(time.time() // QR_SECONDS) - step in (0, 1)
    return sid if fresh and hmac.compare_digest(t.encode(), token(sid, step).encode()) else None

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        t = one("SELECT * FROM teachers WHERE username=?", request.form["username"])
        if t and check_password_hash(t["password"], request.form["password"]):
            session.clear()
            session["teacher"] = t["id"]
            return redirect("/")
        flash("Wrong username or password.")
    return render_template("login.html", who="Teacher", field="username", label="Username")

@app.post("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/")
def dashboard():
    teacher_only()
    current = active()
    sid = request.args.get("session", type=int) or (current["id"] if current else 0)
    present = q("""SELECT s.roll,s.name,a.time,a.method FROM attendance a JOIN students s ON s.id=a.student_id
                   WHERE a.session_id=? ORDER BY a.time DESC""", sid)
    students = q("""SELECT s.*, COUNT(a.id) AS attended FROM students s
                    LEFT JOIN attendance a ON a.student_id=s.id GROUP BY s.id ORDER BY roll""")
    history = q("SELECT * FROM sessions ORDER BY id DESC LIMIT 30")
    total = one("SELECT COUNT(*) FROM sessions")[0]
    unknown = one("SELECT value FROM config WHERE key='last_unknown'")
    return render_template("dashboard.html", current=current, sid=sid, present=present, students=students,
                           history=history, total=total, unknown=unknown["value"] if unknown else "")

@app.post("/session/start")
def start():
    teacher_only()
    subject = request.form["subject"].strip()
    if subject and not active():
        run("INSERT INTO sessions(subject,started) VALUES(?,?)", subject, now())
    return redirect("/")

@app.post("/session/end")
def end():
    teacher_only()
    run("UPDATE sessions SET ended=? WHERE ended IS NULL", now())
    return redirect("/")

@app.post("/students")
def add_student():
    teacher_only()
    f = request.form
    roll, name, pw = f["roll"].strip(), f["name"].strip(), f["password"]
    uid = clean_uid(f.get("card_uid", "")) or None
    if not (roll and name and len(pw) >= 6):
        flash("Enter roll number, name and a password of at least 6 characters.")
    else:
        try:
            run("INSERT INTO students(roll,name,card_uid,password) VALUES(?,?,?,?)",
                roll, name, uid, generate_password_hash(pw))
            run("DELETE FROM config WHERE key='last_unknown' AND value=?", uid)
            flash(f"Added {name}.")
        except sqlite3.IntegrityError:
            flash("That roll number or card is already registered.")
    return redirect("/")

@app.route("/qr")
def qr():
    teacher_only()
    current = active()
    if not current:
        return redirect("/")
    link = url_for("checkin", t=token(current["id"]), _external=True)
    svg = qrcode.make(link, image_factory=qrcode.image.svg.SvgPathImage, border=4).to_string().decode()
    local = request.host.startswith(("127.", "localhost"))
    return render_template("qr.html", svg=svg, subject=current["subject"], local=local)

@app.route("/checkin", methods=["GET", "POST"])
def checkin():
    if request.method == "GET":
        sid = read_token(request.args.get("t", ""))
        if sid:
            session["checkin"] = [sid, time.time() + 120]
    else:
        sid, until = session.get("checkin", (None, 0))
        if time.time() > until:
            sid = None
    if not sid or not one("SELECT 1 FROM sessions WHERE id=? AND ended IS NULL", sid):
        return render_template("result.html", msg="This code has expired. Scan the new one on screen.")
    # The QR is checked on opening; the student then has 2 minutes to sign in.
    if request.method == "POST":
        s = one("SELECT * FROM students WHERE roll=?", request.form["roll"].strip())
        if s and check_password_hash(s["password"], request.form["password"]):
            ok = mark(s["id"], sid, "QR")
            return render_template("result.html", msg=f"{s['name']}, " + ("you are marked present." if ok else "you were already marked."))
        flash("Wrong roll number or password.")
    return render_template("login.html", who="Student", field="roll", label="Roll number")

@app.post("/api/scan")
def scan():
    if not hmac.compare_digest(request.headers.get("X-Device-Key", "").encode(), config("device_key").encode()):
        return jsonify(ok=False, message="Bad device key"), 401
    uid = clean_uid((request.get_json(silent=True) or {}).get("uid", ""))
    s = one("SELECT * FROM students WHERE card_uid=?", uid)
    if not s:
        if uid:
            run("INSERT OR REPLACE INTO config VALUES('last_unknown',?)", uid)
        return jsonify(ok=False, message="Unknown card"), 404
    current = active()
    if not current:
        return jsonify(ok=False, message="No class in session"), 409
    ok = mark(s["id"], current["id"], "RFID")
    return jsonify(ok=ok, message=s["name"] if ok else "Already marked"), 200 if ok else 409

@app.route("/export/<int:sid>.csv")
def export(sid):
    teacher_only()
    rows = q("""SELECT s.roll,s.name,a.time,a.method FROM students s
                LEFT JOIN attendance a ON a.student_id=s.id AND a.session_id=? ORDER BY s.roll""", sid)
    safe = lambda v: "'" + v if v[:1] in ("=", "+", "-", "@") else v
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Roll", "Name", "Status", "Time", "Method"])
    for r in rows:
        w.writerow([safe(r["roll"]), safe(r["name"]), "Present" if r["time"] else "Absent", r["time"] or "", r["method"] or ""])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=session_{sid}.csv"})

setup()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
