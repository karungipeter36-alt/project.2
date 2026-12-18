import hashlib
import json
import mimetypes
import os
import secrets
import sqlite3
import urllib.parse
from datetime import datetime, timedelta
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = str(Path(__file__).resolve().parent)
DB_PATH = os.path.join(BASE_DIR, "church.db")


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS programs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        date TEXT NOT NULL,
        time TEXT NOT NULL,
        location TEXT NOT NULL,
        description TEXT NOT NULL,
        image TEXT,
        category TEXT
    );
    CREATE TABLE IF NOT EXISTS announcements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS devotionals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        date TEXT NOT NULL,
        verse TEXT NOT NULL,
        reference TEXT NOT NULL,
        message TEXT NOT NULL,
        prayer_topics TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS prayer_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        name TEXT NOT NULL,
        request TEXT NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS testimonials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        name TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL,
        subject TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        con.execute("INSERT INTO users(name,email,username,password_hash,role) VALUES(?,?,?,?,?)",
                    ("Admin", "admin@gracehaven.org", "admin", hash_password("Admin@123"), "admin"))
        con.execute("INSERT INTO users(name,email,username,password_hash,role) VALUES(?,?,?,?,?)",
                    ("Grace Member", "member@gracehaven.org", "member", hash_password("Member@123"), "member"))
    if con.execute("SELECT COUNT(*) FROM programs").fetchone()[0] == 0:
        programs = [
            ("Sunday Worship Service", "2026-12-20", "9:00 AM", "Main Sanctuary",
             "A joyful, Spirit-led gathering for worship, prayer and the Word.", "", "Sunday Services"),
            ("Midweek Bible Study", "2026-12-23", "6:30 PM", "Fellowship Hall",
             "Explore Scripture together in a welcoming, discussion-led setting.", "", "Bible Study"),
            ("Youth Ignite", "2026-12-25", "4:00 PM", "Youth Center",
             "Faith, friendship and fun for young people and their families.", "", "Youth Fellowship"),
            ("Night of Prayer", "2026-12-29", "7:00 PM", "Main Sanctuary",
             "Come pray over personal needs, families and our city.", "", "Prayer"),
        ]
        con.executemany("INSERT INTO programs(title,date,time,location,description,image,category) VALUES(?,?,?,?,?,?,?)", programs)
    if con.execute("SELECT COUNT(*) FROM announcements").fetchone()[0] == 0:
        con.execute("INSERT INTO announcements(title,body) VALUES(?,?)",
                    ("Christmas Outreach", "Join us this season as we serve families across our community."))
    if con.execute("SELECT COUNT(*) FROM devotionals").fetchone()[0] == 0:
        con.execute("INSERT INTO devotionals(date,verse,reference,message,prayer_topics) VALUES(?,?,?,?,?)",
                    (datetime.now().strftime("%Y-%m-%d"), "The Lord is my shepherd; I shall not want.",
                     "Psalm 23:1", "In seasons of uncertainty, God's care surrounds us. Pause today and receive his guidance, provision and peace.",
                     "Families; Our church leaders; Community needs"))
    con.commit()
    con.close()


def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 150000).hex()
    return f"pbkdf2_sha256$150000${salt}${digest}"


def verify_password(password, encoded):
    try:
        algo, rounds, salt, digest = encoded.split("$")
        hash_name = algo.removeprefix("pbkdf2_")
        candidate = hashlib.pbkdf2_hmac(hash_name, password.encode(), salt.encode(), int(rounds)).hex()
        return secrets.compare_digest(candidate, digest)
    except (ValueError, AttributeError):
        return False


def row_dict(row):
    return dict(row) if row else None


class Handler(BaseHTTPRequestHandler):
    server_version = "GraceHaven/1.0"

    def log_message(self, format, *args):
        print("%s - - [%s] %s" % (self.address_string(), self.log_date_time_string(), format % args))

    def send_json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode())
        except json.JSONDecodeError:
            return {}

    def cookies(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        return cookie

    def current_user(self):
        token = self.cookies().get("session")
        if not token:
            return None
        con = db()
        row = con.execute("""
            SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE s.token=? AND s.expires_at > ?
        """, (token.value, datetime.utcnow().isoformat())).fetchone()
        con.close()
        return row_dict(row)

    def require_auth(self, role=None):
        user = self.current_user()
        if not user:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
            return None
        if role and user["role"] != role:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Permission denied"})
            return None
        return user

    def set_session(self, user_id, remember=False):
        token = secrets.token_urlsafe(32)
        expires = datetime.utcnow() + (timedelta(days=30) if remember else timedelta(hours=12))
        con = db()
        con.execute("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)",
                    (token, user_id, expires.isoformat()))
        con.commit()
        con.close()
        return token

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/"):
            self.api_get(path)
            return
        if path in ("/", "/index.html"):
            path = "/index.html"
        clean = os.path.normpath(path.lstrip("/"))
        file_path = os.path.join(BASE_DIR, clean)
        if not str(Path(file_path).resolve()).startswith(BASE_DIR) or not os.path.isfile(file_path):
            self.send_error(404)
            return
        mime = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
        with open(file_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def api_get(self, path):
        con = db()
        if path == "/api/public":
            programs = [row_dict(r) for r in con.execute("SELECT * FROM programs ORDER BY date LIMIT 8")]
            announcements = [row_dict(r) for r in con.execute("SELECT * FROM announcements ORDER BY id DESC")]
            devotional = row_dict(con.execute("SELECT * FROM devotionals ORDER BY date DESC LIMIT 1").fetchone())
            con.close()
            self.send_json(200, {"programs": programs, "announcements": announcements, "devotional": devotional})
            return
        if path == "/api/me":
            con.close()
            user = self.current_user()
            self.send_json(200, {"user": user})
            return
        if path == "/api/fellowship":
            user = self.require_auth()
            if not user:
                con.close()
                return
            devotional = row_dict(con.execute("SELECT * FROM devotionals ORDER BY date DESC LIMIT 1").fetchone())
            requests = [row_dict(r) for r in con.execute("SELECT id,name,request,status,created_at FROM prayer_requests ORDER BY id DESC LIMIT 20")]
            testimonials = [row_dict(r) for r in con.execute("SELECT id,name,message,created_at FROM testimonials ORDER BY id DESC LIMIT 20")]
            announcements = [row_dict(r) for r in con.execute("SELECT * FROM announcements ORDER BY id DESC")]
            con.close()
            self.send_json(200, {"devotional": devotional, "requests": requests, "testimonials": testimonials, "announcements": announcements})
            return
        if path == "/api/admin/stats":
            user = self.require_auth("admin")
            if not user:
                con.close()
                return
            stats = {
                "members": con.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "programs": con.execute("SELECT COUNT(*) FROM programs").fetchone()[0],
                "requests": con.execute("SELECT COUNT(*) FROM prayer_requests WHERE status='pending'").fetchone()[0],
                "messages": con.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            }
            members = [row_dict(r) for r in con.execute("SELECT id,name,email,username,role,created_at FROM users ORDER BY id DESC")]
            programs = [row_dict(r) for r in con.execute("SELECT * FROM programs ORDER BY date")]
            announcements = [row_dict(r) for r in con.execute("SELECT * FROM announcements ORDER BY id DESC")]
            requests = [row_dict(r) for r in con.execute("SELECT * FROM prayer_requests ORDER BY id DESC")]
            messages = [row_dict(r) for r in con.execute("SELECT * FROM messages ORDER BY id DESC")]
            con.close()
            self.send_json(200, {"stats": stats, "members": members, "programs": programs, "announcements": announcements, "requests": requests, "messages": messages})
            return
        con.close()
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        data = self.body()
        con = db()
        if path == "/api/register":
            name, email, username, password = (str(data.get(k, "")).strip() for k in ("name", "email", "username", "password"))
            if not name or not email or not username or len(password) < 8:
                con.close(); self.send_json(400, {"error": "Complete every field; password must be at least 8 characters."}); return
            try:
                cur = con.execute("INSERT INTO users(name,email,username,password_hash,role) VALUES(?,?,?,?,?)",
                                  (name, email.lower(), username.lower(), hash_password(password), "member"))
                con.commit()
                user_id = cur.lastrowid
            except sqlite3.IntegrityError:
                con.close(); self.send_json(409, {"error": "Email or username is already in use."}); return
            con.close()
            token = self.set_session(user_id)
            payload = b'{"ok":true,"role":"member"}'
            self.send_response(200)
            self.send_header("Set-Cookie", f"session={token}; HttpOnly; Path=/; SameSite=Lax")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if path == "/api/login":
            login = str(data.get("login", "")).strip().lower()
            password = str(data.get("password", ""))
            row = con.execute("SELECT * FROM users WHERE email=? OR username=?", (login, login)).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                con.close(); self.send_json(401, {"error": "Invalid login details."}); return
            con.close()
            token = self.set_session(row["id"], bool(data.get("remember")))
            payload = json.dumps({"ok": True, "role": row["role"]}).encode()
            self.send_response(200)
            self.send_header("Set-Cookie", f"session={token}; HttpOnly; Path=/; SameSite=Lax")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if path == "/api/logout":
            token = self.cookies().get("session")
            if token:
                con.execute("DELETE FROM sessions WHERE token=?", (token.value,))
                con.commit()
            con.close()
            self.send_response(200)
            self.send_header("Set-Cookie", "session=; HttpOnly; Path=/; Max-Age=0")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        if path == "/api/contact":
            if not all(str(data.get(k, "")).strip() for k in ("name", "email", "subject", "message")):
                con.close(); self.send_json(400, {"error": "Please complete all fields."}); return
            con.execute("INSERT INTO messages(name,email,subject,message) VALUES(?,?,?,?)",
                        (data["name"], data["email"], data["subject"], data["message"]))
            con.commit(); con.close()
            self.send_json(200, {"ok": True, "message": "Thank you. Your message has been received."})
            return
        if path == "/api/prayer":
            user = self.require_auth()
            if not user:
                con.close(); return
            request = str(data.get("request", "")).strip()
            if not request:
                con.close(); self.send_json(400, {"error": "Please enter a prayer request."}); return
            con.execute("INSERT INTO prayer_requests(user_id,name,request) VALUES(?,?,?)",
                        (user["id"], user["name"], request))
            con.commit(); con.close()
            self.send_json(200, {"ok": True})
            return
        if path == "/api/testimonial":
            user = self.require_auth()
            if not user:
                con.close(); return
            message = str(data.get("message", "")).strip()
            if not message:
                con.close(); self.send_json(400, {"error": "Please enter a message."}); return
            con.execute("INSERT INTO testimonials(user_id,name,message) VALUES(?,?,?)",
                        (user["id"], user["name"], message))
            con.commit(); con.close()
            self.send_json(200, {"ok": True})
            return
        if path == "/api/admin/program":
            user = self.require_auth("admin")
            if not user:
                con.close(); return
            con.execute("INSERT INTO programs(title,date,time,location,description,image,category) VALUES(?,?,?,?,?,?,?)",
                        (data.get("title"), data.get("date"), data.get("time"), data.get("location"),
                         data.get("description"), data.get("image", ""), data.get("category", "")))
            con.commit(); con.close()
            self.send_json(200, {"ok": True})
            return
        if path == "/api/admin/announcement":
            user = self.require_auth("admin")
            if not user:
                con.close(); return
            con.execute("INSERT INTO announcements(title,body) VALUES(?,?)", (data.get("title"), data.get("body")))
            con.commit(); con.close(); self.send_json(200, {"ok": True})
            return
        if path == "/api/admin/devotional":
            user = self.require_auth("admin")
            if not user:
                con.close(); return
            con.execute("INSERT INTO devotionals(date,verse,reference,message,prayer_topics) VALUES(?,?,?,?,?)",
                        (data.get("date"), data.get("verse"), data.get("reference"), data.get("message"), data.get("prayer_topics")))
            con.commit(); con.close(); self.send_json(200, {"ok": True})
            return
        con.close()
        self.send_json(404, {"error": "Not found"})

    def do_PUT(self):
        path = urllib.parse.urlparse(self.path).path
        data = self.body()
        con = db()
        if path.startswith("/api/admin/program/"):
            if not self.require_auth("admin"):
                con.close(); return
            program_id = path.rsplit("/", 1)[1]
            con.execute("""UPDATE programs SET title=?,date=?,time=?,location=?,description=?,image=?,category=? WHERE id=?""",
                        (data.get("title"), data.get("date"), data.get("time"), data.get("location"), data.get("description"),
                         data.get("image", ""), data.get("category", ""), program_id))
            con.commit(); con.close(); self.send_json(200, {"ok": True})
            return
        if path.startswith("/api/admin/request/"):
            if not self.require_auth("admin"):
                con.close(); return
            con.execute("UPDATE prayer_requests SET status=? WHERE id=?", (data.get("status"), path.rsplit("/", 1)[1]))
            con.commit(); con.close(); self.send_json(200, {"ok": True})
            return
        con.close(); self.send_json(404, {"error": "Not found"})

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        con = db()
        if path.startswith("/api/admin/program/"):
            if not self.require_auth("admin"):
                con.close(); return
            con.execute("DELETE FROM programs WHERE id=?", (path.rsplit("/", 1)[1],))
            con.commit(); con.close(); self.send_json(200, {"ok": True})
            return
        con.close(); self.send_json(404, {"error": "Not found"})


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", "8080"))
    print(f"Grace Haven Church website running at http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
