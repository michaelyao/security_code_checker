"""Security code checker: fetches forwarded Seeking Alpha security-code emails via gog.

Users authenticate with a per-forwarder token (managed in the admin console) and only
see codes forwarded from the email address that token belongs to.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import string
import subprocess
import time
from datetime import datetime, timezone
from email.utils import parseaddr
from functools import wraps

from flask import Flask, g, jsonify, request, send_from_directory, session
from flask.sessions import SecureCookieSessionInterface
from werkzeug.middleware.proxy_fix import ProxyFix

def _parse_admin_users(raw: str) -> dict[str, str]:
    users = {}
    for entry in filter(None, raw.strip().strip("'\"").split(",")):
        name, _, h = entry.partition(":")
        if name and h:
            users[name] = h
    return users


ADMIN_USERS = _parse_admin_users(os.environ.get("ADMIN_USERS", ""))
if not ADMIN_USERS:
    raise SystemExit("ADMIN_USERS is empty; create a user with: ./manage_users.sh set <username>")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_password(stored: str, pw: str) -> bool:
    try:
        algo, iters, salt, digest = stored.split(".")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), _b64d(salt), int(iters))
        return hmac.compare_digest(dk, _b64d(digest))
    except (ValueError, TypeError):
        return False


# Precomputed hash with the same cost, so unknown usernames take as long as known ones.
_DUMMY_HASH = "pbkdf2_sha256.600000.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _admin_fingerprint(username: str) -> str:
    """Changes whenever the user's password hash changes (or the user is removed)."""
    h = ADMIN_USERS.get(username, "")
    return hmac.new(SECRET, f"admin:{username}:{h}".encode(), hashlib.sha256).hexdigest()[:32]

GMAIL_ACCOUNT = os.environ.get("GMAIL_ACCOUNT", "")
if not GMAIL_ACCOUNT:
    raise SystemExit("GMAIL_ACCOUNT environment variable is required")
LOOKBACK_MINUTES = int(os.environ.get("LOOKBACK_MINUTES", "10"))
# false: any valid token sees every forwarded Seeking Alpha code (any forwarder).
# true:  a token only sees codes forwarded from the emails assigned to it in /admin.
RESTRICT_TO_ASSIGNED_EMAILS = os.environ.get("RESTRICT_TO_ASSIGNED_EMAILS", "false").lower() == "true"
COOKIE_DAYS = int(os.environ.get("COOKIE_DAYS", "30"))
# "auto": mark cookies Secure only when the request arrived over HTTPS (directly or via the
# reverse proxy's X-Forwarded-Proto), so both https://<domain> and http://<lan-ip> work.
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "auto").lower()
# Number of reverse proxies in front of the app whose X-Forwarded-* headers to trust.
TRUSTED_PROXIES = int(os.environ.get("TRUSTED_PROXIES", "1"))


def cookie_secure() -> bool:
    if COOKIE_SECURE == "auto":
        return request.is_secure
    return COOKIE_SECURE == "true"


class _SessionInterface(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        return cookie_secure()
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "app.db")
COOKIE_NAME = "scc_auth"
TOKEN_ALPHABET = string.ascii_uppercase + string.digits
TOKEN_LEN = 12
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _load_secret() -> bytes:
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"].encode()
    path = os.path.join(DATA_DIR, "secret_key")
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        key = secrets.token_hex(32).encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key
    # (race between workers on first start: the loser re-reads below)


os.makedirs(DATA_DIR, exist_ok=True)
try:
    SECRET = _load_secret()
except FileExistsError:
    SECRET = _load_secret()

app = Flask(__name__, static_folder="static")
app.session_interface = _SessionInterface()
if TRUSTED_PROXIES > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXIES, x_proto=TRUSTED_PROXIES,
                            x_host=TRUSTED_PROXIES, x_prefix=TRUSTED_PROXIES)
app.secret_key = SECRET
app.config.update(
    SESSION_COOKIE_NAME="scc_admin",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=12 * 3600,
)


# ---------------------------------------------------------------- database
# tokens:      access tokens users type in (one token can cover many forwarder emails)
# forwarders:  forwarder email addresses, each assigned exactly one token
def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL UNIQUE,
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )""")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(forwarders)")]
    if "token" in cols:
        # Migrate v1 schema (token stored on each forwarder) to separate tokens.
        with conn:
            conn.execute("ALTER TABLE forwarders RENAME TO forwarders_v1")
            conn.execute("""INSERT OR IGNORE INTO tokens (token, label, created_at)
                            SELECT token, email, created_at FROM forwarders_v1""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS forwarders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            token_id INTEGER NOT NULL REFERENCES tokens(id),
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )""")
    if "token" in cols:
        with conn:
            conn.execute("""INSERT INTO forwarders (email, token_id, note, created_at)
                            SELECT f.email, t.id, f.note, f.created_at
                            FROM forwarders_v1 f JOIN tokens t ON t.token = f.token""")
            conn.execute("DROP TABLE forwarders_v1")
    conn.execute("CREATE INDEX IF NOT EXISTS forwarders_token_id ON forwarders(token_id)")
    conn.commit()
    conn.close()


init_db()


def new_token() -> str:
    return "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(TOKEN_LEN))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_token(conn: sqlite3.Connection, label: str) -> int:
    for _ in range(5):  # retry on the (astronomically unlikely) token collision
        try:
            return conn.execute("INSERT INTO tokens (token, label, created_at) VALUES (?, ?, ?)",
                                (new_token(), label, now_iso())).lastrowid
        except sqlite3.IntegrityError:
            continue
    raise RuntimeError("Could not generate a unique token")


def emails_for_token(conn: sqlite3.Connection, token_id: int) -> list[str]:
    return [r["email"] for r in conn.execute(
        "SELECT email FROM forwarders WHERE token_id = ? ORDER BY email", (token_id,))]


# ---------------------------------------------------------------- user cookie
# Cookie = "<token id>.<expires>.<mac>"; the MAC covers the token's current value,
# so regenerating or deleting a token immediately invalidates browsers that used it.
def _mac(tid: int, expires: int, token: str) -> str:
    return hmac.new(SECRET, f"user:{tid}:{expires}:{token}".encode(), hashlib.sha256).hexdigest()


def current_token() -> sqlite3.Row | None:
    parts = (request.cookies.get(COOKIE_NAME) or "").split(".")
    if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    tid, exp = int(parts[0]), int(parts[1])
    if exp < time.time():
        return None
    row = db().execute("SELECT * FROM tokens WHERE id = ?", (tid,)).fetchone()
    if not row or not hmac.compare_digest(parts[2], _mac(tid, exp, row["token"])):
        return None
    return row


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/favicon.ico")
def favicon():
    return send_from_directory("static", "favicon.ico", max_age=86400)


@app.get("/apple-touch-icon.png")
def apple_touch_icon():
    return send_from_directory("static", "apple-touch-icon.png", max_age=86400)


@app.post("/api/login")
def login():
    token = (request.get_json(silent=True) or {}).get("token", "")
    token = token.strip().upper() if isinstance(token, str) else ""
    row = db().execute("SELECT * FROM tokens WHERE token = ?", (token,)).fetchone() if token else None
    if not row:
        time.sleep(1)  # slow down guessing
        return jsonify(error="Invalid token"), 401
    max_age = COOKIE_DAYS * 86400
    exp = int(time.time()) + max_age
    resp = jsonify(ok=True)
    resp.set_cookie(COOKIE_NAME, f"{row['id']}.{exp}.{_mac(row['id'], exp, row['token'])}",
                    max_age=max_age, httponly=True, samesite="Strict", secure=cookie_secure())
    return resp


# ---------------------------------------------------------------- gmail via gog
CODE_PATTERNS = [
    re.compile(r"(?:security|verification|one[- ]time|access|login|sign[- ]in)?\s*code\D{0,60}?\b(\d{4,8})\b", re.I),
    re.compile(r"\b(\d{6})\b"),
]


def extract_code(text: str) -> str | None:
    for pat in CODE_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(1)
    return None


_FWD_SUBJECT = re.compile(r"^\s*(fwd?|fw)\s*:", re.I)
_EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _header(msg: dict, name: str) -> str:
    for k, v in (msg.get("headers") or {}).items():
        if k.lower() == name.lower():
            return v or ""
    return ""


def forwarder_of(msg: dict) -> str | None:
    """Return the forwarder's address if msg is a forwarded Seeking Alpha email, else None.

    Two shapes are recognised:
    - manual forward: subject "Fwd:/FW:" (or a "Forwarded message" block) that mentions
      Seeking Alpha; the forwarder is the From address.
    - Gmail auto-forward: original Seeking Alpha sender and subject are kept, and Gmail adds
      an X-Forwarded-For header naming the forwarding account. Only accepted when the email
      looks like a security/verification code, so forwarded newsletters are ignored.
    """
    subject = msg.get("subject", "") or ""
    body = msg.get("body", "") or ""
    blob = (subject + "\n" + body).lower()
    mentions_sa = "seekingalpha" in blob or "seeking alpha" in blob
    sender = parseaddr(msg.get("from", "") or "")[1].lower()

    if (_FWD_SUBJECT.match(subject) or "forwarded message" in body.lower()) and mentions_sa:
        return sender or None

    xff = _header(msg, "X-Forwarded-For")
    if xff and (sender.endswith("seekingalpha.com") or mentions_sa) and CODE_PATTERNS[0].search(subject + "\n" + body):
        m = _EMAIL_IN_TEXT.search(xff)  # "forwarder@x.com you@gmail.com" -> first address
        return m.group(0).lower() if m else None
    return None


def fetch_messages(forwarder_emails: list[str] | None) -> list[dict]:
    """forwarder_emails=None means any forwarder; a list restricts to those forwarders."""
    if forwarder_emails is not None and not forwarder_emails:
        return []
    allowed = {e.lower() for e in forwarder_emails} if forwarder_emails is not None else None
    since = int(time.time()) - LOOKBACK_MINUTES * 60
    # Gmail's newer_than has no minute unit; after:<epoch seconds> does. Forwarder filtering is
    # done below (auto-forwarded mail keeps Seeking Alpha as From, so from: can't be used).
    query = f'after:{since} ("seeking alpha" OR seekingalpha OR from:seekingalpha.com)'
    cmd = [
        "gog", "--readonly", "--no-input", "--account", GMAIL_ACCOUNT,
        "gmail", "messages", "search", query,
        "--include-body", "--headers", "X-Forwarded-For",
        "--max", "50", "--json", "--timezone", "UTC",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gog exited with {proc.returncode}")
    data = json.loads(proc.stdout or "{}")
    msgs = data.get("messages", []) if isinstance(data, dict) else data

    results = []
    for m in msgs or []:
        fwd = forwarder_of(m)
        if not fwd or (allowed is not None and fwd not in allowed):
            continue
        received = m.get("internalDateIso") or m.get("date") or ""
        try:
            ts = datetime.fromisoformat(received.replace("Z", "+00:00"))
            if ts.timestamp() < since:  # Gmail's after: is coarse; enforce exactly
                continue
        except ValueError:
            ts = None
        results.append({
            "id": m.get("id"),
            "forwarder": fwd,
            "from": m.get("from", ""),
            "subject": m.get("subject", ""),
            "received": ts.astimezone(timezone.utc).isoformat() if ts else received,
            "code": extract_code(m.get("body", "") or "") or extract_code(m.get("subject", "") or ""),
        })
    results.sort(key=lambda r: r["received"], reverse=True)
    return results


@app.get("/api/codes")
def codes():
    tok = current_token()
    if not tok:
        return jsonify(error="auth required"), 401
    emails = emails_for_token(db(), tok["id"]) if RESTRICT_TO_ASSIGNED_EMAILS else None
    try:
        items = fetch_messages(emails)
    except subprocess.TimeoutExpired:
        return jsonify(error="gog timed out"), 504
    except Exception as e:  # surface gog errors to the (authenticated) user
        return jsonify(error=str(e)[:500]), 502
    return jsonify(forwarders=emails, lookbackMinutes=LOOKBACK_MINUTES,
                   fetchedAt=now_iso(), items=items)


# ---------------------------------------------------------------- admin console
def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        user = session.get("admin")
        if not user or user not in ADMIN_USERS or session.get("fp") != _admin_fingerprint(user):
            return jsonify(error="admin login required"), 401
        return fn(*a, **kw)
    return wrapper


@app.get("/admin")
def admin_page():
    return send_from_directory("static", "admin.html")


@app.post("/api/admin/login")
def admin_login():
    body = request.get_json(silent=True) or {}
    user, pw = str(body.get("username", "")), str(body.get("password", ""))
    ok = verify_password(ADMIN_USERS.get(user, _DUMMY_HASH), pw) and user in ADMIN_USERS
    if not ok:
        time.sleep(1)
        return jsonify(error="Invalid username or password"), 401
    session.clear()
    session.permanent = True
    session["admin"] = user
    session["fp"] = _admin_fingerprint(user)
    return jsonify(ok=True)


@app.post("/api/admin/logout")
def admin_logout():
    session.clear()
    return jsonify(ok=True)


def _token_json(conn, r) -> dict:
    return {"id": r["id"], "token": r["token"], "label": r["label"], "createdAt": r["created_at"],
            "emails": emails_for_token(conn, r["id"])}


def _forwarder_json(r) -> dict:
    return {"id": r["id"], "email": r["email"], "note": r["note"], "createdAt": r["created_at"],
            "tokenId": r["token_id"], "token": r["token"], "tokenLabel": r["label"]}


_FWD_SELECT = """SELECT f.*, t.token, t.label FROM forwarders f JOIN tokens t ON t.id = f.token_id"""


def _get_token_id(conn, raw) -> int | None:
    try:
        tid = int(raw)
    except (TypeError, ValueError):
        return None
    return tid if conn.execute("SELECT 1 FROM tokens WHERE id = ?", (tid,)).fetchone() else None


# ---- tokens
@app.get("/api/admin/tokens")
@admin_required
def list_tokens():
    conn = db()
    rows = conn.execute("SELECT * FROM tokens ORDER BY created_at DESC").fetchall()
    return jsonify(items=[_token_json(conn, r) for r in rows])


@app.post("/api/admin/tokens")
@admin_required
def add_token():
    label = str((request.get_json(silent=True) or {}).get("label", "")).strip()[:100]
    conn = db()
    tid = create_token(conn, label)
    conn.commit()
    return jsonify(_token_json(conn, conn.execute("SELECT * FROM tokens WHERE id = ?", (tid,)).fetchone())), 201


@app.patch("/api/admin/tokens/<int:tid>")
@admin_required
def rename_token(tid: int):
    label = str((request.get_json(silent=True) or {}).get("label", "")).strip()[:100]
    conn = db()
    conn.execute("UPDATE tokens SET label = ? WHERE id = ?", (label, tid))
    conn.commit()
    row = conn.execute("SELECT * FROM tokens WHERE id = ?", (tid,)).fetchone()
    return (jsonify(_token_json(conn, row)), 200) if row else (jsonify(error="Not found"), 404)


@app.post("/api/admin/tokens/<int:tid>/regenerate")
@admin_required
def regenerate_token(tid: int):
    conn = db()
    for _ in range(5):
        try:
            conn.execute("UPDATE tokens SET token = ? WHERE id = ?", (new_token(), tid))
            break
        except sqlite3.IntegrityError:
            continue
    conn.commit()
    row = conn.execute("SELECT * FROM tokens WHERE id = ?", (tid,)).fetchone()
    return (jsonify(_token_json(conn, row)), 200) if row else (jsonify(error="Not found"), 404)


@app.delete("/api/admin/tokens/<int:tid>")
@admin_required
def delete_token(tid: int):
    conn = db()
    emails = emails_for_token(conn, tid)
    if emails:
        return jsonify(error=f"Token is still assigned to {len(emails)} email(s): "
                             + ", ".join(emails) + ". Reassign or delete them first."), 409
    conn.execute("DELETE FROM tokens WHERE id = ?", (tid,))
    conn.commit()
    return jsonify(ok=True)


# ---- forwarder emails
@app.get("/api/admin/forwarders")
@admin_required
def list_forwarders():
    rows = db().execute(_FWD_SELECT + " ORDER BY f.created_at DESC").fetchall()
    return jsonify(items=[_forwarder_json(r) for r in rows])


@app.post("/api/admin/forwarders")
@admin_required
def add_forwarder():
    """Body: {email, note?, tokenId: <existing id> | "new", tokenLabel?}"""
    body = request.get_json(silent=True) or {}
    email = str(body.get("email", "")).strip().lower()
    note = str(body.get("note", "")).strip()[:200]
    if not EMAIL_RE.match(email):
        return jsonify(error="Invalid email address"), 400
    conn = db()
    if conn.execute("SELECT 1 FROM forwarders WHERE email = ?", (email,)).fetchone():
        return jsonify(error="That email is already registered"), 409
    if body.get("tokenId") == "new":
        label = str(body.get("tokenLabel", "")).strip()[:100] or email
        tid = create_token(conn, label)
    else:
        tid = _get_token_id(conn, body.get("tokenId"))
        if tid is None:
            return jsonify(error="Choose an existing token or generate a new one"), 400
    try:
        fid = conn.execute(
            "INSERT INTO forwarders (email, token_id, note, created_at) VALUES (?, ?, ?, ?)",
            (email, tid, note, now_iso())).lastrowid
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        return jsonify(error="That email is already registered"), 409
    return jsonify(_forwarder_json(conn.execute(_FWD_SELECT + " WHERE f.id = ?", (fid,)).fetchone())), 201


@app.patch("/api/admin/forwarders/<int:fid>")
@admin_required
def update_forwarder(fid: int):
    """Body: {tokenId: <existing id> | "new", tokenLabel?} to reassign the email's token."""
    body = request.get_json(silent=True) or {}
    conn = db()
    row = conn.execute("SELECT * FROM forwarders WHERE id = ?", (fid,)).fetchone()
    if not row:
        return jsonify(error="Not found"), 404
    if body.get("tokenId") == "new":
        tid = create_token(conn, str(body.get("tokenLabel", "")).strip()[:100] or row["email"])
    else:
        tid = _get_token_id(conn, body.get("tokenId"))
        if tid is None:
            return jsonify(error="Unknown token"), 400
    conn.execute("UPDATE forwarders SET token_id = ? WHERE id = ?", (tid, fid))
    conn.commit()
    return jsonify(_forwarder_json(conn.execute(_FWD_SELECT + " WHERE f.id = ?", (fid,)).fetchone()))


@app.delete("/api/admin/forwarders/<int:fid>")
@admin_required
def delete_forwarder(fid: int):
    conn = db()
    conn.execute("DELETE FROM forwarders WHERE id = ?", (fid,))
    conn.commit()
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
