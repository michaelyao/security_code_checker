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
from datetime import datetime, timedelta, timezone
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
    if "sources" not in [r[1] for r in conn.execute("PRAGMA table_info(tokens)")]:
        # Code sources a token sees on the main page (comma-separated SOURCES keys).
        conn.execute("ALTER TABLE tokens ADD COLUMN sources TEXT NOT NULL DEFAULT 'seekingalpha'")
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
    conn.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT NOT NULL UNIQUE,
            source TEXT NOT NULL,
            token_id INTEGER NOT NULL REFERENCES tokens(id),
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )""")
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


@app.get("/privacy")
def privacy_page():
    return send_from_directory(app.static_folder, "privacy.html")


@app.get("/terms")
def terms_page():
    return send_from_directory(app.static_folder, "terms.html")


@app.get("/docs")
def api_docs():
    return send_from_directory("static", "docs.html")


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
# Code sources. Each one says how to find its emails and whether mail sent straight from the
# service (not forwarded) counts.
SOURCES = {
    "seekingalpha": {
        "name": "Seeking Alpha",
        "domain": "seekingalpha.com",
        "keywords": ("seekingalpha", "seeking alpha"),
        "query": '("seeking alpha" OR seekingalpha OR from:seekingalpha.com)',
        "allow_direct": False,   # only forwarded emails
    },
    "pickalphas": {
        "name": "PickAlphas",
        "domain": "pickalphas.com",
        "keywords": ("pickalphas",),
        "query": "(pickalphas OR from:pickalphas.com)",
        "allow_direct": True,    # direct from noreply@pickalphas.com, or forwarded
    },
}
DEFAULT_SOURCE = "seekingalpha"

_CODE_WORD = r"(?:code|验证码|驗證碼|校验码|動態碼|动态码)"
CODE_KEYWORD = re.compile(_CODE_WORD, re.I)
CODE_PATTERNS = [
    re.compile(r"(?:security|verification|one[- ]time|access|login|sign[- ]in)?\s*" + _CODE_WORD
               + r"\D{0,60}?(?<![A-Za-z0-9])(\d{4,8})(?![A-Za-z0-9])", re.I),
    re.compile(r"(?<![A-Za-z0-9])(\d{6})(?![A-Za-z0-9])"),
]


def extract_code(text: str) -> str | None:
    for pat in CODE_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(1)
    return None


_FWD_SUBJECT = re.compile(r"^\s*(fwd?|fw|转发|轉寄)\s*[:：]", re.I)
_EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _header(msg: dict, name: str) -> str:
    for k, v in (msg.get("headers") or {}).items():
        if k.lower() == name.lower():
            return v or ""
    return ""


def match_source(msg: dict, src: dict) -> tuple[bool, str | None]:
    """Decide whether msg is a code email for src. Returns (matched, forwarder or None).

    Recognised shapes:
    - manual forward: subject "Fwd:/FW:" (or a "Forwarded message" block) mentioning the
      service; the forwarder is the From address.
    - Gmail auto-forward: the service's sender and subject are kept, and Gmail adds an
      X-Forwarded-For header naming the forwarding account.
    - direct (only if src["allow_direct"]): sent straight from the service's domain.
    Auto-forwarded and direct mail must look like a code email, so newsletters are ignored.
    """
    subject = msg.get("subject", "") or ""
    body = msg.get("body", "") or ""
    text = subject + "\n" + body
    mentions = any(k in text.lower() for k in src["keywords"])
    sender = parseaddr(msg.get("from", "") or "")[1].lower()
    from_service = sender.endswith("@" + src["domain"]) or sender.endswith("." + src["domain"])
    # The subject must name a code ("Security Code for…", "PickAlphas 验证码"), so newsletters
    # that merely contain the word "code" in their body are ignored.
    code_like = bool(CODE_KEYWORD.search(subject))

    if (_FWD_SUBJECT.match(subject) or "forwarded message" in body.lower()) and mentions and code_like and not from_service:
        return True, sender or None

    xff = _header(msg, "X-Forwarded-For")
    if xff and (from_service or mentions) and code_like:
        m = _EMAIL_IN_TEXT.search(xff)  # "forwarder@x.com you@gmail.com" -> first address
        return True, (m.group(0).lower() if m else None)

    if src["allow_direct"] and from_service and code_like:
        return True, None
    return False, None


def token_sources(tok) -> list[str]:
    """Source keys a token may see on the main page, in SOURCES order."""
    wanted = set((tok["sources"] or "").split(","))
    return [k for k in SOURCES if k in wanted] or [DEFAULT_SOURCE]


def fetch_codes(source_keys: list[str], forwarder_emails: list[str] | None = None) -> list[dict]:
    """Codes from any of source_keys, newest first, in one Gmail search.
    forwarder_emails=None means any forwarder; a list restricts forwarded mail to those
    forwarders (direct mail from the service is unaffected)."""
    allowed = {e.lower() for e in forwarder_emails} if forwarder_emails is not None else None
    since = int(time.time()) - LOOKBACK_MINUTES * 60
    # Gmail's newer_than has no minute unit; after:<epoch seconds> does. Forwarder filtering is
    # done below (auto-forwarded mail keeps the service as From, so from: can't be used).
    # Only mail that mentions a code, so newsletters can't crowd code emails out of --max.
    query = (f'after:{since} (' + " OR ".join(SOURCES[k]["query"] for k in source_keys) + ") "
             + "(code OR 验证码 OR 驗證碼 OR 校验码 OR 动态码 OR 動態碼)")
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
        for key in source_keys:
            src = SOURCES[key]
            ok, fwd = match_source(m, src)
            if ok:
                break
        if not ok:
            continue
        if allowed is not None and fwd is not None and fwd not in allowed:
            continue
        if allowed is not None and fwd is None and not src["allow_direct"]:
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
            "source": src["name"],
            "forwarder": fwd,
            "from": m.get("from", ""),
            "subject": m.get("subject", ""),
            "received": ts.astimezone(timezone.utc).isoformat() if ts else received,
            "code": extract_code(m.get("body", "") or "") or extract_code(m.get("subject", "") or ""),
        })
    results.sort(key=lambda r: r["received"], reverse=True)
    return results


def _codes_response(source_keys: list[str], emails: list[str] | None):
    try:
        items = fetch_codes(source_keys, emails)
    except subprocess.TimeoutExpired:
        return jsonify(error="gog timed out"), 504
    except Exception as e:  # surface gog errors to the (authenticated) user
        return jsonify(error=str(e)[:500]), 502
    names = [SOURCES[k]["name"] for k in source_keys]
    return jsonify(source=" + ".join(names), sources=names, forwarders=emails,
                   lookbackMinutes=LOOKBACK_MINUTES, fetchedAt=now_iso(), count=len(items),
                   latest=items[0] if items else None, items=items)


def bearer_token() -> str | None:
    """Token from an 'Authorization: Bearer <token>' header, uppercased; None if absent."""
    h = request.headers.get("Authorization", "")
    if h[:7].lower() != "bearer ":
        return None
    return h[7:].strip().upper()


def _unauthorized(msg: str = "auth required"):
    resp = jsonify(error=msg)
    resp.status_code = 401
    resp.headers["WWW-Authenticate"] = 'Bearer realm="sesames"'
    return resp


@app.get("/api/codes")
def codes():
    bt = bearer_token()
    if bt is not None:
        tok = db().execute("SELECT * FROM tokens WHERE token = ?", (bt,)).fetchone() if bt else None
        if not tok:
            time.sleep(1)
            return _unauthorized("invalid token")
    else:
        tok = current_token()
    if not tok:
        return _unauthorized()
    emails = emails_for_token(db(), tok["id"]) if RESTRICT_TO_ASSIGNED_EMAILS else None
    return _codes_response(token_sources(tok), emails)


# ---------------------------------------------------------------- MCP server (/mcp)
# Minimal stateless MCP server over Streamable HTTP: JSON-RPC POSTs, plain JSON responses.
# Auth: the same Bearer tokens; a token only sees the sources ticked under "Sees".
MCP_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MCP_WAIT_MAX = 75  # stays under gunicorn's 90 s timeout


def _mcp_tools(tok) -> list[dict]:
    keys = token_sources(tok)
    source_prop = {"type": "string", "enum": keys,
                   "description": "Code source. Omit to search all sources this token can see: "
                                  + ", ".join(f"{k} ({SOURCES[k]['name']})" for k in keys) + "."}
    return [
        {"name": "get_security_codes",
         "title": "Get recent security codes",
         "description": f"Check the Gmail inbox now and return login security codes received in the last "
                        f"{LOOKBACK_MINUTES} minutes, newest first, each with source, received time (UTC) "
                        f"and sender. 'latest' is the newest code or null.",
         "inputSchema": {"type": "object", "properties": {"source": source_prop}, "additionalProperties": False},
         "annotations": {"readOnlyHint": True, "openWorldHint": True}},
        {"name": "wait_for_security_code",
         "title": "Wait for a new security code",
         "description": "Call right after triggering a login. Polls Gmail every 5 seconds until a code "
                        "received after 'since' arrives, then returns it; returns code=null on timeout.",
         "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
             "source": source_prop,
             "since": {"type": "string", "description": "ISO 8601 time; only codes received at or after it count. "
                                                        "Default: 60 seconds before the call."},
             "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": MCP_WAIT_MAX, "default": 60}}},
         "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    ]


def _mcp_sources(tok, args) -> list[str]:
    keys = token_sources(tok)
    src = args.get("source")
    if src in (None, ""):
        return keys
    if src not in keys:
        raise ValueError(f"source must be one of: {', '.join(keys)}")
    return [src]


def _mcp_call(tok, name: str, args: dict) -> dict:
    keys = _mcp_sources(tok, args)
    emails = emails_for_token(db(), tok["id"]) if RESTRICT_TO_ASSIGNED_EMAILS else None
    if name == "get_security_codes":
        items = fetch_codes(keys, emails)
        return {"sources": [SOURCES[k]["name"] for k in keys], "fetchedAt": now_iso(), "count": len(items),
                "latest": items[0] if items else None, "items": items}
    if name == "wait_for_security_code":
        try:
            since = (datetime.fromisoformat(str(args["since"]).replace("Z", "+00:00")) if args.get("since")
                     else datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=60))
        except ValueError:
            raise ValueError("since must be an ISO 8601 time, e.g. 2026-12-30T07:00:00Z")
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        timeout = max(5, min(int(args.get("timeout_seconds") or 60), MCP_WAIT_MAX))
        deadline = time.monotonic() + timeout
        while True:
            fresh = [i for i in fetch_codes(keys, emails)
                     if i["code"] and datetime.fromisoformat(i["received"]) >= since]
            if fresh:
                return {"code": fresh[0]["code"], "found": True, "item": fresh[0], "since": since.isoformat()}
            if time.monotonic() + 5 > deadline:
                return {"code": None, "found": False, "item": None, "since": since.isoformat(),
                        "message": f"No new code within {timeout} seconds."}
            time.sleep(5)
    raise LookupError(f"Unknown tool: {name}")


def _mcp_handle(tok, msg):
    """Handle one JSON-RPC message; returns a response dict, or None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "Invalid Request"}}
    mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
    if "id" not in msg:
        return None  # notification (e.g. notifications/initialized)
    ok = lambda result: {"jsonrpc": "2.0", "id": mid, "result": result}
    if method == "initialize":
        want = params.get("protocolVersion")
        return ok({"protocolVersion": want if want in MCP_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSIONS[0],
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "sesames", "title": "Sesames security codes", "version": "1.0.0"},
                   "instructions": "Use get_security_codes to read recent login codes, or "
                                   "wait_for_security_code right after triggering a login."})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": _mcp_tools(tok)})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in ("get_security_codes", "wait_for_security_code"):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        try:
            data = _mcp_call(tok, name, args)
        except subprocess.TimeoutExpired:
            return ok({"content": [{"type": "text", "text": "Gmail check timed out."}], "isError": True})
        except Exception as e:  # input errors and gog errors are reported to the model
            return ok({"content": [{"type": "text", "text": str(e)[:500]}], "isError": True})
        return ok({"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                   "structuredContent": data, "isError": False})
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


@app.route("/mcp", methods=["GET", "POST", "DELETE"])
def mcp():
    # Block cross-site browser requests (DNS-rebinding guard required by the MCP spec).
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
        return jsonify(error="Origin not allowed"), 403
    if request.method != "POST":
        return jsonify(error="Use POST (stateless server, no SSE stream)"), 405
    bt = bearer_token()
    tok = db().execute("SELECT * FROM tokens WHERE token = ?", (bt,)).fetchone() if bt else None
    if not tok:
        if bt:
            time.sleep(1)
        return _unauthorized("invalid token" if bt else "Bearer token required")
    body = request.get_json(silent=True)
    if body is None:
        return jsonify(jsonrpc="2.0", id=None, error={"code": -32700, "message": "Parse error"}), 400
    if isinstance(body, list):
        out = [r for r in (_mcp_handle(tok, m) for m in body) if r is not None]
        return (jsonify(out), 200) if out else ("", 202)
    resp = _mcp_handle(tok, body)
    return (jsonify(resp), 200) if resp is not None else ("", 202)


# ---------------------------------------------------------------- sublinks (/p/<slug>)
# Each link pins one code source and one token. Its cookie is separate from the main page's.
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def _link(slug: str) -> sqlite3.Row | None:
    if not SLUG_RE.match(slug or ""):
        return None
    return db().execute("SELECT l.*, t.token FROM links l JOIN tokens t ON t.id = l.token_id "
                        "WHERE l.slug = ?", (slug,)).fetchone()


def _link_cookie_name(link) -> str:
    return f"scc_link_{link['id']}"


def _link_mac(link, expires: int) -> str:
    return hmac.new(SECRET, f"link:{link['id']}:{expires}:{link['token']}".encode(),
                    hashlib.sha256).hexdigest()


def _link_authed(link) -> bool:
    parts = (request.cookies.get(_link_cookie_name(link)) or "").split(".")
    if len(parts) != 2 or not parts[0].isdigit() or int(parts[0]) < time.time():
        return False
    return hmac.compare_digest(parts[1], _link_mac(link, int(parts[0])))


@app.get("/p/<slug>")
def link_page(slug: str):
    if not _link(slug):
        return "Not found", 404
    return send_from_directory("static", "index.html")


@app.get("/api/p/<slug>/info")
def link_info(slug: str):
    link = _link(slug)
    if not link:
        return jsonify(error="Not found"), 404
    return jsonify(source=SOURCES[link["source"]]["name"], label=link["label"],
                   lookbackMinutes=LOOKBACK_MINUTES)


@app.post("/api/p/<slug>/login")
def link_login(slug: str):
    link = _link(slug)
    if not link:
        return jsonify(error="Not found"), 404
    token = (request.get_json(silent=True) or {}).get("token", "")
    token = token.strip().upper() if isinstance(token, str) else ""
    if not token or not hmac.compare_digest(token.encode(), link["token"].encode()):
        time.sleep(1)
        return jsonify(error="Invalid token"), 401
    max_age = COOKIE_DAYS * 86400
    exp = int(time.time()) + max_age
    resp = jsonify(ok=True)
    resp.set_cookie(_link_cookie_name(link), f"{exp}.{_link_mac(link, exp)}", max_age=max_age,
                    httponly=True, samesite="Strict", secure=cookie_secure())
    return resp


@app.get("/api/p/<slug>/codes")
def link_codes(slug: str):
    link = _link(slug)
    if not link:
        return jsonify(error="Not found"), 404
    bt = bearer_token()
    if bt is not None:
        if not bt or not hmac.compare_digest(bt.encode(), link["token"].encode()):
            time.sleep(1)
            return _unauthorized("invalid token")
    elif not _link_authed(link):
        return _unauthorized()
    return _codes_response([link["source"]], None)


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
            "sources": token_sources(r), "emails": emails_for_token(conn, r["id"]),
            "links": [x["slug"] for x in conn.execute("SELECT slug FROM links WHERE token_id = ? ORDER BY slug", (r["id"],))]}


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
def update_token(tid: int):
    """Body: {"label": str} and/or {"sources": [source keys]} (main-page sources)."""
    data = request.get_json(silent=True) or {}
    conn = db()
    if "label" in data:
        conn.execute("UPDATE tokens SET label = ? WHERE id = ?", (str(data["label"]).strip()[:100], tid))
    if "sources" in data:
        keys = data["sources"] if isinstance(data["sources"], list) else []
        if not keys or any(k not in SOURCES for k in keys):
            return jsonify(error="Pick at least one valid source"), 400
        conn.execute("UPDATE tokens SET sources = ? WHERE id = ?", (",".join(k for k in SOURCES if k in keys), tid))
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
    links = [r["slug"] for r in conn.execute("SELECT slug FROM links WHERE token_id = ?", (tid,))]
    if links:
        return jsonify(error="Token is still used by link(s): " + ", ".join("/p/" + x for x in links)
                             + ". Change or delete them first."), 409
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


# ---- sublinks
def _link_json(r) -> dict:
    return {"id": r["id"], "slug": r["slug"], "path": "/p/" + r["slug"], "source": r["source"],
            "sourceName": SOURCES.get(r["source"], {}).get("name", r["source"]), "label": r["label"],
            "tokenId": r["token_id"], "token": r["token"], "createdAt": r["created_at"]}


_LINK_SELECT = "SELECT l.*, t.token FROM links l JOIN tokens t ON t.id = l.token_id"


@app.get("/api/admin/sources")
@admin_required
def list_sources():
    return jsonify(items=[{"key": k, "name": v["name"]} for k, v in SOURCES.items()])


@app.get("/api/admin/links")
@admin_required
def list_links():
    rows = db().execute(_LINK_SELECT + " ORDER BY l.created_at DESC").fetchall()
    return jsonify(items=[_link_json(r) for r in rows])


@app.post("/api/admin/links")
@admin_required
def add_link():
    """Body: {slug? (blank = random), source, tokenId: <id> | "new", label?}"""
    body = request.get_json(silent=True) or {}
    slug = str(body.get("slug", "")).strip().lower() or "".join(
        secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    source = str(body.get("source", ""))
    label = str(body.get("label", "")).strip()[:100]
    if not SLUG_RE.match(slug):
        return jsonify(error="Link name: lowercase letters, digits and '-' only (max 40)"), 400
    if source not in SOURCES:
        return jsonify(error="Unknown code source"), 400
    conn = db()
    if conn.execute("SELECT 1 FROM links WHERE slug = ?", (slug,)).fetchone():
        return jsonify(error="That link name is already used"), 409
    if body.get("tokenId") == "new":
        tid = create_token(conn, label or ("link /p/" + slug))
    else:
        tid = _get_token_id(conn, body.get("tokenId"))
        if tid is None:
            return jsonify(error="Choose an existing token or generate a new one"), 400
    lid = conn.execute("INSERT INTO links (slug, source, token_id, label, created_at) VALUES (?, ?, ?, ?, ?)",
                       (slug, source, tid, label, now_iso())).lastrowid
    conn.commit()
    return jsonify(_link_json(conn.execute(_LINK_SELECT + " WHERE l.id = ?", (lid,)).fetchone())), 201


@app.patch("/api/admin/links/<int:lid>")
@admin_required
def update_link(lid: int):
    """Body: {tokenId?: <id> | "new", source?, label?}"""
    body = request.get_json(silent=True) or {}
    conn = db()
    row = conn.execute("SELECT * FROM links WHERE id = ?", (lid,)).fetchone()
    if not row:
        return jsonify(error="Not found"), 404
    if "tokenId" in body:
        if body["tokenId"] == "new":
            tid = create_token(conn, row["label"] or ("link /p/" + row["slug"]))
        else:
            tid = _get_token_id(conn, body["tokenId"])
            if tid is None:
                return jsonify(error="Unknown token"), 400
        conn.execute("UPDATE links SET token_id = ? WHERE id = ?", (tid, lid))
    if "source" in body:
        if body["source"] not in SOURCES:
            return jsonify(error="Unknown code source"), 400
        conn.execute("UPDATE links SET source = ? WHERE id = ?", (body["source"], lid))
    if "label" in body:
        conn.execute("UPDATE links SET label = ? WHERE id = ?", (str(body["label"]).strip()[:100], lid))
    conn.commit()
    return jsonify(_link_json(conn.execute(_LINK_SELECT + " WHERE l.id = ?", (lid,)).fetchone()))


@app.delete("/api/admin/links/<int:lid>")
@admin_required
def delete_link(lid: int):
    conn = db()
    conn.execute("DELETE FROM links WHERE id = ?", (lid,))
    conn.commit()
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
