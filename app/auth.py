"""Accounts & sessions: scrypt password hashes, HMAC-signed session cookies, simple login throttling. No external deps."""
import os, re, hmac, time, hashlib, secrets
from contextvars import ContextVar
from pathlib import Path

COOKIE = "impact_session"
SESSION_TTL = 7 * 24 * 3600
MIN_PASSWORD = 10
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,32}$")
ACTOR: ContextVar[str] = ContextVar("actor", default="system")   # who the audit log attributes a change to

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()}"

def verify_password(pw: str, stored: str | None) -> bool:
    if not stored:   # still do the work so response time doesn't reveal whether the user exists
        hashlib.scrypt(pw.encode(), salt=b"0" * 16, n=2**14, r=8, p=1); return False
    try: _, salt, h = stored.split("$")
    except ValueError: return False
    return hmac.compare_digest(hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex(), h)

def secret(data_dir: Path) -> bytes:
    """SESSION_SECRET env, else a random key persisted in the data dir (survives restarts when the dir is a persistent disk)."""
    if s := os.getenv("SESSION_SECRET"): return s.encode()
    f = data_dir / "session.key"
    if not f.exists():
        f.write_text(secrets.token_hex(32)); f.chmod(0o600)
    return f.read_text().strip().encode()

def _sig(key: bytes, user: str, exp: int, pw_hash: str) -> str:
    # binding the password hash means a password change invalidates every existing session of that user
    return hmac.new(key, f"{user}|{exp}|{pw_hash}".encode(), hashlib.sha256).hexdigest()

def make_token(key: bytes, user: str, pw_hash: str) -> str:
    exp = int(time.time()) + SESSION_TTL
    return f"{user}.{exp}.{_sig(key, user, exp, pw_hash)}"

def parse_token(token: str) -> tuple[str, int, str] | None:
    try: user, exp, sig = token.rsplit(".", 2); return user, int(exp), sig
    except (ValueError, AttributeError): return None

def token_valid(key: bytes, user: str, exp: int, sig: str, pw_hash: str) -> bool:
    return exp > time.time() and hmac.compare_digest(_sig(key, user, exp, pw_hash), sig)

_fails: dict[str, list[float]] = {}
def throttled(username: str, window=900, limit=10) -> bool:
    now = time.time(); _fails[username] = [t for t in _fails.get(username, []) if now - t < window]
    return len(_fails[username]) >= limit
def record_failure(username: str): _fails.setdefault(username, []).append(time.time())
def clear_failures(username: str): _fails.pop(username, None)
