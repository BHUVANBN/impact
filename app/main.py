"""Impact evidence platform (lean core). Provenance-first: every value has a source; unknown stays NULL."""
from dotenv import load_dotenv
load_dotenv()  # reads .env from the folder you run uvicorn in; real environment variables take priority
import os, io, json, math, base64, hashlib, sqlite3, uuid, datetime as dt
from contextlib import contextmanager
from pathlib import Path
import numpy as np
from PIL import Image
from fastapi import Response, FastAPI, UploadFile, File, HTTPException, Request, BackgroundTasks
from . import cloud, ai, auth
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

app = FastAPI(title="Impact Evidence Platform")
SCHEMA = """
CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS media(id TEXT PRIMARY KEY,project_id TEXT NOT NULL,filename TEXT,path TEXT,sha256 TEXT,
 captured_at TEXT,captured_at_source TEXT DEFAULT 'UNKNOWN',lat REAL,lng REAL,location_source TEXT DEFAULT 'UNKNOWN',
 cloud_id TEXT UNIQUE,public_id TEXT,secure_url TEXT,resource_type TEXT DEFAULT 'image',fmt TEXT,version TEXT,tags TEXT DEFAULT '[]',phash TEXT,quality TEXT,colors TEXT,
 stage TEXT DEFAULT 'UNKNOWN',stage_source TEXT DEFAULT 'UNKNOWN',summary TEXT,embedding TEXT,status TEXT DEFAULT 'UPLOADED');
CREATE TABLE IF NOT EXISTS relations(a TEXT,b TEXT,type TEXT,score REAL,signals TEXT,UNIQUE(a,b,type));
CREATE TABLE IF NOT EXISTS pairs(id TEXT PRIMARY KEY,project_id TEXT,before_id TEXT,after_id TEXT,confidence REAL,
 status TEXT DEFAULT 'needs_review',UNIQUE(before_id,after_id));
CREATE TABLE IF NOT EXISTS derived(id TEXT PRIMARY KEY,media_id TEXT,public_id TEXT,version TEXT,purpose TEXT,url TEXT,ts TEXT);
CREATE TABLE IF NOT EXISTS audit(id TEXT PRIMARY KEY,ts TEXT,action TEXT,target TEXT,old TEXT,new TEXT,reason TEXT);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,pw TEXT NOT NULL,is_admin INTEGER DEFAULT 0,created TEXT);
"""

def data_dir(): return Path(os.getenv("DATA_DIR", "data"))
_ready = set()
@contextmanager
def db():
    """One connection per unit of work: commits on success, rolls back on error, always closes."""
    d = data_dir(); c = sqlite3.connect(d / "app.db", timeout=30) if d in _ready else None
    if c is None:
        (d / "uploads").mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(d / "app.db", timeout=30); c.executescript(SCHEMA)
        for t, col in (('media', 'analysis TEXT'), ('pairs', 'changes TEXT'), ('audit', 'actor TEXT')):
            try: c.execute(f'ALTER TABLE {t} ADD COLUMN {col}')
            except sqlite3.OperationalError: pass
        bootstrap_admin(c); c.commit()
        _ready.add(d)
    c.row_factory = sqlite3.Row
    try:
        with c: yield c
    finally: c.close()
def uid(): return uuid.uuid4().hex
def now(): return dt.datetime.now(dt.timezone.utc).isoformat()
def audit(c, action, target, old, new, reason=None):
    c.execute("INSERT INTO audit(id,ts,action,target,old,new,reason,actor) VALUES(?,?,?,?,?,?,?,?)",
              (uid(), now(), action, target, str(old), str(new), reason, auth.ACTOR.get()))

def bootstrap_admin(c):
    """The admin account comes from ADMIN_USERNAME / ADMIN_PASSWORD (env is authoritative: it is re-synced on start)."""
    name, pw = os.getenv("ADMIN_USERNAME", "admin").strip(), os.getenv("ADMIN_PASSWORD", "")
    if len(pw) < auth.MIN_PASSWORD or not auth.USERNAME_RE.match(name): return
    row = c.execute("SELECT pw FROM users WHERE username=?", (name,)).fetchone()
    if row and auth.verify_password(pw, row[0]):
        c.execute("UPDATE users SET is_admin=1 WHERE username=?", (name,)); return
    c.execute("INSERT INTO users(username,pw,is_admin,created) VALUES(?,?,1,?) ON CONFLICT(username) DO UPDATE SET pw=excluded.pw,is_admin=1",
              (name, auth.hash_password(pw), now()))

# ---------------- authentication ----------------
PUBLIC_API = {"/api/login", "/api/webhooks/cloudinary"}   # the webhook is authenticated by Cloudinary's HMAC signature instead

def session_user(request):
    t = auth.parse_token(request.cookies.get(auth.COOKIE, ""))
    if not t: return None
    with db() as c: u = c.execute("SELECT username,pw,is_admin FROM users WHERE username=?", (t[0],)).fetchone()
    return dict(u) if u and auth.token_valid(auth.secret(data_dir()), *t, u["pw"]) else None

@app.middleware("http")
async def require_login(request: Request, call_next):
    if not request.url.path.startswith("/api/") or request.url.path in PUBLIC_API: return await call_next(request)
    u = session_user(request)
    if not u: return JSONResponse({"detail": "login required"}, status_code=401)
    request.state.user = u; tok = auth.ACTOR.set(u["username"])
    try: return await call_next(request)
    finally: auth.ACTOR.reset(tok)

def need_admin(request):
    if not request.state.user["is_admin"]: raise HTTPException(403, "admin only")

class LoginIn(BaseModel): username: str; password: str
class NewUserIn(BaseModel): username: str; password: str; is_admin: bool = False
class PasswordIn(BaseModel): current: str; new: str

def _check_pw(pw):
    if len(pw) < auth.MIN_PASSWORD: raise HTTPException(400, f"password must be at least {auth.MIN_PASSWORD} characters")

@app.post("/api/login")
def login(body: LoginIn, request: Request, response: Response):
    name = body.username.strip()
    if auth.throttled(name): raise HTTPException(429, "too many failed attempts; try again in 15 minutes")
    with db() as c: u = c.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
    if not auth.verify_password(body.password, u["pw"] if u else None):
        auth.record_failure(name); raise HTTPException(401, "wrong username or password")
    auth.clear_failures(name)
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(auth.COOKIE, auth.make_token(auth.secret(data_dir()), name, u["pw"]), max_age=auth.SESSION_TTL,
                        httponly=True, samesite="lax", secure=secure, path="/")
    tok = auth.ACTOR.set(name)
    with db() as c: audit(c, "login", name, None, None)
    auth.ACTOR.reset(tok)
    return {"username": name, "is_admin": bool(u["is_admin"])}

@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie(auth.COOKIE, path="/"); return {"ok": True}

@app.get("/api/me")
def me(request: Request):
    u = request.state.user; return {"username": u["username"], "is_admin": bool(u["is_admin"])}

@app.post("/api/me/password")
def change_password(body: PasswordIn, request: Request):
    u = request.state.user
    if u["is_admin"] and u["username"] == os.getenv("ADMIN_USERNAME", "admin").strip() and os.getenv("ADMIN_PASSWORD"):
        raise HTTPException(400, "this admin's password is set by the ADMIN_PASSWORD environment variable; change it there")
    if not auth.verify_password(body.current, u["pw"]): raise HTTPException(401, "current password is wrong")
    _check_pw(body.new)
    with db() as c:
        c.execute("UPDATE users SET pw=? WHERE username=?", (auth.hash_password(body.new), u["username"])); audit(c, "password_change", u["username"], None, None)
    return {"ok": True, "note": "other sessions were signed out; sign in again"}

@app.get("/api/users")
def list_users(request: Request):
    need_admin(request)
    with db() as c: return [dict(r) for r in c.execute("SELECT username,is_admin,created FROM users ORDER BY username")]

@app.post("/api/users", status_code=201)
def create_user(body: NewUserIn, request: Request):
    need_admin(request)
    if not auth.USERNAME_RE.match(body.username): raise HTTPException(400, "username: 2-32 letters, digits, '.', '_' or '-'")
    _check_pw(body.password)
    try:
        with db() as c:
            c.execute("INSERT INTO users(username,pw,is_admin,created) VALUES(?,?,?,?)",
                      (body.username, auth.hash_password(body.password), int(body.is_admin), now()))
            audit(c, "user_create", body.username, None, "admin" if body.is_admin else "user")
    except sqlite3.IntegrityError: raise HTTPException(409, "username already exists")
    return {"username": body.username, "is_admin": body.is_admin}

@app.delete("/api/users/{username}")
def delete_user(username: str, request: Request):
    need_admin(request)
    if username == request.state.user["username"]: raise HTTPException(400, "you cannot delete your own account")
    with db() as c:
        if not c.execute("DELETE FROM users WHERE username=?", (username,)).rowcount: raise HTTPException(404)
        audit(c, "user_delete", username, None, None)
    return {"ok": True}

def _deg(v, ref):
    d, m, s = (float(x) for x in v); r = d + m / 60 + s / 3600
    return -r if ref in ("S", "W") else r

def read_exif(img):
    """Returns (captured_at|None, lat|None, lng|None). Never falls back to file/upload time."""
    ex = img.getexif(); when = lat = lng = None
    raw = ex.get_ifd(0x8769).get(36867) or ex.get(306)
    if raw:
        try: when = dt.datetime.strptime(str(raw), "%Y:%m:%d %H:%M:%S").isoformat()
        except ValueError: pass
    g = ex.get_ifd(0x8825)
    if 2 in g and 4 in g:
        try:
            lat, lng = _deg(g[2], g.get(1, "N")), _deg(g[4], g.get(3, "E"))
            if not (math.isfinite(lat) and math.isfinite(lng) and abs(lat) <= 90 and abs(lng) <= 180): lat = lng = None
        except (TypeError, ValueError, ZeroDivisionError): lat = lng = None
    return when, lat, lng

def embed(img):
    t = np.asarray(img.convert("RGB").resize((16, 16)), dtype=np.float32).ravel(); t = t - t.mean()
    n = np.linalg.norm(t); return (t / n if n else t)

def km(a, b, c, d):
    p = math.pi / 180; x = math.sin((c - a) * p / 2) ** 2 + math.cos(a * p) * math.cos(c * p) * math.sin((d - b) * p / 2) ** 2
    return 12742 * math.asin(math.sqrt(x))

def pscore(m, o):
    sim = float(np.dot(np.array(json.loads(m["embedding"])), np.array(json.loads(o["embedding"]))))
    sig = {"visual": (max(sim, 0), 0.6)}
    if None not in (m["lat"], m["lng"], o["lat"], o["lng"]):
        d = km(m["lat"], m["lng"], o["lat"], o["lng"]); sig["location"] = (1.0 if d < .1 else .7 if d < 1 else .2, .4)
    return sim, sig, sum(v * w for v, w in sig.values()) / sum(w for _, w in sig.values())

def discover(c, m):
    """Score peers using only signals that exist; infer missing location from a strong visual match (flagged, never EXIF)."""
    if not m["embedding"]: return
    for o in c.execute("SELECT * FROM media WHERE project_id=? AND id!=? AND embedding IS NOT NULL", (m["project_id"], m["id"])).fetchall():
        o = dict(o); sim, sig, score = pscore(m, o)
        a, b = sorted([m["id"], o["id"]])
        typ = "DUPLICATE" if sim > .98 else "POSSIBLE_SAME_SITE" if score >= .7 and len(sig) > 1 else None
        if typ:
            c.execute("INSERT OR REPLACE INTO relations VALUES(?,?,?,?,?)", (a, b, typ, score, json.dumps({k: v[0] for k, v in sig.items()})))
        if typ == "POSSIBLE_SAME_SITE" and m["captured_at"] and o["captured_at"] and m["captured_at"] != o["captured_at"]:
            bef, aft = sorted([m, o], key=lambda r: r["captured_at"])
            c.execute("INSERT OR IGNORE INTO pairs(id,project_id,before_id,after_id,confidence,status) VALUES(?,?,?,?,?,'needs_review')", (uid(), m["project_id"], bef["id"], aft["id"], score))
        if sim >= .85:
            for x, y in ((m, o), (o, m)):
                if x["lat"] is None and y["lat"] is not None and x["location_source"] == "UNKNOWN":
                    x["lat"], x["lng"], x["location_source"] = y["lat"], y["lng"], "RELATION_INFERRED"
                    c.execute("UPDATE media SET lat=?,lng=?,location_source='RELATION_INFERRED' WHERE id=?", (y["lat"], y["lng"], x["id"]))
                    audit(c, "location_inferred", x["id"], None, f"from {y['id']} sim={sim:.2f}")

class Named(BaseModel): name: str
class PhaseIn(BaseModel): phase: str; reason: str | None = None
MAX_UPLOAD = 25 * 1024 * 1024
class CaptureIn(BaseModel): captured_at: str; reason: str | None = None
class ReviewIn(BaseModel): status: str
class AskIn(BaseModel): question: str

@app.post("/api/projects", status_code=201)
def create_project(p: Named):
    pid = uid()
    with db() as c: c.execute("INSERT INTO projects VALUES(?,?)", (pid, p.name))
    return {"id": pid, "name": p.name}

@app.get("/api/projects")
def projects():
    with db() as c: return [dict(r) for r in c.execute("SELECT * FROM projects")]

def need_project(c, pid):
    if not c.execute("SELECT 1 FROM projects WHERE id=?", (pid,)).fetchone(): raise HTTPException(404, "project not found")

def ingest(c, pid, **v):
    mid = uid(); need_project(c, pid)
    cols = dict(id=mid, project_id=pid, captured_at_source="EXIF" if v.get("captured_at") else "UNKNOWN",
                location_source="EXIF" if v.get("lat") is not None else "UNKNOWN", status="ENRICHED" if v.get("embedding") else "EMBEDDING_FAILED", **v)
    c.execute(f"INSERT INTO media({','.join(cols)}) VALUES({','.join('?'*len(cols))})", list(cols.values()))
    discover(c, dict(c.execute("SELECT * FROM media WHERE id=?", (mid,)).fetchone())); audit(c, "ingest", mid, None, v.get("filename"))
    return mid

def vlm_source(m):
    """URL a VLM can read: a Cloudinary transformation, or a downscaled data: URI for local-only uploads."""
    if m.get("secure_url"): return cloud.vlm_url(m)
    im = Image.open(m["path"]).convert("RGB"); im.thumbnail((1024, 1024)); b = io.BytesIO(); im.save(b, "JPEG", quality=85)
    return "data:image/jpeg;base64," + base64.b64encode(b.getvalue()).decode()

def analyze_media(mid):
    """VLM pass (runs as a background task so uploads/webhooks return fast). Never overrides a USER-set stage."""
    if not ai.configured(): return
    with db() as c: r = c.execute("SELECT * FROM media WHERE id=?", (mid,)).fetchone()
    if not r: return
    try:
        a = ai.analyze(vlm_source(dict(r)))
        with db() as c:
            c.execute("UPDATE media SET summary=?,analysis=? WHERE id=?", (a.summary, a.model_dump_json(), mid))
            c.execute("UPDATE media SET stage=?,stage_source='AI_ESTIMATE' WHERE id=? AND stage_source='UNKNOWN'", (a.project_stage, mid))
    except Exception as e:
        with db() as c: c.execute("UPDATE media SET status='AI_FAILED' WHERE id=?", (mid,)); audit(c, "ai_failed", mid, None, str(e)[:200])

def ingest_cloudinary(pid, p):
    """Shared by the webhook and /uploads/complete. Idempotent on Cloudinary asset_id (also under concurrent delivery)."""
    cid = p.get("asset_id") or p.get("public_id")
    def existing():
        with db() as c: return c.execute("SELECT id FROM media WHERE cloud_id=?", (cid,)).fetchone()
    if ex := existing(): return ex["id"], False
    md = p.get("image_metadata") or {}; when = None
    try: when = dt.datetime.strptime(str(md.get("DateTimeOriginal")), "%Y:%m:%d %H:%M:%S").isoformat()
    except ValueError: pass          # Cloudinary created_at is upload time - never used as capture time
    lat, lng = cloud.parse_gps(md.get("GPSLatitude"), md.get("GPSLatitudeRef")), cloud.parse_gps(md.get("GPSLongitude"), md.get("GPSLongitudeRef"))
    if lat is None or lng is None: lat = lng = None
    m = dict(secure_url=p["secure_url"], resource_type=p.get("resource_type", "image"), public_id=p["public_id"])
    emb = None
    try: emb = json.dumps(embed(Image.open(io.BytesIO(cloud.fetch_bytes(cloud.embed_url(m))))).tolist())
    except Exception: pass
    tags = p.get("tags") or []
    try:
        with db() as c:
            mid = ingest(c, pid, filename=p.get("original_filename") or p["public_id"], cloud_id=cid, public_id=p["public_id"], secure_url=p["secure_url"],
                         resource_type=m["resource_type"], fmt=p.get("format"), version=str(p.get("version", "")), tags=json.dumps(tags), phash=p.get("phash"),
                         quality=json.dumps(p.get("quality_analysis")), colors=json.dumps(p.get("colors")), captured_at=when, lat=lat, lng=lng,
                         summary=f"Cloudinary {m['resource_type']}; tags: {', '.join(tags) or 'none'}", embedding=emb)
    except sqlite3.IntegrityError:   # webhook and browser /complete raced: the other one won
        if ex := existing(): return ex["id"], False
        raise
    return mid, True

@app.post("/api/projects/{pid}/uploads/sign")
def sign(pid: str):
    with db() as c: need_project(c, pid)
    return cloud.sign_upload(pid) if cloud.configured() else {"configured": False}

@app.post("/api/projects/{pid}/uploads/complete", status_code=201)
def complete(pid: str, p: dict, bg: BackgroundTasks):   # browser reports Cloudinary's upload response (webhook fallback for localhost dev)
    if not p.get("secure_url") or not p.get("public_id"): raise HTTPException(400, "not a Cloudinary upload response")
    if not cloud.configured() or f"res.cloudinary.com/{cloud.cfg('CLOUD_NAME')}/" not in p["secure_url"]:
        raise HTTPException(400, "asset is not from the configured Cloudinary account")
    mid, new = ingest_cloudinary(pid, p)
    if new: bg.add_task(analyze_media, mid)
    return {"id": mid, "created": new}

@app.post("/api/webhooks/cloudinary")
async def webhook(request: Request, bg: BackgroundTasks):
    body = await request.body()
    if not cloud.configured(): raise HTTPException(503, "Cloudinary not configured")
    if not cloud.verify_webhook(body, request.headers.get("x-cld-timestamp", ""), request.headers.get("x-cld-signature", "")):
        raise HTTPException(401, "invalid signature")
    p = json.loads(body)
    if p.get("notification_type") != "upload": return {"accepted": True, "skipped": True}
    pid = cloud.project_of(p)
    with db() as c:
        if not pid or not c.execute("SELECT 1 FROM projects WHERE id=?", (pid,)).fetchone(): return {"accepted": False, "reason": "unknown project"}
    mid, new = ingest_cloudinary(pid, p)
    if new: bg.add_task(analyze_media, mid)
    return {"accepted": True, "media_id": mid, "created": new}

@app.post("/api/projects/{pid}/media", status_code=201)
async def upload(pid: str, bg: BackgroundTasks, file: UploadFile = File(...)):
    """Local fallback when Cloudinary is not configured. Exact re-uploads (same SHA-256) are not duplicated."""
    with db() as c: need_project(c, pid)
    raw = await file.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD: raise HTTPException(413, "file too large (max 25 MB)")
    try: img = Image.open(io.BytesIO(raw)); img.load()
    except Exception: raise HTTPException(400, "not a valid image")
    sha = hashlib.sha256(raw).hexdigest()
    with db() as c:
        if ex := c.execute("SELECT id,captured_at,captured_at_source FROM media WHERE project_id=? AND sha256=?", (pid, sha)).fetchone():
            return {**dict(ex), "created": False}
    when, lat, lng = read_exif(img); fmt = (img.format or "jpeg").lower()
    path = data_dir() / "uploads" / f"{uid()}.{fmt}"; path.write_bytes(raw)
    try:
        with db() as c:
            mid = ingest(c, pid, filename=file.filename, path=str(path), sha256=sha, fmt=fmt, captured_at=when, lat=lat, lng=lng,
                         summary=f"{img.width}x{img.height} local image (no Cloudinary)", embedding=json.dumps(embed(img).tolist()))
    except Exception:
        path.unlink(missing_ok=True); raise
    bg.add_task(analyze_media, mid)
    return {"id": mid, "captured_at": when, "captured_at_source": "EXIF" if when else "UNKNOWN", "created": True}

MEDIA_COLS = "id,filename,captured_at,captured_at_source,lat,lng,location_source,stage,stage_source,summary,status,public_id,secure_url,resource_type,fmt,version,tags,phash,analysis"
def out(r):
    d = dict(r); d["tags"] = json.loads(d["tags"] or "[]"); d["analysis"] = json.loads(d["analysis"]) if d.get("analysis") else None
    d["thumb_url"] = cloud.thumb(d) if d["secure_url"] else f"/api/media/{d['id']}/file"
    d["safe_thumb_url"] = cloud.thumb(d, blur=True) if d["secure_url"] else d["thumb_url"]
    return d

@app.get("/api/projects/{pid}/media")
def media(pid: str):
    with db() as c:
        need_project(c, pid); return [out(r) for r in c.execute(f"SELECT {MEDIA_COLS} FROM media WHERE project_id=?", (pid,))]

@app.get("/api/media/{mid}/file")
def media_file(mid: str):
    with db() as c: r = c.execute("SELECT path,fmt,secure_url FROM media WHERE id=?", (mid,)).fetchone()
    if not r: raise HTTPException(404)
    if not r["path"]:
        if r["secure_url"]: return Response(status_code=307, headers={"Location": r["secure_url"]})
        raise HTTPException(404, "no local file")
    if not Path(r["path"]).is_file(): raise HTTPException(404, "file missing on disk")
    return FileResponse(r["path"], media_type=f"image/{r['fmt'] or 'jpeg'}")

def norm_time(s):
    """Sortable, comparable ISO-8601: timezone-aware values are converted to UTC and stored naive."""
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo: t = t.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return t.isoformat()

@app.get("/api/projects/{pid}/timeline")
def timeline(pid: str):
    with db() as c:
        need_project(c, pid); rows = [out(r) for r in c.execute(f"SELECT {MEDIA_COLS} FROM media WHERE project_id=?", (pid,))]
    dated = sorted([r for r in rows if r["captured_at"]], key=lambda r: r["captured_at"])
    return {"dated": dated, "undated": [r for r in rows if not r["captured_at"]],
            "note": "Undated media are observed but not placed on the time axis."}

def pair_out(r):
    d = dict(r); d["changes"] = json.loads(d["changes"]) if d.get("changes") else None; return d

@app.get("/api/projects/{pid}/pairs")
def pairs(pid: str):
    with db() as c:
        need_project(c, pid); return [pair_out(r) for r in c.execute("SELECT * FROM pairs WHERE project_id=? ORDER BY confidence DESC", (pid,))]

@app.get("/api/projects/{pid}/relations")
def relations(pid: str):
    with db() as c:
        need_project(c, pid)
        return [dict(r) for r in c.execute("SELECT r.* FROM relations r JOIN media a ON a.id=r.a JOIN media b ON b.id=r.b "
                                           "WHERE a.project_id=? AND b.project_id=?", (pid, pid))]

@app.post("/api/pairs/{pair_id}/verify")
def verify_pair(pair_id: str):
    """AI checks same-site + visible changes. Advisory only: it never changes the human review status."""
    if not ai.configured(): raise HTTPException(503, "AI_API_KEY not set")
    with db() as c:
        p = c.execute("SELECT * FROM pairs WHERE id=?", (pair_id,)).fetchone()
        if not p: raise HTTPException(404)
        b, a = (dict(c.execute("SELECT * FROM media WHERE id=?", (x,)).fetchone()) for x in (p["before_id"], p["after_id"]))
    try: r = ai.compare(vlm_source(b), vlm_source(a))
    except Exception as e: raise HTTPException(502, f"AI comparison failed: {str(e)[:200]}")
    with db() as c:
        c.execute("UPDATE pairs SET changes=? WHERE id=?", (r.model_dump_json(), pair_id)); audit(c, "ai_compare", pair_id, None, r.summary)
    return r.model_dump()

def _cite_id(x): return x.strip().strip("[]").removeprefix("MEDIA:").strip()

def grounded(pid, task):
    """LLM answer restricted to project evidence; rejected if it cites anything outside that evidence."""
    t = timeline(pid); ms = t["dated"] + t["undated"]; ids = {m["id"] for m in ms}
    if not ms: return None
    ev = "\n".join(f"[MEDIA:{m['id']}] time={m['captured_at'] or 'UNKNOWN'}({m['captured_at_source']}) location={m['location_source']} "
                   f"stage={m['stage']}({m['stage_source']}) {m['summary']}" for m in ms)
    ev += "\n" + "\n".join(f"PAIR before={p['before_id']} after={p['after_id']} status={p['status']} changes={json.dumps(p['changes'])}" for p in pairs(pid))
    try: r = ai.answer(task, ev)
    except Exception: return None
    cites = list(dict.fromkeys(_cite_id(x) for x in r.citations))
    return (r.answer, cites) if cites and set(cites) <= ids else None

@app.post("/api/pairs/{pair_id}/review")
def review(pair_id: str, r: ReviewIn):
    if r.status not in ("verified", "rejected", "needs_review"): raise HTTPException(400, "bad status")
    with db() as c:
        old = c.execute("SELECT status FROM pairs WHERE id=?", (pair_id,)).fetchone()
        if not old: raise HTTPException(404)
        c.execute("UPDATE pairs SET status=? WHERE id=?", (r.status, pair_id)); audit(c, "pair_review", pair_id, old["status"], r.status)
    return {"ok": True}

@app.post("/api/media/{mid}/phase")
def set_phase(mid: str, p: PhaseIn):
    phase = p.phase.strip().upper()
    if phase not in ai.PHASES: raise HTTPException(400, f"phase must be one of {ai.PHASES}")
    with db() as c:
        old = c.execute("SELECT stage FROM media WHERE id=?", (mid,)).fetchone()
        if not old: raise HTTPException(404)
        c.execute("UPDATE media SET stage=?,stage_source='USER' WHERE id=?", (phase, mid)); audit(c, "phase", mid, old["stage"], phase, p.reason)
    return {"ok": True}

def rediscover(c, mid):
    """Drop unreviewed pairs/relations for this media and score it again (human-reviewed pairs are kept)."""
    c.execute("DELETE FROM pairs WHERE status='needs_review' AND (before_id=? OR after_id=?)", (mid, mid))
    c.execute("DELETE FROM relations WHERE a=? OR b=?", (mid, mid))
    discover(c, dict(c.execute("SELECT * FROM media WHERE id=?", (mid,)).fetchone()))

@app.post("/api/media/{mid}/capture")
def set_capture(mid: str, p: CaptureIn):
    try: when = norm_time(p.captured_at)
    except ValueError: raise HTTPException(400, "captured_at must be ISO-8601")
    with db() as c:
        old = c.execute("SELECT captured_at FROM media WHERE id=?", (mid,)).fetchone()
        if not old: raise HTTPException(404)
        c.execute("UPDATE media SET captured_at=?,captured_at_source='USER' WHERE id=?", (when, mid)); audit(c, "capture", mid, old["captured_at"], when, p.reason)
        rediscover(c, mid)   # a new date can create (or reorder) before/after pairs
    return {"ok": True, "captured_at": when}

@app.get("/api/projects/{pid}/search")
def search(pid: str, q: str):
    toks = [t for t in q.lower().split() if t]
    with db() as c:
        need_project(c, pid); rows = [out(r) for r in c.execute(f"SELECT {MEDIA_COLS} FROM media WHERE project_id=?", (pid,))]
    def s(r): h = f"{r['filename']} {r['stage']} {r['summary']} {' '.join(r['tags'])} {json.dumps(r['analysis'] or {})}".lower(); return sum(t in h for t in toks)
    return [r for r in sorted(rows, key=s, reverse=True) if s(r) > 0]

@app.post("/api/projects/{pid}/ask")
def ask(pid: str, a: AskIn):
    with db() as c: need_project(c, pid)
    if ai.configured():
        g = grounded(pid, a.question)
        if g: return {"answer": g[0], "citations": g[1], "source": "ai"}
    t = timeline(pid)["dated"]
    if len(t) < 2: return {"answer": "Insufficient dated evidence: at least two media with verified capture time are needed.", "citations": [], "source": "rules"}
    f, l = t[0], t[-1]; cites = [f["id"], l["id"]]
    return {"answer": f"Earliest dated media [MEDIA:{f['id']}] ({f['captured_at']}, source {f['captured_at_source']}) and latest [MEDIA:{l['id']}] "
                      f"({l['captured_at']}, source {l['captured_at_source']}). Visual change is not assessed without a VLM; review the before/after pairs.",
            "citations": cites, "source": "rules"}

class AssignIn(BaseModel): project_id: str; reason: str | None = None

@app.get("/api/media/{mid}/suggest-project")
def suggest(mid: str):
    """Which OTHER project does this media look like it belongs to? Suggestion only."""
    with db() as c:
        m = c.execute("SELECT * FROM media WHERE id=?", (mid,)).fetchone()
        if not m: raise HTTPException(404)
        if not m["embedding"]: return []
        best = {}
        for o in c.execute("SELECT * FROM media WHERE project_id!=? AND embedding IS NOT NULL", (m["project_id"],)):
            _, sig, sc = pscore(dict(m), dict(o))
            if sc > best.get(o["project_id"], (0,))[0]: best[o["project_id"]] = (sc, {k: v[0] for k, v in sig.items()})
        names = {r["id"]: r["name"] for r in c.execute("SELECT * FROM projects")}
    return sorted([{"project_id": p, "name": names[p], "score": sc, "signals": g, "note": "suggestion only"} for p, (sc, g) in best.items()], key=lambda x: -x["score"])[:3]

@app.post("/api/media/{mid}/assign")
def assign(mid: str, a: AssignIn):
    with db() as c:
        old = c.execute("SELECT project_id FROM media WHERE id=?", (mid,)).fetchone()
        if not old: raise HTTPException(404)
        need_project(c, a.project_id)
        if old["project_id"] == a.project_id: return {"ok": True}
        # pairs/relations never span projects: drop the old ones (even reviewed - they belonged to the other project)
        c.execute("DELETE FROM pairs WHERE before_id=? OR after_id=?", (mid, mid))
        c.execute("UPDATE media SET project_id=? WHERE id=?", (a.project_id, mid)); audit(c, "assign_project", mid, old["project_id"], a.project_id, a.reason)
        rediscover(c, mid)
    return {"ok": True}

@app.get("/api/projects/{pid}/derived")
def derived(pid: str):
    """Every transformed URL we handed out, tied to its original asset + version."""
    with db() as c: return [dict(r) for r in c.execute("SELECT d.* FROM derived d JOIN media m ON m.id=d.media_id WHERE m.project_id=?", (pid,))]

@app.get("/api/projects/{pid}/campaign")
def campaign(pid: str):
    """Campaign-ready cards from VERIFIED pairs only; captions state dates/sources, never impact claims."""
    with db() as c:
        need_project(c, pid); cards = []
        for p in c.execute("SELECT * FROM pairs WHERE project_id=? AND status='verified'", (pid,)).fetchall():
            b, a = (c.execute("SELECT * FROM media WHERE id=?", (x,)).fetchone() for x in (p["before_id"], p["after_id"]))
            if not (b["secure_url"] and a["secure_url"]): continue
            url = cloud.before_after_url(dict(b), dict(a))
            for x in (b, a):
                if not c.execute("SELECT 1 FROM derived WHERE media_id=? AND purpose='before_after_composite' AND url=?", (x["id"], url)).fetchone():
                    c.execute("INSERT INTO derived VALUES(?,?,?,?,?,?,?)", (uid(), x["id"], x["public_id"], x["version"], "before_after_composite", url, now()))
            cards.append({"pair_id": p["id"], "image_url": url,
                          "caption": f"Before ({b['captured_at'][:10]}, {b['captured_at_source']}) and after ({a['captured_at'][:10]}, {a['captured_at_source']}), same site, human-verified.",
                          "alt": "Side-by-side comparison of the same site at two dates", "citations": [b["id"], a["id"]],
                          "source_public_ids": [b["public_id"], a["public_id"]], "transformation": "cloudinary layer composite of originals"})
    return cards

@app.post("/api/projects/{pid}/report")
def report(pid: str):
    with db() as c:
        need_project(c, pid); name = c.execute("SELECT name FROM projects WHERE id=?", (pid,)).fetchone()["name"]
    tl = timeline(pid); ps = pairs(pid); n = len(tl["dated"]) + len(tl["undated"])
    g = grounded(pid, "Write a short factual summary of the visible project progress.") if ai.configured() else None
    md = [f"# {name} - Evidence Report"] + ([f"## Summary\n{g[0]}"] if g else []) + [f"Media: {n}; dated: {len(tl['dated'])}; undated: {len(tl['undated'])}.", "## Timeline"]
    md += [f"- {r['captured_at']} ({r['captured_at_source']}) [MEDIA:{r['id']}] stage {r['stage']} ({r['stage_source']}): {r['summary']}" for r in tl["dated"]] or ["- No dated media."]
    if tl["undated"]: md += ["## Undated media (not placed on the time axis)"] + [f"- [MEDIA:{r['id']}] {r['filename']}: {r['summary']}" for r in tl["undated"]]
    md += ["## Before/after"]
    for p in ps:
        if p["status"] == "rejected": continue
        md.append(f"- [MEDIA:{p['before_id']}] -> [MEDIA:{p['after_id']}] ({p['status']}, score {p['confidence']:.2f})")
        if p["changes"]: md.append(f"  - AI-observed (advisory): {p['changes'].get('summary', '')}")
    if not any(p["status"] != "rejected" for p in ps): md.append("- No candidate pairs.")
    md += ["## Source assets (Cloudinary)"] + [f"- [MEDIA:{r['id']}] {r['public_id']} v{r['version']} ![]({r['safe_thumb_url']})" for r in tl["dated"] + tl["undated"] if r["public_id"]]
    md += ["## Limitations", "- Times/locations come only from EXIF or user input; unknown stays unknown.",
           "- Stages marked AI_ESTIMATE and AI-observed changes are model output, not verified facts.",
           "- No causal or social-impact claims are made from images."]
    return {"markdown": "\n".join(md)}

@app.get("/api/projects/{pid}/report.pdf")
def report_pdf(pid: str):
    import re
    from xml.sax.saxutils import escape
    try:
        from reportlab.platypus import SimpleDocTemplate, Paragraph
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError: raise HTTPException(501, "PDF export needs reportlab: pip install reportlab")
    st = getSampleStyleSheet(); story = []; buf = io.BytesIO()
    for ln in report(pid)["markdown"].splitlines():
        ln = re.sub(r"!\[\]\(.*?\)", "", ln)
        if ln.startswith("#"): story.append(Paragraph(escape(ln.lstrip("# ")), st["Heading2"]))
        elif ln.strip(): story.append(Paragraph(escape(ln), st["BodyText"]))
    SimpleDocTemplate(buf).build(story)
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="report-{pid[:8]}.pdf"'})

app.mount("/", StaticFiles(directory=str(Path(__file__).parent.parent / "static"), html=True), name="static")
