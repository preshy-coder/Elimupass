import base64, hashlib, os, re, secrets, threading, time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

import jwt
import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

JWT_SECRET = os.getenv("JWT_SECRET", "")
if (len(JWT_SECRET) < 32 or len(set(JWT_SECRET)) < 16
        or any(character.isspace() for character in JWT_SECRET)):
    raise RuntimeError("JWT_SECRET must be a random, non-whitespace value of at least 32 characters.")
DATABASE_URL = os.environ["DATABASE_URL"]


_docs = os.getenv("ENABLE_DOCS") == "1"
PLATFORM_PATH = os.getenv("PLATFORM_PATH", "/platform-console")   
app = FastAPI(title="ElimuPass", docs_url="/docs" if _docs else None, redoc_url=None,
              openapi_url="/openapi.json" if _docs else None)
cors_origins = [origin.strip().rstrip("/")
                for origin in os.getenv("CORS_ORIGINS", "").split(",") if origin.strip()]
for origin in cors_origins:
    parsed_origin = urlsplit(origin)
    if ("*" in origin or parsed_origin.scheme not in ("http", "https")
            or not parsed_origin.netloc or parsed_origin.path or parsed_origin.query
            or parsed_origin.fragment or parsed_origin.username or parsed_origin.password
            or (parsed_origin.scheme != "https"
                and parsed_origin.hostname not in ("localhost", "127.0.0.1", "::1"))):
        raise RuntimeError("CORS_ORIGINS must contain exact HTTPS origins (HTTP is allowed only for localhost).")
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Biometric-Token"],
    max_age=600,
)
app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")
ph = PasswordHasher()
DUMMY_HASH = ph.hash("not-a-real-password")   
bearer = HTTPBearer()
APP_HTML_PATH = os.path.join(os.path.dirname(__file__), "app.html")


def inline_csp_hashes(tag, page):
    blocks = re.findall(rb"<" + tag.encode() + rb"[^>]*>(.*?)</" + tag.encode() + rb">",
                        page, re.DOTALL | re.IGNORECASE)
    if not blocks:
        raise RuntimeError(f"app.html must contain an inline {tag} block for the CSP.")
    return " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(block).digest()).decode("ascii") + "'"
        for block in blocks)


@lru_cache(maxsize=1)
def content_security_policy(_app_mtime_ns, _app_size):
    with open(APP_HTML_PATH, "rb") as html_file:
        page = html_file.read()
    return (
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
        "form-action 'self'; "
        f"script-src 'self' {inline_csp_hashes('script', page)}; "
        f"style-src 'self' {inline_csp_hashes('style', page)}; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self' data:; "
        "manifest-src 'self'; worker-src 'self'"
    )
RATE_LIMITS = {
    "/auth/login": (30, 15 * 60),
    "/platform/login": (15, 15 * 60),
    "/schools/register": (5, 60 * 60),
    "/parents/request": (10, 60 * 60),
    "/schools/search": (120, 10 * 60),
}
RATE_LIMIT_METHOD = {"/schools/search": "GET"}   # everything else is limited on POST
_rate_limit_buckets = OrderedDict()
_rate_limit_lock = threading.Lock()


def rate_limit_retry_after(path, client_ip):
    limit, window_seconds = RATE_LIMITS[path]
    key = (path, client_ip)
    now = time.monotonic()
    with _rate_limit_lock:
        started, count = _rate_limit_buckets.get(key, (now, 0))
        if now - started >= window_seconds:
            started, count = now, 0
        if count >= limit:
            _rate_limit_buckets.move_to_end(key)
            return max(1, int(started + window_seconds - now + 0.999))
        _rate_limit_buckets[key] = (started, count + 1)
        _rate_limit_buckets.move_to_end(key)
        while len(_rate_limit_buckets) > 10000:
            _rate_limit_buckets.popitem(last=False)
    return None


@app.middleware("http")
async def security_and_rate_limit(request: Request, call_next):
    rule = RATE_LIMITS.get(request.url.path) if request.method == RATE_LIMIT_METHOD.get(request.url.path, "POST") else None
    retry_after = None
    if rule:
        client_ip = request.client.host if request.client else "unknown"
        retry_after = rate_limit_retry_after(request.url.path, client_ip)
    if retry_after is not None:
        response = JSONResponse(
            {"detail": "Too many requests. Try again later."},
            status_code=429, headers={"Retry-After": str(retry_after)})
    else:
        response = await call_next(request)
    app_stat = os.stat(APP_HTML_PATH)
    response.headers["Content-Security-Policy"] = content_security_policy(
        app_stat.st_mtime_ns, app_stat.st_size)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def connect():
    # leaving the `with` block commits, or rolls back on error
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def use_school(conn, school_id):
    # row-level security now limits this transaction to one school
    conn.execute("select set_config('app.school_id', %s, true)", (str(school_id),))


class SchoolIn(BaseModel):
    school_name: str = Field(min_length=3, max_length=120)
    level: Literal["junior", "senior", "both"]
    county: str = Field(min_length=2, max_length=50)
    admin_name: str = Field(min_length=3, max_length=100)
    phone: str = Field(pattern=r"^(\+254|0)[17]\d{8}$")
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    school_code: str
    phone: str
    password: str = Field(max_length=128)


@app.post("/schools/register", status_code=201)
def register_school(data: SchoolIn):
    code = f"SCH-{secrets.randbelow(900000) + 100000}"
    with connect() as conn:
        school = conn.execute(
            "insert into schools (name, code, level, county) values (%s,%s,%s,%s) returning id",
            (data.school_name, code, data.level, data.county),
        ).fetchone()
        use_school(conn, school["id"])
        conn.execute(
            "insert into users (school_id, role, full_name, phone, password_hash) "
            "values (%s,'admin',%s,%s,%s)",
            (school["id"], data.admin_name, data.phone, ph.hash(data.password)),
        )
    return {"school_code": code, "status": "pending"}


@app.post("/auth/login")
def login(data: LoginIn):
    with connect() as conn:
        school = conn.execute(
            "select id, status from schools where code = %s", (data.school_code.strip().upper(),)
        ).fetchone()
        user = None
        if school:
            use_school(conn, school["id"])
           
            user = conn.execute(
                "update users set "
                "failed_logins = case when locked_until is null then failed_logins + 1 else 1 end, "
                "locked_until = case when locked_until is null and failed_logins >= 4 "
                "then now() + interval '15 minutes' end "
                "where phone = %s and is_active and (locked_until is null or locked_until < now()) "
                "returning id, role, password_hash, token_version, must_change_password",
                (data.phone,),
            ).fetchone()
    try:
        ph.verify(user["password_hash"] if user else DUMMY_HASH, data.password)
    except VerifyMismatchError:
        user = None
    if not user:
        raise HTTPException(401, "Wrong details, or too many tries. Wait 15 minutes if unsure")
    with connect() as conn:
        use_school(conn, school["id"])
        conn.execute("update users set failed_logins = 0, locked_until = null where id = %s",
                     (user["id"],))
    if school["status"] != "active":
        raise HTTPException(403, "School is not yet approved")
    token = jwt.encode(
        {"sub": str(user["id"]), "school": str(school["id"]), "ver": user["token_version"],
         "exp": datetime.now(timezone.utc) + timedelta(hours=1)},
        JWT_SECRET, algorithm="HS256",
    )
    return {"access_token": token, "token_type": "bearer", "role": user["role"],
            "must_change_password": user["must_change_password"]}


def current_user(cred: HTTPAuthorizationCredentials = Depends(bearer)):
    try:
        claims = jwt.decode(cred.credentials, JWT_SECRET, algorithms=["HS256"],
                            options={"require": ["exp", "sub", "school", "ver"]})
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid or expired token")
    if "typ" in claims:      # a biometric token is not a login token
        raise HTTPException(401, "Invalid or expired token")
    with connect() as conn:
        use_school(conn, claims["school"])
        user = conn.execute(
            "select u.id, u.school_id, u.role, u.full_name, u.must_change_password "
            "from users u "
            "join schools s on s.id = u.school_id "
            "where u.id = %s and u.token_version = %s and u.is_active and s.status = 'active'",
            (claims["sub"], claims["ver"]),
        ).fetchone()
    if not user:
        raise HTTPException(401, "Account not available")
    return user


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


@app.post("/auth/change-password")
def change_password(data: PasswordChange, user=Depends(current_user)):
    if data.new_password == data.current_password:
        raise HTTPException(422, "Choose a different password")
    with connect() as conn:
        use_school(conn, user["school_id"])
        row = conn.execute("select password_hash from users where id = %s for update",
                           (user["id"],)).fetchone()
        try:
            ph.verify(row["password_hash"], data.current_password)
        except VerifyMismatchError:
            raise HTTPException(403, "Wrong current password")
        # a new token_version logs out every old token
        conn.execute("update users set password_hash = %s, must_change_password = false, "
                     "token_version = token_version + 1 where id = %s",
                     (ph.hash(data.new_password), user["id"]))
    return {"changed": True, "next": "Log in again"}


@app.get("/auth/me")
def me(user=Depends(current_user)):
    return user


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(APP_HTML_PATH)


@app.get(PLATFORM_PATH, include_in_schema=False)
def platform_console():
    return FileResponse(APP_HTML_PATH)


@app.get("/sw.js", include_in_schema=False)
def service_worker():
    return FileResponse(os.path.join(os.path.dirname(__file__), "sw.js"),
                        media_type="text/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/demo", include_in_schema=False)
def demo():
    return FileResponse(os.path.join(os.path.dirname(__file__), "demo.html"))


from passkeys import router as passkey_router   # imported last: it uses the code above
app.include_router(passkey_router)
from school import router as school_router
app.include_router(school_router)
from family import router as family_router
app.include_router(family_router)

from school_search import router as school_search_router
app.include_router(school_search_router)
from parent_requests import router as parent_requests_router
app.include_router(parent_requests_router)

from platform_admin import router as platform_router
app.include_router(platform_router)