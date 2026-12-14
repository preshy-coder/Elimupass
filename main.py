import os, secrets
from datetime import datetime, timedelta, timezone
from typing import Literal

import jwt
import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
JWT_SECRET = os.environ["JWT_SECRET"]

app = FastAPI(title="ElimuPass")
app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")
ph = PasswordHasher()
DUMMY_HASH = ph.hash("not-a-real-password")   # keeps login timing similar
bearer = HTTPBearer()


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
    password: str = Field(min_length=10, max_length=128)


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
            # count the attempt BEFORE checking it, so parallel guesses cannot slip past.
            # The 5th try locks the account for 15 minutes (a correct password unlocks it).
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
    new_password: str = Field(min_length=10, max_length=128)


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
    return FileResponse(os.path.join(os.path.dirname(__file__), "app.html"))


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

from platform_admin import router as platform_router
app.include_router(platform_router)
