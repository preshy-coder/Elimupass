"""Platform owner area: approve, suspend and reactivate schools.
Separate login and separate token type, so a school account can never reach it."""
import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

import jwt
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from main import DUMMY_HASH, JWT_SECRET, connect, ph, use_school

router = APIRouter(prefix="/platform")
bearer = HTTPBearer()


class PlatformLogin(BaseModel):
    phone: str = Field(max_length=20)
    password: str = Field(max_length=128)


class StatusIn(BaseModel):
    status: Literal["active", "suspended", "pending"]


@router.post("/login")
def platform_login(data: PlatformLogin):
    phone = re.sub(r"[\s-]", "", data.phone)
    with connect() as conn:
        # same lockout rule as school logins: 5 wrong tries lock it for 15 minutes
        admin = conn.execute(
            "update platform_admins set "
            "failed_logins = case when locked_until is null then failed_logins + 1 else 1 end, "
            "locked_until = case when locked_until is null and failed_logins >= 4 "
            "then now() + interval '15 minutes' end "
            "where phone = %s and is_active and (locked_until is null or locked_until < now()) "
            "returning id, full_name, password_hash", (phone,)).fetchone()
    try:
        ph.verify(admin["password_hash"] if admin else DUMMY_HASH, data.password)
    except VerifyMismatchError:
        admin = None
    if not admin:
        raise HTTPException(401, "Wrong details, or too many tries. Wait 15 minutes if unsure")
    with connect() as conn:
        conn.execute("update platform_admins set failed_logins = 0, locked_until = null "
                     "where id = %s", (admin["id"],))
    token = jwt.encode({"typ": "platform", "sub": str(admin["id"]),
                        "exp": datetime.now(timezone.utc) + timedelta(minutes=30)},
                       JWT_SECRET, algorithm="HS256")
    return {"access_token": token, "name": admin["full_name"]}


def platform_user(cred: HTTPAuthorizationCredentials = Depends(bearer)):
    try:
        claims = jwt.decode(cred.credentials, JWT_SECRET, algorithms=["HS256"],
                            options={"require": ["exp", "sub", "typ"]})
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid or expired token")
    if claims["typ"] != "platform":
        raise HTTPException(401, "Invalid or expired token")
    with connect() as conn:
        admin = conn.execute("select id, full_name from platform_admins "
                             "where id = %s and is_active", (claims["sub"],)).fetchone()
    if not admin:
        raise HTTPException(401, "Account not available")
    return admin


@router.get("/schools")
def list_schools(admin=Depends(platform_user)):
    with connect() as conn:
        schools = conn.execute(
            "select id, name, code, level, county, status, created_at from schools "
            "order by (status = 'pending') desc, created_at desc limit 200").fetchall()
        for s in schools:
            # the registering admin's contact, so you can verify the school before approving
            use_school(conn, s["id"])
            s["admin"] = conn.execute(
                "select full_name as name, phone from users where role = 'admin' "
                "order by id limit 1").fetchone()
    return schools


@router.post("/schools/{school_id}/status")
def set_status(school_id: UUID, data: StatusIn, admin=Depends(platform_user)):
    with connect() as conn:
        old = conn.execute("select status from schools where id = %s for update",
                           (school_id,)).fetchone()
        if not old:
            raise HTTPException(404, "School not found")
        conn.execute("update schools set status = %s where id = %s", (data.status, school_id))
        conn.execute("insert into platform_audit (admin_id, school_id, action, old_value, new_value) "
                     "values (%s,%s,'school_status',%s,%s)",
                     (admin["id"], school_id, old["status"], data.status))
    return {"status": data.status}
