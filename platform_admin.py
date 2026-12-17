"""Platform owner area: approve, suspend and reactivate schools.
Separate login and separate token type, so a school account can never reach it."""
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

import jwt
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement,
                                      UserVerificationRequirement)

from main import DUMMY_HASH, JWT_SECRET, connect, ph, use_school

router = APIRouter(prefix="/platform")
bearer = HTTPBearer()
RP_ID = os.getenv("RP_ID", "localhost")
ORIGIN = os.getenv("ORIGIN", "http://localhost:8000")


class PlatformLogin(BaseModel):
    phone: str = Field(max_length=20)
    password: str = Field(max_length=128)


class StatusIn(BaseModel):
    status: Literal["active", "suspended", "pending"]


def use_platform_admin(conn, admin_id):
    conn.execute("select set_config('app.platform_admin_id', %s, true)",
                 (str(admin_id),))


def save_platform_challenge(conn, admin_id, purpose, challenge):
    conn.execute(
        "insert into platform_passkey_challenges (admin_id, purpose, challenge) "
        "values (%s,%s,%s) on conflict (admin_id, purpose) do update "
        "set challenge = excluded.challenge, expires_at = excluded.expires_at",
        (admin_id, purpose, challenge))


def take_platform_challenge(admin_id, purpose):
    with connect() as conn:
        use_platform_admin(conn, admin_id)
        row = conn.execute(
            "delete from platform_passkey_challenges where admin_id = %s and purpose = %s "
            "returning challenge, expires_at > now() as fresh",
            (admin_id, purpose)).fetchone()
    if not row or not row["fresh"]:
        raise HTTPException(400, "Request expired, start again")
    return bytes(row["challenge"])


def platform_token(admin):
    return jwt.encode({"typ": "platform", "sub": str(admin["id"]),
                       "exp": datetime.now(timezone.utc) + timedelta(minutes=30)},
                      JWT_SECRET, algorithm="HS256")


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
    with connect() as conn:
        use_platform_admin(conn, admin["id"])
        keys = conn.execute(
            "select credential_id from platform_passkeys where admin_id = %s",
            (admin["id"],)).fetchall()
        if keys:
            options = generate_authentication_options(
                rp_id=RP_ID,
                allow_credentials=[
                    PublicKeyCredentialDescriptor(id=bytes(key["credential_id"]))
                    for key in keys],
                user_verification=UserVerificationRequirement.REQUIRED)
            purpose = "verify"
            stage = "authenticate"
        else:
            options = generate_registration_options(
                rp_id=RP_ID, rp_name="ElimuPass",
                user_id=admin["id"].bytes, user_name=phone,
                user_display_name=admin["full_name"],
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.PREFERRED,
                    user_verification=UserVerificationRequirement.REQUIRED))
            purpose = "register"
            stage = "enroll"
        save_platform_challenge(conn, admin["id"], purpose, options.challenge)
    pending_token = jwt.encode(
        {"typ": "platform_pending", "purpose": purpose, "sub": str(admin["id"]),
         "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        JWT_SECRET, algorithm="HS256")
    return {"stage": stage, "pending_token": pending_token,
            "options": json.loads(options_to_json(options)),
            "name": admin["full_name"]}


def platform_pending_user(cred: HTTPAuthorizationCredentials = Depends(bearer)):
    try:
        claims = jwt.decode(cred.credentials, JWT_SECRET, algorithms=["HS256"],
                            options={"require": ["exp", "sub", "typ", "purpose"]})
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid or expired request")
    if claims["typ"] != "platform_pending" or claims["purpose"] not in ("register", "verify"):
        raise HTTPException(401, "Invalid or expired request")
    with connect() as conn:
        admin = conn.execute("select id, full_name from platform_admins "
                             "where id = %s and is_active", (claims["sub"],)).fetchone()
    if not admin:
        raise HTTPException(401, "Account not available")
    admin["purpose"] = claims["purpose"]
    return admin


@router.post("/login/verify")
def platform_login_verify(credential: dict, admin=Depends(platform_pending_user)):
    purpose = admin["purpose"]
    challenge = take_platform_challenge(admin["id"], purpose)
    if purpose == "register":
        try:
            result = verify_registration_response(
                credential=credential, expected_challenge=challenge,
                expected_rp_id=RP_ID, expected_origin=ORIGIN,
                require_user_verification=True)
        except Exception:
            raise HTTPException(400, "Passkey could not be verified")
        with connect() as conn:
            use_platform_admin(conn, admin["id"])
            conn.execute(
                "insert into platform_passkeys "
                "(admin_id, credential_id, public_key, sign_count) values (%s,%s,%s,%s)",
                (admin["id"], result.credential_id,
                 result.credential_public_key, result.sign_count))
    else:
        try:
            credential_id = base64url_to_bytes(credential["id"])
        except Exception:
            raise HTTPException(401, "Passkey check failed")
        with connect() as conn:
            use_platform_admin(conn, admin["id"])
            key = conn.execute(
                "select id, public_key, sign_count from platform_passkeys "
                "where admin_id = %s and credential_id = %s",
                (admin["id"], credential_id)).fetchone()
            if not key:
                raise HTTPException(401, "Passkey check failed")
            try:
                result = verify_authentication_response(
                    credential=credential, expected_challenge=challenge,
                    expected_rp_id=RP_ID, expected_origin=ORIGIN,
                    credential_public_key=bytes(key["public_key"]),
                    credential_current_sign_count=key["sign_count"],
                    require_user_verification=True)
            except Exception:
                raise HTTPException(401, "Passkey check failed")
            conn.execute("update platform_passkeys set sign_count = %s where id = %s",
                         (result.new_sign_count, key["id"]))
    return {"access_token": platform_token(admin), "name": admin["full_name"]}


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
def list_schools(
    q: str = Query("", max_length=100),
    status: Literal["active", "suspended", "pending"] | None = None,
    admin=Depends(platform_user),
):
    with connect() as conn:
        clauses = []
        params = []
        if q:
            clauses.append("(name ilike %s or code ilike %s or county ilike %s)")
            params.extend([f"%{q}%"] * 3)
        if status:
            clauses.append("status = %s")
            params.append(status)
        where = " where " + " and ".join(clauses) if clauses else ""
        schools = conn.execute(
            "select id, name, code, level, county, status, created_at from schools"
            f"{where} order by (status = 'pending') desc, created_at desc limit 200",
            params).fetchall()
        for s in schools:
            # the registering admin's contact, so you can verify the school before approving
            use_school(conn, s["id"])
            s["admin"] = conn.execute(
                "select full_name as name, phone from users where role = 'admin' "
                "order by id limit 1").fetchone()
    return schools


def recent_activity(conn, limit):
    return conn.execute(
        "select a.action, a.old_value, a.new_value, a.at, "
        "s.name as school_name, p.full_name as platform_admin "
        "from platform_audit a join schools s on s.id = a.school_id "
        "join platform_admins p on p.id = a.admin_id "
        "order by a.at desc limit %s",
        (limit,)).fetchall()


@router.get("/overview")
def platform_overview(admin=Depends(platform_user)):
    with connect() as conn:
        counts = conn.execute(
            "select count(*) as total, "
            "count(*) filter (where status = 'pending') as pending, "
            "count(*) filter (where status = 'active') as active, "
            "count(*) filter (where status = 'suspended') as suspended "
            "from schools").fetchone()
        activity = recent_activity(conn, 8)
    return {"counts": counts, "recent_activity": activity}


@router.get("/activity")
def platform_activity(admin=Depends(platform_user)):
    with connect() as conn:
        return recent_activity(conn, 100)


@router.get("/health")
def platform_health(admin=Depends(platform_user)):
    with connect() as conn:
        conn.execute("select 1")
    return {"service": "available", "database": "connected"}


@router.get("/security")
def platform_security(admin=Depends(platform_user)):
    with connect() as conn:
        account = conn.execute(
            "select full_name, phone, is_active, failed_logins, locked_until, created_at "
            "from platform_admins where id = %s",
            (admin["id"],)).fetchone()
        use_platform_admin(conn, admin["id"])
        passkeys = conn.execute(
            "select count(*) as passkey_count from platform_passkeys where admin_id = %s",
            (admin["id"],)).fetchone()
    return {**account, **passkeys}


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
