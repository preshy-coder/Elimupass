"""Passkeys: the phone or laptop checks the fingerprint/face/PIN.
We only ever receive and store a PUBLIC key."""
import json, os
from datetime import datetime, timedelta, timezone

import jwt
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement,
                                      UserVerificationRequirement)

from main import JWT_SECRET, connect, current_user, ph, use_school

RP_ID = os.getenv("RP_ID", "localhost")
ORIGIN = os.getenv("ORIGIN", "http://localhost:8000")
router = APIRouter()


class PasswordIn(BaseModel):
    password: str = Field(max_length=128)


def save_challenge(conn, user, purpose, challenge):
    conn.execute(
        "insert into webauthn_challenges (school_id, user_id, purpose, challenge) "
        "values (%s,%s,%s,%s) on conflict (user_id, purpose) do update "
        "set challenge = excluded.challenge, expires_at = excluded.expires_at",
        (user["school_id"], user["id"], purpose, challenge))


def take_challenge(user, purpose):
    # single use: deleted (and committed) before we check the response
    with connect() as conn:
        use_school(conn, user["school_id"])
        row = conn.execute(
            "delete from webauthn_challenges where user_id = %s and purpose = %s "
            "returning challenge, expires_at > now() as fresh",
            (user["id"], purpose)).fetchone()
    if not row or not row["fresh"]:
        raise HTTPException(400, "Request expired, start again")
    return bytes(row["challenge"])


def my_keys(conn, user):
    rows = conn.execute("select credential_id from passkeys where user_id = %s",
                        (user["id"],)).fetchall()
    return [PublicKeyCredentialDescriptor(id=bytes(r["credential_id"])) for r in rows]


@router.post("/passkeys/register/options")
def register_options(data: PasswordIn, user=Depends(current_user)):
    # otherwise the admin who set the temporary password could act as this person
    if user["must_change_password"]:
        raise HTTPException(403, "Change your temporary password first")
    # ask for the password again, so a stolen token cannot add a passkey
    with connect() as conn:
        use_school(conn, user["school_id"])
        row = conn.execute("select password_hash, phone from users where id = %s",
                           (user["id"],)).fetchone()
        try:
            ph.verify(row["password_hash"], data.password)
        except VerifyMismatchError:
            raise HTTPException(403, "Wrong password")
        options = generate_registration_options(
            rp_id=RP_ID, rp_name="ElimuPass",
            user_id=user["id"].bytes, user_name=row["phone"],
            user_display_name=user["full_name"],
            exclude_credentials=my_keys(conn, user),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED))
        save_challenge(conn, user, "register", options.challenge)
    return json.loads(options_to_json(options))


@router.post("/passkeys/register/verify", status_code=201)
def register_verify(credential: dict, user=Depends(current_user)):
    challenge = take_challenge(user, "register")
    try:
        result = verify_registration_response(
            credential=credential, expected_challenge=challenge,
            expected_rp_id=RP_ID, expected_origin=ORIGIN,
            require_user_verification=True)
    except Exception:
        raise HTTPException(400, "Passkey could not be verified")
    with connect() as conn:
        use_school(conn, user["school_id"])
        conn.execute(
            "insert into passkeys (school_id, user_id, credential_id, public_key, sign_count) "
            "values (%s,%s,%s,%s,%s)",
            (user["school_id"], user["id"], result.credential_id,
             result.credential_public_key, result.sign_count))
    return {"saved": True}


@router.post("/passkeys/verify/options")
def verify_options(user=Depends(current_user)):
    with connect() as conn:
        use_school(conn, user["school_id"])
        keys = my_keys(conn, user)
        if not keys:
            raise HTTPException(400, "Set up a passkey first")
        options = generate_authentication_options(
            rp_id=RP_ID, allow_credentials=keys,
            user_verification=UserVerificationRequirement.REQUIRED)
        save_challenge(conn, user, "verify", options.challenge)
    return json.loads(options_to_json(options))


@router.post("/passkeys/verify/check")
def verify_check(credential: dict, user=Depends(current_user)):
    challenge = take_challenge(user, "verify")
    with connect() as conn:
        use_school(conn, user["school_id"])
        try:
            key = conn.execute(
                "select id, public_key, sign_count from passkeys "
                "where user_id = %s and credential_id = %s",
                (user["id"], base64url_to_bytes(credential["id"]))).fetchone()
            result = verify_authentication_response(
                credential=credential, expected_challenge=challenge,
                expected_rp_id=RP_ID, expected_origin=ORIGIN,
                credential_public_key=bytes(key["public_key"]),
                credential_current_sign_count=key["sign_count"],
                require_user_verification=True)
        except Exception:
            raise HTTPException(401, "Biometric check failed")
        conn.execute("update passkeys set sign_count = %s where id = %s",
                     (result.new_sign_count, key["id"]))
    token = jwt.encode(
        {"typ": "biometric", "sub": str(user["id"]),
         "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        JWT_SECRET, algorithm="HS256")
    return {"biometric_token": token}


def require_biometric(x_biometric_token: str = Header(""), user=Depends(current_user)):
    """Put this on any sensitive endpoint (marks, fees, pick-ups)."""
    try:
        claims = jwt.decode(x_biometric_token, JWT_SECRET, algorithms=["HS256"],
                            options={"require": ["exp", "sub", "typ"]})
    except jwt.InvalidTokenError:
        raise HTTPException(403, "Biometric check required")
    if claims["typ"] != "biometric" or claims["sub"] != str(user["id"]):
        raise HTTPException(403, "Biometric check required")
    return user


@router.get("/secure/check")
def secure_check(user=Depends(require_biometric)):
    return {"message": f"Biometric confirmed for {user['full_name']}"}