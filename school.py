"""Admin adds staff and students; teachers save marks after a biometric check."""
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from main import connect, current_user, ph, use_school
from passkeys import require_biometric

router = APIRouter()


def only(user, role):
    if user["role"] != role:
        raise HTTPException(403, f"Only a {role} can do this")


class StaffIn(BaseModel):
    full_name: str = Field(min_length=3, max_length=100)
    phone: str = Field(pattern=r"^(\+254|0)[17]\d{8}$")
    role: Literal["teacher", "bursar"]
    temporary_password: str = Field(min_length=8, max_length=128)


class StudentIn(BaseModel):
    adm_no: str = Field(min_length=1, max_length=30)
    full_name: str = Field(min_length=3, max_length=100)
    grade: int = Field(ge=7, le=12)
    stream: str | None = Field(None, max_length=30)


class MarkIn(BaseModel):
    adm_no: str
    subject: str = Field(min_length=2, max_length=50)
    year: int = Field(ge=2020, le=2100)
    term: int = Field(ge=1, le=3)
    assessment: str = Field(min_length=2, max_length=30)
    score: float = Field(ge=0, le=100)


class ResetPasswordIn(BaseModel):
    temporary_password: str = Field(min_length=8, max_length=128)


@router.post("/users", status_code=201)
def add_staff(data: StaffIn, user=Depends(current_user)):
    only(user, "admin")
    try:
        with connect() as conn:
            use_school(conn, user["school_id"])
            conn.execute(
                "insert into users (school_id, role, full_name, phone, password_hash, "
                "must_change_password) values (%s,%s,%s,%s,%s,true)",
                (user["school_id"], data.role, data.full_name, data.phone,
                 ph.hash(data.temporary_password)))
    except UniqueViolation:
        raise HTTPException(409, "That phone number is already registered")
    return {"added": data.full_name, "role": data.role}


@router.get("/students")
def list_students(user=Depends(current_user)):
    if user["role"] not in ("admin", "teacher", "bursar"):
        raise HTTPException(403, "Not allowed")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute("select adm_no, full_name, grade, stream from students "
                            "order by grade, full_name").fetchall()


@router.post("/students", status_code=201)
def add_student(data: StudentIn, user=Depends(current_user)):
    only(user, "admin")
    try:
        with connect() as conn:
            use_school(conn, user["school_id"])
            level = conn.execute("select level from schools where id = %s",
                                 (user["school_id"],)).fetchone()["level"]
            if (level == "junior" and data.grade > 9) or (level == "senior" and data.grade < 10):
                raise HTTPException(422, f"Grade {data.grade} is not in a {level} school")
            conn.execute(
                "insert into students (school_id, adm_no, full_name, grade, stream) "
                "values (%s,%s,%s,%s,%s)",
                (user["school_id"], data.adm_no, data.full_name, data.grade, data.stream))
    except UniqueViolation:
        raise HTTPException(409, "That admission number already exists")
    return {"added": data.full_name, "adm_no": data.adm_no}


@router.post("/marks")
def save_mark(data: MarkIn, user=Depends(require_biometric)):
    only(user, "teacher")
    with connect() as conn:
        use_school(conn, user["school_id"])
        student = conn.execute("select id from students where adm_no = %s",
                               (data.adm_no,)).fetchone()
        if not student:
            raise HTTPException(404, "No student with that admission number")
        key = (student["id"], data.subject.strip().title(), data.year, data.term,
               data.assessment.strip().upper())
        old = conn.execute(
            "select score from marks where student_id=%s and subject=%s and year=%s "
            "and term=%s and assessment=%s for update", key).fetchone()
        mark = conn.execute(
            "insert into marks (student_id, subject, year, term, assessment, "
            "school_id, score, entered_by) values (%s,%s,%s,%s,%s,%s,%s,%s) "
            "on conflict (student_id, subject, year, term, assessment) "
            "do update set score = excluded.score, entered_by = excluded.entered_by "
            "returning id", (*key, user["school_id"], data.score, user["id"])).fetchone()
        # forensic trail: who changed what, from which value to which
        conn.execute(
            "insert into audit_log (school_id, user_id, action, record_id, old_value, new_value) "
            "values (%s,%s,%s,%s,%s,%s)",
            (user["school_id"], user["id"], "mark_changed" if old else "mark_added",
             mark["id"], Jsonb({"score": float(old["score"])}) if old else None,
             Jsonb({"score": data.score})))
    return {"saved": True, "changed_existing": bool(old)}


@router.get("/admin/overview")
def admin_overview(user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        counts = conn.execute(
            "select (select count(*) from students) as students, "
            "count(*) filter (where role in ('teacher', 'bursar')) as staff, "
            "count(*) filter (where role = 'parent') as parents "
            "from users").fetchone()
        activity = conn.execute(
            "select a.action, a.record_id, a.at, u.full_name as actor "
            "from audit_log a join users u on u.id = a.user_id "
            "order by a.at desc limit 10").fetchall()
    return {"counts": counts, "recent_activity": activity}


@router.get("/admin/students")
def search_students(q: str = Query("", max_length=100), user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute(
            "select adm_no, full_name, grade, stream from students "
            "where adm_no ilike %s or full_name ilike %s "
            "order by grade, full_name limit 100",
            (f"%{q}%", f"%{q}%")).fetchall()


@router.get("/admin/users")
def search_users(
    q: str = Query("", max_length=100),
    role: Literal["staff", "teacher", "bursar", "parent"] | None = None,
    user=Depends(current_user),
):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        params = [f"%{q}%", f"%{q}%"]
        role_filter = ""
        if role == "staff":
            role_filter = "and role in ('teacher', 'bursar') "
        elif role:
            role_filter = "and role = %s "
            params.append(role)
        return conn.execute(
            "select id, role, full_name, phone, is_active from users "
            "where (full_name ilike %s or phone ilike %s) "
            f"{role_filter}order by role, full_name limit 100",
            params).fetchall()


@router.get("/admin/activity")
def admin_activity(user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute(
            "select a.action, a.record_id, a.at, u.full_name as actor "
            "from audit_log a join users u on u.id = a.user_id "
            "order by a.at desc limit 100").fetchall()


@router.get("/admin/security")
def admin_security(user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute(
            "select u.id, u.role, u.full_name, u.phone, u.is_active, "
            "u.failed_logins, u.locked_until, u.must_change_password, "
            "count(p.id) as passkey_count "
            "from users u left join passkeys p on p.user_id = u.id "
            "group by u.id order by u.role, u.full_name limit 200").fetchall()


@router.delete("/admin/users/{user_id}/passkeys")
def admin_remove_passkeys(user_id: UUID, user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        target = conn.execute(
            "select id from users where id = %s",
            (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "User not found")
        removed = conn.execute(
            "delete from passkeys where user_id = %s returning id",
            (user_id,)).fetchall()
        conn.execute(
            "delete from webauthn_challenges where user_id = %s",
            (user_id,))
        if removed:
            conn.execute(
                "update users set token_version = token_version + 1 where id = %s",
                (user_id,))
        conn.execute(
            "insert into audit_log (school_id, user_id, action, record_id, old_value) "
            "values (%s,%s,'user_passkeys_removed',%s,%s)",
            (user["school_id"], user["id"], user_id, Jsonb({"count": len(removed)})))
    return {"removed": len(removed)}


@router.post("/admin/users/{user_id}/reset-password")
def admin_reset_password(
    user_id: UUID, data: ResetPasswordIn, user=Depends(current_user)
):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        target = conn.execute(
            "update users set password_hash = %s, must_change_password = true, "
            "token_version = token_version + 1, failed_logins = 0, locked_until = null "
            "where id = %s returning role",
            (ph.hash(data.temporary_password), user_id)).fetchone()
        if not target:
            raise HTTPException(404, "User not found")
        conn.execute(
            "insert into audit_log (school_id, user_id, action, record_id, new_value) "
            "values (%s,%s,'user_password_reset',%s,%s)",
            (user["school_id"], user["id"], user_id, Jsonb({"role": target["role"]})))
    return {"reset": True}


@router.post("/admin/users/{user_id}/deactivate")
def admin_deactivate_user(user_id: UUID, user=Depends(current_user)):
    only(user, "admin")
    if user_id == user["id"]:
        raise HTTPException(409, "You cannot deactivate your own account")
    with connect() as conn:
        use_school(conn, user["school_id"])
        conn.execute("select id from schools where id = %s for update",
                     (user["school_id"],))
        target = conn.execute(
            "select role, is_active from users where id = %s for update",
            (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "User not found")
        if target["role"] == "admin" and target["is_active"]:
            remaining = conn.execute(
                "select count(*) as count from users "
                "where role = 'admin' and is_active and id <> %s",
                (user_id,)).fetchone()["count"]
            if not remaining:
                raise HTTPException(409, "Keep at least one active administrator")
        conn.execute(
            "update users set is_active = false, token_version = token_version + 1 "
            "where id = %s",
            (user_id,))
        conn.execute(
            "insert into audit_log (school_id, user_id, action, record_id, new_value) "
            "values (%s,%s,'user_deactivated',%s,%s)",
            (user["school_id"], user["id"], user_id, Jsonb({"role": target["role"]})))
    return {"deactivated": True}