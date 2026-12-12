"""Admin adds staff and students; teachers save marks after a biometric check."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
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
    temporary_password: str = Field(min_length=10, max_length=128)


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