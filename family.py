"""Parents, fees and student pick-up."""
from decimal import Decimal
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from main import connect, current_user, ph, use_school
from passkeys import require_biometric
from school import only

router = APIRouter()
VALID = "interval '30 minutes'"      # how long a pick-up request stays open


class ParentIn(BaseModel):
    full_name: str = Field(min_length=3, max_length=100)
    phone: str = Field(pattern=r"^(\+254|0)[17]\d{8}$")
    temporary_password: str = Field(min_length=10, max_length=128)
    adm_no: str
    consent: bool
    can_pick_up: bool = False


class FeeIn(BaseModel):
    adm_no: str
    kind: Literal["charge", "payment"]
    amount: Decimal = Field(gt=0, max_digits=10, decimal_places=2)
    note: str = Field(min_length=2, max_length=200)


class PickupIn(BaseModel):
    adm_no: str


def audit(conn, user, action, record_id, new_value=None):
    conn.execute("insert into audit_log (school_id, user_id, action, record_id, new_value) "
                 "values (%s,%s,%s,%s,%s)",
                 (user["school_id"], user["id"], action, record_id,
                  Jsonb(new_value) if new_value else None))


def find_student(conn, user, adm_no):
    """Parents can only reach their own children."""
    row = conn.execute("select id, full_name from students where adm_no = %s",
                       (adm_no,)).fetchone()
    if row and user["role"] == "parent":
        link = conn.execute("select can_pick_up from guardians "
                            "where parent_id = %s and student_id = %s",
                            (user["id"], row["id"])).fetchone()
        row = {**row, **link} if link else None
    if not row:
        raise HTTPException(404, "Student not found")
    return row


@router.post("/parents", status_code=201)
def add_parent(data: ParentIn, user=Depends(require_biometric)):
    only(user, "admin")
    if not data.consent:
        raise HTTPException(422, "Record the parent's consent first")
    with connect() as conn:
        use_school(conn, user["school_id"])
        student = find_student(conn, user, data.adm_no)
        parent = conn.execute("select id, role from users where phone = %s",
                              (data.phone,)).fetchone()
        if parent and parent["role"] != "parent":
            raise HTTPException(409, "That phone number belongs to a staff account")
        existed = bool(parent)       # existing parent: just link another child
        if not parent:
            parent = conn.execute(
                "insert into users (school_id, role, full_name, phone, password_hash, "
                "must_change_password) values (%s,'parent',%s,%s,%s,true) returning id",
                (user["school_id"], data.full_name, data.phone,
                 ph.hash(data.temporary_password))).fetchone()
        conn.execute(
            "insert into guardians (school_id, parent_id, student_id, consent_at, can_pick_up) "
            "values (%s,%s,%s,now(),%s) on conflict (parent_id, student_id) "
            "do update set can_pick_up = excluded.can_pick_up",
            (user["school_id"], parent["id"], student["id"], data.can_pick_up))
        audit(conn, user, "parent_linked", student["id"],
              {"parent_id": str(parent["id"]), "can_pick_up": data.can_pick_up})
    return {"linked": True, "existing_account": existed}


@router.get("/my/children")
def my_children(user=Depends(current_user)):
    only(user, "parent")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute(
            "select s.adm_no, s.full_name, s.grade, g.can_pick_up from guardians g "
            "join students s on s.id = g.student_id where g.parent_id = %s "
            "order by s.full_name", (user["id"],)).fetchall()


@router.post("/fees", status_code=201)
def add_fee(data: FeeIn, user=Depends(require_biometric)):
    only(user, "bursar")
    amount = data.amount if data.kind == "charge" else -data.amount
    with connect() as conn:
        use_school(conn, user["school_id"])
        student = find_student(conn, user, data.adm_no)
        row = conn.execute(
            "insert into fee_entries (school_id, student_id, amount, note, created_by) "
            "values (%s,%s,%s,%s,%s) returning id",
            (user["school_id"], student["id"], amount, data.note, user["id"])).fetchone()
        audit(conn, user, f"fee_{data.kind}", row["id"], {"amount": str(amount)})
    return {"saved": True}


@router.get("/fees/{adm_no}")
def fee_statement(adm_no: str, user=Depends(require_biometric)):
    if user["role"] not in ("parent", "bursar"):
        raise HTTPException(403, "Not allowed")
    with connect() as conn:
        use_school(conn, user["school_id"])
        student = find_student(conn, user, adm_no)
        rows = conn.execute("select amount, note, created_at::date as date from fee_entries "
                            "where student_id = %s order by created_at",
                            (student["id"],)).fetchall()
    return {"student": student["full_name"],
            "balance": f"{sum((r['amount'] for r in rows), Decimal(0)):.2f}",
            "entries": [{**r, "amount": f"{r['amount']:.2f}"} for r in rows]}


@router.post("/pickups", status_code=201)
def request_pickup(data: PickupIn, user=Depends(require_biometric)):
    only(user, "parent")
    with connect() as conn:
        use_school(conn, user["school_id"])
        student = find_student(conn, user, data.adm_no)
        if not student["can_pick_up"]:
            raise HTTPException(403, "You are not authorised to pick up this learner")
        # lock the student row so two requests cannot be created at once
        conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (str(student["id"]),))
        if conn.execute(f"select 1 from pickups where student_id = %s and released_by is null "
                        f"and confirmed_at > now() - {VALID}", (student["id"],)).fetchone():
            raise HTTPException(409, "A pick-up is already waiting for this learner")
        row = conn.execute(
            "insert into pickups (school_id, student_id, parent_id) values (%s,%s,%s) "
            "returning id", (user["school_id"], student["id"], user["id"])).fetchone()
        audit(conn, user, "pickup_requested", row["id"])
    return {"waiting": True}


@router.get("/pickups")
def waiting_pickups(user=Depends(current_user)):
    only(user, "teacher")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute(
            "select p.id, s.adm_no, s.full_name as learner, u.full_name as parent, "
            "u.phone as parent_phone from pickups p "
            "join students s on s.id = p.student_id join users u on u.id = p.parent_id "
            f"where p.released_by is null and p.confirmed_at > now() - {VALID} "
            "order by p.confirmed_at").fetchall()


@router.post("/pickups/{pickup_id}/release")
def release(pickup_id: UUID, user=Depends(require_biometric)):
    only(user, "teacher")
    with connect() as conn:
        use_school(conn, user["school_id"])
        row = conn.execute(
            "update pickups set released_by = %s where id = %s and released_by is null "
            f"and confirmed_at > now() - {VALID} returning id",
            (user["id"], pickup_id)).fetchone()
        if not row:
            raise HTTPException(409, "Already released or expired")
        audit(conn, user, "pickup_released", pickup_id)
    return {"released": True}


@router.get("/report/{adm_no}")
def report_card(adm_no: str, user=Depends(require_biometric)):
    only(user, "parent")
    with connect() as conn:
        use_school(conn, user["school_id"])
        student = find_student(conn, user, adm_no)     # only their own child
        rows = conn.execute(
            "select year, term, assessment, subject, score from marks "
            "where student_id = %s order by year desc, term desc, assessment, subject",
            (student["id"],)).fetchall()
    exams = {}
    for r in rows:
        title = f"{r['year']} Term {r['term']} - {r['assessment']}"
        exams.setdefault(title, []).append({"subject": r["subject"], "score": float(r["score"])})
    return {"student": student["full_name"], "exams": [
        {"title": t, "subjects": s, "average": round(sum(x["score"] for x in s) / len(s), 1)}
        for t, s in exams.items()]}