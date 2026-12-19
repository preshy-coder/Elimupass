"""Parents ask to be linked to a child. The school admin checks and approves.

Nothing is visible to the parent until the admin approves: an admission number
is printed on fee slips and report cards, so it cannot prove who someone is."""
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, Field

from family import audit
from main import connect, current_user, ph, use_school
from passkeys import require_biometric
from school import only

router = APIRouter()


class ParentRequestIn(BaseModel):
    school_code: str = Field(min_length=3, max_length=20)
    full_name: str = Field(min_length=3, max_length=100)
    phone: str = Field(pattern=r"^(\+254|0)[17]\d{8}$")
    password: str = Field(min_length=8, max_length=128)
    adm_no: str = Field(min_length=1, max_length=30)
    child_name: str = Field(min_length=2, max_length=100)
    consent: bool


class ApproveIn(BaseModel):
    can_pick_up: bool = False


@router.post("/parents/request", status_code=201)
def request_link(data: ParentRequestIn):
    if not data.consent:
        raise HTTPException(422, "Please tick the consent box")
    with connect() as conn:
        school = conn.execute("select id, status from schools where code = %s",
                              (data.school_code.strip().upper(),)).fetchone()
        if not school or school["status"] != "active":
            raise HTTPException(404, "School code not found. Check it with the school")
        use_school(conn, school["id"])
        existing = conn.execute("select role from users where phone = %s", (data.phone,)).fetchone()
        if existing and existing["role"] != "parent":
            raise HTTPException(409, "That phone number cannot be used for a parent account")
        try:
            conn.execute(
                "insert into parent_requests (school_id, full_name, phone, password_hash, adm_no, "
                "child_name) values (%s,%s,%s,%s,%s,%s)",
                (school["id"], data.full_name.strip(), data.phone, ph.hash(data.password),
                 data.adm_no.strip(), data.child_name.strip()))
        except UniqueViolation:
            raise HTTPException(409, "You already sent this request. Please wait for the school")
    return {"received": True}


@router.get("/admin/parent-requests")
def pending_requests(user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        return conn.execute(
            "select r.id, r.full_name, r.phone, r.adm_no, r.child_name, r.consent_at, r.created_at, "
            "s.full_name as student_name, "
            "(s.id is not null and lower(trim(s.full_name)) = lower(trim(r.child_name))) as name_matches, "
            "exists (select 1 from users u where u.phone = r.phone and u.role = 'parent') as has_account "
            "from parent_requests r left join students s on s.adm_no = r.adm_no "
            "where r.status = 'pending' order by r.created_at").fetchall()


@router.post("/admin/parent-requests/{request_id}/approve")
def approve_request(request_id: UUID, data: ApproveIn, user=Depends(require_biometric)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        req = conn.execute("select * from parent_requests where id = %s and status = 'pending' "
                           "for update", (request_id,)).fetchone()
        if not req:
            raise HTTPException(404, "Request not found or already decided")
        student = conn.execute("select id, full_name from students where adm_no = %s",
                               (req["adm_no"],)).fetchone()
        if not student:
            raise HTTPException(422, "No student has that admission number. Reject this request")
        parent = conn.execute("select id, role from users where phone = %s", (req["phone"],)).fetchone()
        if parent and parent["role"] != "parent":
            raise HTTPException(409, "That phone number belongs to a staff account")
        if not parent:    # the parent chose their own password, so no forced change
            parent = conn.execute(
                "insert into users (school_id, role, full_name, phone, password_hash) "
                "values (%s,'parent',%s,%s,%s) returning id",
                (user["school_id"], req["full_name"], req["phone"], req["password_hash"])).fetchone()
        conn.execute(
            "insert into guardians (school_id, parent_id, student_id, consent_at, can_pick_up) "
            "values (%s,%s,%s,%s,%s) on conflict (parent_id, student_id) "
            "do update set can_pick_up = excluded.can_pick_up",
            (user["school_id"], parent["id"], student["id"], req["consent_at"], data.can_pick_up))
        conn.execute("update parent_requests set status = 'approved', password_hash = null, "
                     "decided_by = %s, decided_at = now() where id = %s", (user["id"], request_id))
        audit(conn, user, "parent_request_approved", student["id"],
              {"parent": req["full_name"], "can_pick_up": data.can_pick_up})
    return {"approved": req["full_name"], "child": student["full_name"]}


@router.post("/admin/parent-requests/{request_id}/reject")
def reject_request(request_id: UUID, user=Depends(current_user)):
    only(user, "admin")
    with connect() as conn:
        use_school(conn, user["school_id"])
        req = conn.execute(
            "update parent_requests set status = 'rejected', password_hash = null, "
            "decided_by = %s, decided_at = now() where id = %s and status = 'pending' "
            "returning full_name", (user["id"], request_id)).fetchone()
        if not req:
            raise HTTPException(404, "Request not found or already decided")
        audit(conn, user, "parent_request_rejected", None, {"parent": req["full_name"]})
    return {"rejected": req["full_name"]}
