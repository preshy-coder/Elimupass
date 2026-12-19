"""Type-ahead school search, so nobody has to type a school code."""
import re

from fastapi import APIRouter, Query

from main import connect

router = APIRouter()


@router.get("/schools/search")
def search_schools(q: str = Query("", max_length=60)):
    # Only approved schools, only after 3 letters, at most 8 rows: nobody can list every school.
    q = q.strip()
    if len(q) < 3:
        return []
    with connect() as conn:
        if re.fullmatch(r"(?i)sch-\d{6}", q):        # people who already know their code can paste it
            return conn.execute("select code, name, county from schools "
                                "where code = %s and status = 'active'", (q.upper(),)).fetchall()
        like = re.sub(r"([\\%_])", r"\\\1", q)       # treat % and _ as plain letters
        return conn.execute(
            "select code, name, county from schools where status = 'active' "
            "and name ilike %s order by (name ilike %s) desc, name limit 8",
            (f"%{like}%", f"{like}%")).fetchall()
