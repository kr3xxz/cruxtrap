"""Attack events API routes."""

import json
from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException
from api.dependencies import get_pg
from api.schemas import AttackEventResponse, AttackEventListResponse

router = APIRouter(prefix="/api/attacks", tags=["attacks"])


@router.get("", response_model=AttackEventListResponse)
async def list_attacks(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    attack_type: Optional[str] = None,
    honeypot: Optional[str] = None,
    ip: Optional[str] = None,
    severity: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    pg=Depends(get_pg),
):
    if pg is None:
        return AttackEventListResponse(
            items=[], total=0, page=page, page_size=page_size
        )

    conditions = ["1=1"]
    params = []
    idx = 0

    if attack_type:
        idx += 1
        conditions.append(f"attack_type = ${idx}")
        params.append(attack_type)
    if honeypot:
        idx += 1
        conditions.append(f"honeypot = ${idx}")
        params.append(honeypot)
    if ip:
        idx += 1
        conditions.append(f"src_ip = ${idx}")
        params.append(ip)
    if severity:
        idx += 1
        conditions.append(f"severity = ${idx}")
        params.append(severity)
    if start_date:
        idx += 1
        conditions.append(f"timestamp >= ${idx}")
        params.append(start_date)
    if end_date:
        idx += 1
        conditions.append(f"timestamp <= ${idx}")
        params.append(end_date)

    where = " AND ".join(conditions)
    offset = (page - 1) * page_size

    count_row = await pg.fetchrow(
        f"SELECT COUNT(*) FROM attack_events WHERE {where}", *params
    )
    total = count_row["count"] if count_row else 0

    rows = await pg.fetch(
        f"""SELECT * FROM attack_events
            WHERE {where}
            ORDER BY timestamp DESC
            LIMIT ${idx + 1} OFFSET ${idx + 2}""",
        *params,
        page_size,
        offset,
    )

    items = [_row_to_event(row) for row in rows]
    return AttackEventListResponse(
        items=items, total=total, page=page, page_size=page_size
    )


@router.get("/{event_id}", response_model=AttackEventResponse)
async def get_attack(event_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database unavailable")
    row = await pg.fetchrow("SELECT * FROM attack_events WHERE id = $1", event_id)
    if not row:
        raise HTTPException(404, "Attack event not found")
    return _row_to_event(row)


def _row_to_event(row) -> AttackEventResponse:
    data = dict(row)
    for field in ("data",):
        if field in data and isinstance(data[field], str):
            try:
                data[field] = json.loads(data[field])
            except (json.JSONDecodeError, TypeError):
                pass
    return AttackEventResponse(**data)
