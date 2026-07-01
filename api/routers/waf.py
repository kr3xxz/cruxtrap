"""WAF blocked requests API routes."""
import json
from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from datetime import datetime
from api.dependencies import get_pg

router = APIRouter(prefix="/api/waf", tags=["waf"])


class WafBlockResponse(BaseModel):
    id: str
    src_ip: str
    rule_type: str
    method: str
    path: str
    headers: Optional[dict] = None
    blocked_at: datetime


class WafBlockListResponse(BaseModel):
    items: list[WafBlockResponse]
    total: int
    page: int
    page_size: int


class WafStatsResponse(BaseModel):
    total_blocked: int
    by_rule_type: list[dict]
    top_ips: list[dict]


@router.get("/blocked", response_model=WafBlockListResponse)
async def list_waf_blocks(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    rule_type: Optional[str] = None,
    ip: Optional[str] = None,
    pg=Depends(get_pg),
):
    if pg is None:
        return WafBlockListResponse(items=[], total=0, page=page, page_size=page_size)

    conditions = ["1=1"]
    params = []
    idx = 0

    if rule_type:
        idx += 1
        conditions.append(f"rule_type = ${idx}")
        params.append(rule_type)
    if ip:
        idx += 1
        conditions.append(f"src_ip = ${idx}")
        params.append(ip)

    where = " AND ".join(conditions)
    offset = (page - 1) * page_size

    count_row = await pg.fetchrow(f"SELECT COUNT(*) FROM waf_blocks WHERE {where}", *params)
    total = count_row["count"] if count_row else 0

    rows = await pg.fetch(
        f"""SELECT * FROM waf_blocks
            WHERE {where}
            ORDER BY blocked_at DESC
            LIMIT ${idx + 1} OFFSET ${idx + 2}""",
        *params, page_size, offset,
    )

    items = []
    for r in rows:
        d = dict(r)
        if isinstance(d.get("headers"), str):
            d["headers"] = json.loads(d["headers"])
        items.append(WafBlockResponse(**d))
    return WafBlockListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/stats", response_model=WafStatsResponse)
async def waf_stats(pg=Depends(get_pg)):
    if pg is None:
        return WafStatsResponse(total_blocked=0, by_rule_type=[], top_ips=[])

    total_row = await pg.fetchrow("SELECT COUNT(*) AS cnt FROM waf_blocks")
    total_blocked = total_row["cnt"] if total_row else 0

    by_type_rows = await pg.fetch(
        "SELECT rule_type, COUNT(*) AS cnt FROM waf_blocks GROUP BY rule_type ORDER BY cnt DESC"
    )
    by_rule_type = [{"rule_type": r["rule_type"], "count": r["cnt"]} for r in by_type_rows]

    top_ip_rows = await pg.fetch(
        "SELECT src_ip, COUNT(*) AS cnt FROM waf_blocks GROUP BY src_ip ORDER BY cnt DESC LIMIT 20"
    )
    top_ips = [{"ip": r["src_ip"], "count": r["cnt"]} for r in top_ip_rows]

    return WafStatsResponse(total_blocked=total_blocked, by_rule_type=by_rule_type, top_ips=top_ips)
