"""ML inference and model info API routes."""
import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from api.dependencies import get_ml, get_pg
from api.schemas import MLPredictRequest, MLPredictionResponse, ModelInfoResponse

router = APIRouter(prefix="/api/ml", tags=["ml"])


@router.post("/predict", response_model=MLPredictionResponse)
async def predict(req: MLPredictRequest, ml=Depends(get_ml)):
    if ml is None:
        raise HTTPException(503, "ML classifier not available")
    result = ml.predict(req.model_dump())
    return MLPredictionResponse(**result)


@router.get("/predict", response_model=MLPredictionResponse)
async def predict_get(
    event_id: str = Query(...),
    pg=Depends(get_pg),
    ml=Depends(get_ml),
):
    if ml is None:
        raise HTTPException(503, "ML classifier not available")
    if pg is None:
        raise HTTPException(503, "Database not available")

    row = await pg.fetchrow("SELECT * FROM attack_events WHERE id = $1", event_id)
    if not row:
        raise HTTPException(404, "Event not found")

    event = dict(row)
    for field in ("data",):
        if field in event and isinstance(event[field], str):
            try:
                event[field] = json.loads(event[field])
            except (json.JSONDecodeError, TypeError):
                pass

    result = ml.predict(event)
    return MLPredictionResponse(**result)


@router.get("/model-info", response_model=ModelInfoResponse)
async def model_info(ml=Depends(get_ml)):
    if ml is None:
        return ModelInfoResponse()
    info = ml.get_model_info()
    return ModelInfoResponse(
        accuracy=info.get("accuracy", 0),
        per_class_metrics=info.get("per_class_metrics", {}),
        feature_importance=info.get("feature_importance", []),
        classes=info.get("classes", []),
        loaded=info.get("loaded", False),
    )
