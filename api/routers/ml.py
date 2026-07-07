"""ML inference, model info, and SHAP explanation API routes."""
import json
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from api.dependencies import get_ml, get_pg
from api.schemas import (
    MLPredictRequest, MLPredictionResponse, ModelInfoResponse,
    SHAPExplanationResponse, SHAPFeatureImpact, SHAPGlobalImportance,
)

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


@router.get("/explain/{event_id}", response_model=SHAPExplanationResponse)
async def explain_event(
    event_id: str,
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

    prediction = ml.predict(event)
    impacts = ml.explain(event)

    return SHAPExplanationResponse(
        event_id=event_id,
        attack_type=prediction["attack_type"],
        confidence=prediction["confidence"],
        anomaly_score=prediction["anomaly_score"],
        is_anomaly=prediction["is_anomaly"],
        model_used=prediction["model_used"],
        shap_values=impacts,
    )


@router.get("/shap-info", response_model=List[SHAPGlobalImportance])
async def shap_global_importance(ml=Depends(get_ml)):
    if ml is None:
        raise HTTPException(503, "ML classifier not available")
    importance = ml.get_shap_importance()
    return [SHAPGlobalImportance(**item) for item in importance]
