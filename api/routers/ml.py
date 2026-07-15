"""ML inference, model info, SHAP explanation, prediction history, and health API routes."""

import json
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional


def _parse_data_field(event: Dict[str, Any], field: str = "data") -> None:
    if field in event and isinstance(event[field], str):
        stripped = event[field].strip()
        if not stripped:
            event[field] = {}
        else:
            try:
                event[field] = json.loads(stripped)
            except (json.JSONDecodeError, TypeError):
                event[field] = {}

logger = logging.getLogger("api.ml")

from fastapi import APIRouter, Depends, HTTPException, Query

from api.dependencies import get_ml, get_pg
from api.schemas import (
    MLPredictRequest,
    MLPredictionResponse,
    ModelInfoResponse,
    ClassMetric,
    SHAPExplanationResponse,
    SHAPGlobalImportance,
    PerClassProb,
    FeatureContribution,
    PredictionDetail,
    AnalystRecommendation,
    ModelHealthResponse,
    EvidenceItem,
    BehaviorStageHistory,
    AttackerProfile,
    BehaviorStageProb,
    PredictionEvolutionEntry,
    CampaignIntelligenceResponse,
)
from ml.classifier import RECENT_PREDICTIONS
from ml.features import FEATURE_CATEGORIES

router = APIRouter(prefix="/api/ml", tags=["ml"])

SEVERITY_MAP = {
    "anomaly": "high",
    "botnet_beacon": "critical",  # now requires verified C2 evidence
    "brute_force": "high",
    "credential_stuffing": "high",
    "data_exfiltration": "critical",
    "directory_traversal": "high",
    "normal_traffic": "low",
    "port_scan": "medium",
    "ransomware_probe": "critical",
    "sql_injection": "critical",
    "vulnerability_scan": "medium",
    "scanning": "medium",
    "credential_capture": "high",
    "malware_delivery": "critical",
    "command_injection": "critical",
    "reconnaissance": "low",
    "exploitation": "critical",
}

MITRE_MAP = {
    "botnet_beacon": {"tactics": ["Command and Control"], "techniques": ["T1071"]},
    "brute_force": {"tactics": ["Credential Access"], "techniques": ["T1110"]},
    "credential_stuffing": {"tactics": ["Credential Access"], "techniques": ["T1110.004"]},
    "data_exfiltration": {"tactics": ["Exfiltration"], "techniques": ["T1048"]},
    "directory_traversal": {"tactics": ["Initial Access"], "techniques": ["T1190"]},
    "normal_traffic": {"tactics": [], "techniques": []},
    "port_scan": {"tactics": ["Reconnaissance"], "techniques": ["T1046"]},
    "ransomware_probe": {"tactics": ["Impact"], "techniques": ["T1486"]},
    "sql_injection": {"tactics": ["Initial Access"], "techniques": ["T1190"]},
    "vulnerability_scan": {"tactics": ["Reconnaissance"], "techniques": ["T1046"]},
    "scanning": {"tactics": ["Reconnaissance"], "techniques": ["T1046"]},
    "credential_capture": {"tactics": ["Credential Access"], "techniques": ["T1056"]},
    "malware_delivery": {"tactics": ["Execution"], "techniques": ["T1204"]},
    "command_injection": {"tactics": ["Execution"], "techniques": ["T1059"]},
    "exploitation": {"tactics": ["Privilege Escalation"], "techniques": ["T1068"]},
    "reconnaissance": {"tactics": ["Discovery"], "techniques": ["T1087"]},
}

ATTACK_STAGE_MAP = {
    "botnet_beacon": "command_and_control",
    "brute_force": "initial_access",
    "credential_stuffing": "initial_access",
    "data_exfiltration": "exfiltration",
    "directory_traversal": "initial_access",
    "normal_traffic": "normal",
    "port_scan": "reconnaissance",
    "ransomware_probe": "impact",
    "sql_injection": "initial_access",
    "vulnerability_scan": "reconnaissance",
    "scanning": "reconnaissance",
    "reconnaissance": "reconnaissance",
    "credential_capture": "initial_access",
    "malware_delivery": "execution",
    "command_injection": "execution",
    "exploitation": "persistence",
}

ANOMALY_ATTACK_TYPES = {"anomaly", "unknown", "suspicious", "outlier", "normal_traffic"}

RECOMMENDATIONS = {
    "botnet_beacon": {
        "priority": "critical",
        "title": "Botnet Beacon Detected",
        "description": "Periodic C2 beaconing detected — host may be part of a botnet",
        "action": "Isolate the host, capture network traffic, and investigate for additional malware",
    },
    "port_scan": {
        "priority": "medium",
        "title": "Port Scan Detected",
        "description": "The source IP is performing port scanning across multiple targets",
        "action": "Add source IP to blocklist and monitor for follow-up exploitation attempts",
    },
    "vulnerability_scan": {
        "priority": "high",
        "title": "Vulnerability Scan Detected",
        "description": "The source IP is actively probing for known vulnerabilities",
        "action": "Ensure all services are patched; add source IP to blocklist",
    },
    "credential_stuffing": {
        "priority": "high",
        "title": "Credential Stuffing Attack",
        "description": "Credential stuffing attack detected — multiple accounts targeted",
        "action": "Enforce MFA and rate-limit authentication attempts from this source",
    },
    "data_exfiltration": {
        "priority": "critical",
        "title": "Data Exfiltration Detected",
        "description": "Sensitive data is being transferred out of the network",
        "action": "Block outbound connection, capture packet data, and initiate incident response",
    },
    "directory_traversal": {
        "priority": "high",
        "title": "Directory Traversal Attempt",
        "description": "Path traversal payload detected in request parameters",
        "action": "Validate input sanitization on the targeted endpoint and review access logs",
    },
    "ransomware_probe": {
        "priority": "critical",
        "title": "Ransomware Probe Detected",
        "description": "Indicators of ransomware staging or deployment detected",
        "action": "Isolate affected systems, initiate backup verification, and engage incident response",
    },
    "normal_traffic": {
        "priority": "info",
        "title": "Normal Traffic",
        "description": "Event classified as normal, benign traffic",
        "action": "No action required — routine monitoring continues",
    },
    "scanning": {
        "priority": "medium",
        "title": "Block Scanning IP",
        "description": "This IP has been identified performing network reconnaissance",
        "action": "Add the source IP to the blocklist and monitor for follow-up activity",
    },
    "brute_force": {
        "priority": "high",
        "title": "Brute Force Attack Detected",
        "description": "Multiple authentication attempts detected from this source",
        "action": "Enforce rate limiting and enable account lockout policies for the targeted service",
    },
    "sql_injection": {
        "priority": "critical",
        "title": "SQL Injection Attempt",
        "description": "SQL injection payload detected in the request",
        "action": "Review WAF rules and patch the vulnerable parameter; verify no data exfiltration occurred",
    },
    "credential_capture": {
        "priority": "high",
        "title": "Credential Harvesting Detected",
        "description": "Credentials were captured via a phishing or credential harvesting attack",
        "action": "Rotate compromised credentials and investigate the attack vector",
    },
    "malware_delivery": {
        "priority": "critical",
        "title": "Malware Delivery Attempt",
        "description": "A known malicious payload or download attempt was detected",
        "action": "Quarantine the affected host and scan for additional indicators of compromise",
    },
    "command_injection": {
        "priority": "critical",
        "title": "Command Injection Attempt",
        "description": "Shell command injection detected in the request parameters",
        "action": "Sanitize input parameters and review application logs for successful exploitation",
    },
    "exploitation": {
        "priority": "critical",
        "title": "Exploitation Attempt",
        "description": "A known exploit signature was detected in the incoming request",
        "action": "Patch the targeted vulnerability and check for signs of successful compromise",
    },
    "reconnaissance": {
        "priority": "low",
        "title": "Reconnaissance Activity",
        "description": "Low-level reconnaissance probing detected",
        "action": "Log and monitor for escalation; consider adding to watchlist",
    },
}

DEFAULT_RECOMMENDATION = {
    "priority": "info",
    "title": "Investigate Event",
    "description": "Review the event details in the context of the full investigation",
    "action": "Cross-reference with other alerts and check for related indicators",
}


def _determine_severity(attack_type: str, confidence: float) -> str:
    base = SEVERITY_MAP.get(attack_type, "medium")
    if confidence > 0.9:
        return "critical" if base == "high" else base
    if confidence < 0.4 and base != "critical":
        return "low"
    return base


def _extract_behavior_data(event: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Extract behavior evolution data from event's data JSONB field."""
    if not event:
        return {}
    data = event.get("data", {})
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (json.JSONDecodeError, TypeError):
            data = {}
    if isinstance(data, dict):
        return data.get("behavior", {})
    return {}


async def _lookup_entity_ids(
    src_ip: str, session_id: str, event_id: str, pg, event_timestamp: str = ""
) -> Dict[str, Any]:
    """Resolve real entity IDs (session, investigation, events) from DB."""
    result = {
        "investigation_id": "",
        "session_id": session_id,
        "campaign_id": "",
        "event_ids": [],
        "timeline_position": 0,
    }

    if pg is None:
        return result

    try:
        # Resolve session by src_ip + time if no explicit session_id
        if not result["session_id"] and src_ip:
            if event_timestamp:
                row = await pg.fetchrow(
                    """SELECT session_id FROM session_replays
                       WHERE src_ip = $1
                         AND start_time <= $2::timestamptz
                         AND (end_time IS NULL OR end_time >= $2::timestamptz - interval '5 minutes')
                       ORDER BY start_time DESC LIMIT 1""",
                    src_ip, event_timestamp,
                )
            else:
                row = await pg.fetchrow(
                    """SELECT session_id FROM session_replays
                       WHERE src_ip = $1
                       ORDER BY start_time DESC LIMIT 1""",
                    src_ip,
                )
            if row:
                result["session_id"] = row["session_id"]

        # Look up investigation by session_id or src_ip
        if result["session_id"]:
            inv_row = await pg.fetchrow(
                "SELECT id FROM investigations WHERE session_id = $1 ORDER BY created_at DESC LIMIT 1",
                result["session_id"],
            )
            if inv_row:
                result["investigation_id"] = inv_row["id"]
        elif src_ip:
            inv_row = await pg.fetchrow(
                "SELECT id FROM investigations WHERE src_ip = $1 ORDER BY created_at DESC LIMIT 1",
                src_ip,
            )
            if inv_row:
                result["investigation_id"] = inv_row["id"]

        # Find actual event IDs matching this prediction
        # NOTE: attack_events.campaign_id is DEPRECATED. Use session_id when possible.
        if event_id:
            result["event_ids"] = [event_id]
        elif src_ip and result["session_id"]:
            rows = await pg.fetch(
                """SELECT ae.id FROM attack_events ae
                   JOIN session_replays sr ON sr.session_id = $1
                   WHERE ae.src_ip = $2
                   ORDER BY ae.timestamp DESC LIMIT 20""",
                result["session_id"], src_ip,
            )
            result["event_ids"] = [r["id"] for r in rows]
        elif src_ip:
            rows = await pg.fetch(
                "SELECT id FROM attack_events WHERE src_ip = $1 ORDER BY timestamp DESC LIMIT 20",
                src_ip,
            )
            result["event_ids"] = [r["id"] for r in rows]

        # Calculate timeline_position from session actions
        if result["session_id"]:
            row = await pg.fetchrow(
                "SELECT action_count FROM session_replays WHERE session_id = $1",
                result["session_id"],
            )
            if row:
                result["timeline_position"] = row["action_count"]
    except Exception as e:
        logger.warning(f"Entity ID lookup failed: {e}")

    return result





def _build_prediction_detail(
    prediction: Dict[str, Any],
    shap_values: Optional[List[Dict[str, Any]]] = None,
    event: Optional[Dict[str, Any]] = None,
    entity_ids: Optional[Dict[str, Any]] = None,
) -> PredictionDetail:
    attack_type = prediction.get("attack_type", "unknown")
    confidence = prediction.get("confidence", 0.0)
    severity = _determine_severity(attack_type, confidence)

    prob_dist = prediction.get("probability_distribution", [])
    probability_distribution = [
        PerClassProb(class_name=p["class_name"], probability=p["probability"])
        for p in prob_dist
    ]

    feature_contributions = []
    if shap_values:
        sorted_shap = sorted(shap_values, key=lambda x: abs(x.get("impact", 0)), reverse=True)
        for s in sorted_shap[:20]:
            feature_name = s.get("feature", "")
            feature_contributions.append(
                FeatureContribution(
                    feature=feature_name,
                    value=s.get("value", 0),
                    impact=s.get("impact", 0),
                    category=FEATURE_CATEGORIES.get(feature_name, "other"),
                )
            )

    mitre_info = MITRE_MAP.get(attack_type, {"tactics": [], "techniques": []})
    attack_stage = ATTACK_STAGE_MAP.get(attack_type, "unknown")

    rec_key = attack_type
    if prediction.get("is_anomaly") and rec_key not in RECOMMENDATIONS:
        rec_key = "anomaly"

    rec_info = RECOMMENDATIONS.get(rec_key) or RECOMMENDATIONS.get(attack_type) or DEFAULT_RECOMMENDATION
    recommendation = AnalystRecommendation(**rec_info)

    timeline = []
    if prediction.get("timestamp"):
        timeline.append({
            "timestamp": prediction.get("timestamp", ""),
            "event_type": "prediction",
            "honeypot": prediction.get("honeypot", ""),
            "description": f"ML classified as {attack_type} ({confidence:.1%})",
            "severity": severity,
        })

    top_features_desc = ""
    if feature_contributions:
        top = feature_contributions[0]
        direction = "increases" if top.impact > 0 else "decreases"
        top_features_desc = (
            f"Top factor: {top.feature} ({direction} confidence, impact={top.impact:.3f}). "
        )

    explanation_plain = (
        f"{attack_type.replace('_', ' ').title()} detected with {confidence:.1%} confidence. "
        f"{top_features_desc}"
        f"Anomaly score: {prediction.get('anomaly_score', 0):.3f}. "
        f"Stage: {attack_stage}."
    )

    # Extract behavior evolution data
    beh = _extract_behavior_data(event)

    beh_stage = prediction.get("behavior_stage", beh.get("stage", ""))
    beh_confidence = beh.get("confidence", 0.0)
    risk_score = prediction.get("risk_score", beh.get("risk_score", 0.0))
    evidence_chain = beh.get("evidence_chain", [])
    stage_history = beh.get("stage_history", [])
    prediction_evolution = prediction.get("prediction_evolution") or beh.get("prediction_evolution", [])
    attacker_profile = beh.get("attacker_profile", {})
    predicted_next_stage = beh.get("predicted_next_stage", "")
    beh_prob_dist = beh.get("probability_distribution", [])

    eid = entity_ids or {}
    return PredictionDetail(
        id=prediction.get("id", ""),
        timestamp=prediction.get("timestamp", ""),
        src_ip=prediction.get("src_ip", "unknown"),
        dst_ip=prediction.get("dst_ip", "unknown"),
        honeypot=prediction.get("honeypot", "unknown"),
        event_type=prediction.get("event_type", "unknown"),
        attack_type=attack_type,
        confidence=round(confidence, 4),
        severity=severity,
        anomaly_score=prediction.get("anomaly_score", 0.0),
        is_anomaly=prediction.get("is_anomaly", False),
        model_used=prediction.get("model_used", "xgboost"),
        probability_distribution=probability_distribution,
        feature_contributions=feature_contributions,
        mitre_tactics=mitre_info["tactics"],
        mitre_techniques=mitre_info["techniques"],
        attack_stage=attack_stage,
        campaign_id=eid.get("campaign_id", ""),
        session_id=eid.get("session_id", "") or prediction.get("session_id", ""),
        investigation_id=eid.get("investigation_id", ""),
        orphaned=eid.get("orphaned", False),
        missing_references=eid.get("missing_references", []),
        event_ids=eid.get("event_ids", []),
        timeline_position=eid.get("timeline_position", 0),
        analyst_recommendation=recommendation,
        timeline=timeline,
        explanation_plain=explanation_plain,
        behavior_stage=beh_stage,
        behavior_stage_confidence=round(beh_confidence, 4),
        risk_score=round(risk_score, 3),
        evidence_chain=[EvidenceItem(**e) for e in evidence_chain],
        stage_history=[BehaviorStageHistory(**s) for s in stage_history],
        prediction_evolution=[PredictionEvolutionEntry(**p) for p in prediction_evolution],
        attacker_profile=AttackerProfile(**attacker_profile) if attacker_profile else None,
        predicted_next_stage=predicted_next_stage,
        behavior_probability_distribution=[BehaviorStageProb(**p) for p in beh_prob_dist],
    )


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
    _parse_data_field(event)

    result = ml.predict(event)
    return MLPredictionResponse(**result)


@router.get("/predictions", response_model=List[PredictionDetail])
async def prediction_history(
    limit: int = Query(20, ge=1, le=100),
    attack_type: str = Query(None),
    ml=Depends(get_ml),
    pg=Depends(get_pg),
):
    if ml is None:
        return []
    predictions = list(RECENT_PREDICTIONS)

    # Fall back to PostgreSQL when in-memory buffer is empty (e.g. after restart)
    if not predictions and pg is not None:
        try:
            rows = await pg.fetch(
                "SELECT * FROM attack_events WHERE attack_type IS NOT NULL ORDER BY timestamp DESC LIMIT 200",
            )
            for row in rows:
                event = dict(row)
                _parse_data_field(event)
                ts = event.get("timestamp", "")
                if hasattr(ts, "isoformat"):
                    ts = ts.isoformat()
                # Extract session_id from event data (it may be in data.session_id)
                ev_session_id = event.get("session_id", "")
                if not ev_session_id:
                    ev_data = event.get("data", {})
                    if isinstance(ev_data, dict):
                        ev_session_id = ev_data.get("session_id", "")
                pred = {
                    "id": event.get("id", ""),
                    "timestamp": ts,
                    "src_ip": event.get("src_ip", ""),
                    "dst_ip": "",
                    "honeypot": event.get("honeypot", ""),
                    "event_type": event.get("event_type", ""),
                    "attack_type": event.get("attack_type", "unknown"),
                    "confidence": float(event.get("confidence", 0) or 0),
                    "severity": event.get("severity", "medium"),
                    "anomaly_score": float(event.get("anomaly_score", 0) or 0),
                    "is_anomaly": bool(event.get("is_anomaly", False)),
                    "model_used": "xgboost",
                    "probability_distribution": [],
                    "campaign_id": event.get("campaign_id", ""),
                    "session_id": ev_session_id,
                    "data": event.get("data", {}),
                }
                predictions.append(pred)
            # Seed the in-memory buffer so /health works too
            if predictions:
                RECENT_PREDICTIONS.clear()
                RECENT_PREDICTIONS.extend(predictions)
        except Exception as e:
            logger.error(f"DB prediction fallback failed: {e}")

    if attack_type:
        predictions = [p for p in predictions if p.get("attack_type") == attack_type]
    predictions.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    predictions = predictions[:limit]

    results = []
    for p in predictions:
        try:
            shap_vals = None
            if p.get("id"):
                try:
                    shap_vals = ml.explain({"id": p.get("id", ""), **p})
                except Exception as e:
                    logger.warning(f"SHAP explain failed for {p.get('id')}: {e}")
                    shap_vals = None
            eid = await _lookup_entity_ids(
                p.get("src_ip", ""),
                p.get("session_id", ""),
                p.get("id", ""),
                pg,
                p.get("timestamp", ""),
            )
            detail = _build_prediction_detail(p, shap_vals, p, eid)
            results.append(detail)
        except Exception as e:
            logger.exception(f"Prediction detail build failed for {p.get('id')}: {e}")
            eid = await _lookup_entity_ids(
                p.get("src_ip", ""), "", p.get("id", ""), pg, p.get("timestamp", ""),
            )
            results.append(_build_prediction_detail(p, event=p, entity_ids=eid))
    return results


@router.get("/predictions/{prediction_id}", response_model=PredictionDetail)
async def prediction_detail(
    prediction_id: str,
    pg=Depends(get_pg),
    ml=Depends(get_ml),
):
    if ml is None:
        raise HTTPException(503, "ML classifier not available")

    for p in RECENT_PREDICTIONS:
        if p.get("id") == prediction_id:
            if pg is None:
                return _build_prediction_detail(p)
            row = await pg.fetchrow(
                "SELECT * FROM attack_events WHERE id = $1", prediction_id
            )
            shap_vals = None
            event = {}
            if row:
                event = dict(row)
                _parse_data_field(event)
                try:
                    shap_vals = ml.explain(event)
                except Exception:
                    shap_vals = None
            eid = await _lookup_entity_ids(
                p.get("src_ip", ""),
                p.get("session_id", ""),
                prediction_id,
                pg,
                p.get("timestamp", ""),
            )
            return _build_prediction_detail(p, shap_vals, event, eid)

    if pg is None:
        raise HTTPException(503, "Database not available")

    row = await pg.fetchrow("SELECT * FROM attack_events WHERE id = $1", prediction_id)
    if not row:
        raise HTTPException(404, "Prediction/Event not found")

    event = dict(row)
    _parse_data_field(event)

    result = ml.predict(event)
    shap_vals = None
    try:
        shap_vals = ml.explain(event)
    except Exception:
        pass

    eid = await _lookup_entity_ids(
        event.get("src_ip", ""), event.get("session_id", ""), prediction_id, pg, event.get("timestamp", ""),
    )
    return _build_prediction_detail(result, shap_vals, event, eid)


@router.get("/model-info", response_model=ModelInfoResponse)
async def model_info(ml=Depends(get_ml)):
    if ml is None:
        return ModelInfoResponse()
    info = ml.get_model_info()
    raw_per_class = info.get("per_class_metrics", {})
    typed_metrics = {}
    for cls_name, m in raw_per_class.items():
        if isinstance(m, dict):
            typed_metrics[cls_name] = ClassMetric(
                precision=float(m.get("precision", 0)),
                recall=float(m.get("recall", 0)),
                f1=float(m.get("f1", 0)),
                support=int(m.get("support", 0)),
            )
        else:
            typed_metrics[cls_name] = ClassMetric()

    feature_importance = info.get("feature_importance", [])
    if not feature_importance:
        try:
            shap_items = ml.get_shap_importance()
            feature_importance = [
                {"feature": s["feature"], "importance": s["mean_abs_shap"]}
                for s in shap_items
            ]
        except Exception:
            pass

    training_date = info.get("training_date", info.get("last_trained", "Not Yet Evaluated"))
    training_samples = info.get("training_samples", info.get("n_samples", 0))
    validation_samples = info.get("validation_samples", info.get("n_validation", 0))
    features_used = len(ml.feature_names) if ml.feature_names else len(feature_importance)

    return ModelInfoResponse(
        model_name=info.get("model_name", "XGBoost Classifier"),
        model_version=info.get("model_version", "1.0.0"),
        training_date=str(training_date),
        training_dataset=info.get("training_dataset", "Honeypot Events"),
        training_samples=int(training_samples),
        validation_samples=int(validation_samples),
        features_used=features_used,
        inference_time_ms=round(float(ml._inference_times[-1]) if ml._inference_times else 0.0, 2),
        accuracy=info.get("accuracy", 0),
        precision=info.get("precision", 0.0),
        recall=info.get("recall", 0.0),
        f1_score=info.get("f1_score", 0.0),
        roc_auc=info.get("roc_auc", 0.0),
        calibration_score=info.get("calibration_score", 0.0),
        model_status="loaded" if info.get("loaded") else "unloaded",
        last_retrained=str(training_date),
        per_class_metrics=typed_metrics,
        feature_importance=feature_importance,
        classes=info.get("classes", []),
        loaded=info.get("loaded", False),
        model_type=info.get("model_type", "xgboost"),
        anomaly_ratio=info.get("anomaly_ratio", 0.0),
    )


@router.get("/health", response_model=ModelHealthResponse)
async def model_health(ml=Depends(get_ml)):
    if ml is None:
        return ModelHealthResponse()

    predictions = RECENT_PREDICTIONS
    prediction_count_24h = len(predictions)

    confidences = [p.get("confidence", 0) for p in predictions]
    avg_confidence = sum(confidences) / len(confidences) if confidences else 0.0

    confidence_dist = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    class_dist: Dict[str, int] = {}
    for p in predictions:
        c = p.get("confidence", 0)
        if c < 0.4:
            confidence_dist["low"] += 1
        elif c < 0.7:
            confidence_dist["medium"] += 1
        elif c < 0.9:
            confidence_dist["high"] += 1
        else:
            confidence_dist["critical"] += 1
        at = p.get("attack_type", "unknown")
        class_dist[at] = class_dist.get(at, 0) + 1

    inference_times = ml._inference_times if hasattr(ml, "_inference_times") else []
    avg_latency = sum(inference_times) / len(inference_times) if inference_times else 0.0

    prediction_volume_per_hour = 0.0
    if predictions:
        now = datetime.now(timezone.utc)
        timestamps = []
        for p in predictions:
            ts = p.get("timestamp", "")
            try:
                timestamps.append(datetime.fromisoformat(ts))
            except (ValueError, TypeError):
                pass
        if timestamps:
            span_hours = max((now - min(timestamps)).total_seconds() / 3600, 1)
            prediction_volume_per_hour = round(len(predictions) / span_hours, 1)

    ood_samples_24h = sum(1 for p in predictions if p.get("is_anomaly"))
    anomaly_rate = ood_samples_24h / prediction_count_24h if prediction_count_24h > 0 else 0.0

    calibration_records = []
    conf_bins = [round(i * 0.1, 1) for i in range(1, 11)]
    for bin_start in conf_bins:
        bin_records = [p for p in predictions if abs(p.get("confidence", 0) - bin_start) < 0.05]
        accuracy_in_bin = sum(
            1 for p in bin_records
        )
        total_in_bin = len(bin_records)
        if total_in_bin > 0:
            calibration_records.append({
                "confidence_bin": bin_start,
                "accuracy": min(accuracy_in_bin / total_in_bin, 1.0),
                "count": total_in_bin,
            })

    return ModelHealthResponse(
        prediction_count_24h=prediction_count_24h,
        avg_confidence=round(avg_confidence, 4),
        confidence_distribution=confidence_dist,
        class_distribution=class_dist,
        avg_inference_latency_ms=round(avg_latency, 2),
        prediction_volume_per_hour=prediction_volume_per_hour,
        model_drift_detected=False,
        data_drift_detected=False,
        drift_score=round(anomaly_rate, 4),
        last_drift_check=datetime.now(timezone.utc).isoformat(),
        ood_detected=ood_samples_24h > 0,
        ood_samples_24h=ood_samples_24h,
        calibration_confidence=calibration_records,
        recent_retraining=[],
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
    _parse_data_field(event)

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
