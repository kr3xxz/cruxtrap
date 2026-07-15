"""Batch-run ML predictions on existing attack events and report results.
Uses vectorized batch inference for performance.
"""
import json
import os
import sys
import time
from collections import Counter

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ml.classifier import MLClassifier
from ml.features import extract_features


def main():
    ml = MLClassifier()
    ml.load_models()
    if not ml._loaded:
        print("ML model not loaded — train first with python -m ml.train")
        return

    raw = open("/tmp/events.json").read().strip()
    if not raw:
        print("No events found in /tmp/events.json")
        return

    try:
        events = json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"Failed to parse JSON: {e}")
        return

    print(f"Read {len(events)} events from PostgreSQL", flush=True)

    # Phase 1: extract features for all events
    print("Extracting features...", flush=True)
    t0 = time.time()
    feature_vectors = []
    valid_events = []
    errors = 0
    error_details = []

    for i, event in enumerate(events):
        try:
            if isinstance(event.get("data"), str):
                try:
                    event["data"] = json.loads(event["data"])
                except (json.JSONDecodeError, TypeError):
                    event["data"] = {}
            elif event.get("data") is None:
                event["data"] = {}

            if event.get("raw") is None:
                event["raw"] = ""

            features = extract_features(event)
            vector = [features.get(name, 0.0) for name in ml.feature_names]
            feature_vectors.append(vector)
            valid_events.append(event)
        except Exception as e:
            errors += 1
            if errors <= 5:
                error_details.append(f"  Error on event {event.get('id', '?')}: {e}")

        if (i + 1) % 500 == 0:
            print(f"  Extracted {i+1}/{len(events)}...", flush=True)

    feat_time = time.time() - t0
    print(f"Feature extraction: {feat_time:.1f}s for {len(valid_events)} events", flush=True)

    # Phase 2: vectorized batch prediction
    print("Running batch ML prediction...", flush=True)
    t0 = time.time()
    X = np.array(feature_vectors, dtype=np.float64)

    xgb_proba = ml.xgb.predict_proba(X)
    xgb_pred = ml.xgb.predict(X)
    anomaly_scores = ml.iso_forest.score_samples(X)
    anomaly_pred = ml.iso_forest.predict(X)

    pred_time = time.time() - t0
    print(f"Batch inference: {pred_time:.1f}s for {len(valid_events)} events", flush=True)

    # Phase 3: build results
    attack_types = Counter()
    confidences = []

    for i, event in enumerate(valid_events):
        attack_type = ml.label_encoder.inverse_transform([xgb_pred[i]])[0]
        confidence = float(max(xgb_proba[i]))
        attack_types[attack_type] += 1
        confidences.append(confidence)

    avg_conf = sum(confidences) / len(confidences) if confidences else 0
    total_time = feat_time + pred_time
    stats = {
        "total_events": len(events),
        "valid_events": len(valid_events),
        "errors": errors,
        "attack_type_distribution": dict(attack_types.most_common()),
        "average_confidence": round(avg_conf, 4),
        "min_confidence": round(min(confidences), 4) if confidences else 0,
        "max_confidence": round(max(confidences), 4) if confidences else 0,
        "feature_extraction_seconds": round(feat_time, 2),
        "batch_inference_seconds": round(pred_time, 2),
        "total_seconds": round(total_time, 2),
    }

    with open("/tmp/ml_batch_results.json", "w") as f:
        json.dump(stats, f, indent=2)

    print(json.dumps(stats, indent=2))
    if error_details:
        print("\nErrors encountered:")
        for ed in error_details:
            print(ed)
        if errors > 5:
            print(f"  ... and {errors - 5} more errors")


if __name__ == "__main__":
    main()


if __name__ == "__main__":
    main()
