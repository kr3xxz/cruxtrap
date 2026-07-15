"""Retrain ML models on actual attack_events from PostgreSQL."""

import asyncio, json, os, sys, logging
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, accuracy_score
import xgboost as xgb

from ml.features import extract_features

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("train_live")

MODEL_DIR = os.path.join(os.path.dirname(__file__), "../ml/models")


async def fetch_events():
    import asyncpg
    dsn = os.environ.get("DATABASE_URL", "postgresql://cruxtrap:change-me@localhost:5432/cruxtrap")
    conn = await asyncpg.connect(dsn)
    rows = await conn.fetch("SELECT * FROM attack_events ORDER BY timestamp DESC")
    await conn.close()
    return [dict(r) for r in rows]


def extract_features_batch(events):
    features_list = []
    skipped = 0
    for i, evt in enumerate(events):
        try:
            feats = extract_features(evt)
            feats["attack_type"] = evt.get("attack_type", "unknown")
            feats["src_ip"] = evt.get("src_ip", "")
            features_list.append(feats)
        except Exception as e:
            skipped += 1
            if skipped <= 3:
                logger.warning(f"Skipping event {evt.get('id', i)}: {e}")
    logger.info(f"Extracted features: {len(features_list)} (skipped {skipped})")
    return pd.DataFrame(features_list)


async def main():
    logger.info("Fetching events from PostgreSQL...")
    events = await fetch_events()
    logger.info(f"Fetched {len(events)} events")

    df = extract_features_batch(events)
    df = df.fillna(0)

    attack_dist = df["attack_type"].value_counts()
    logger.info(f"Attack distribution:\n{attack_dist}")

    feature_cols = [c for c in df.columns if c not in ("attack_type", "event_id", "src_ip")]
    logger.info(f"Using {len(feature_cols)} features")

    X = df[feature_cols].values
    le = LabelEncoder()
    y = le.fit_transform(df["attack_type"].values)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    logger.info(f"Train: {len(X_train)}, Test: {len(X_test)}")

    # ─── XGBoost ──────────────────────────────────────────
    logger.info("Training XGBoost...")
    xgb_model = xgb.XGBClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        eval_metric="mlogloss",
        n_jobs=-1,
        random_state=42,
    )
    xgb_model.fit(X_train, y_train, eval_set=[(X_test, y_test)], verbose=False)

    y_pred = xgb_model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    logger.info(f"XGBoost Accuracy: {accuracy:.4f}")

    report = classification_report(y_test, y_pred, target_names=le.classes_, output_dict=True)

    # ─── Isolation Forest ─────────────────────────────────
    logger.info("Training Isolation Forest...")
    iso_forest = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso_forest.fit(X_train)

    # ─── SHAP Explainer ───────────────────────────────────
    logger.info("Creating SHAP explainer...")
    try:
        import shap
        explainer = shap.TreeExplainer(xgb_model)
        shap_values = explainer.shap_values(X_test[:100])
    except Exception as e:
        logger.warning(f"SHAP explainer failed: {e}")
        explainer = None
        shap_values = None

    # ─── Save ─────────────────────────────────────────────
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(xgb_model, os.path.join(MODEL_DIR, "xgboost_model.pkl"))
    joblib.dump(iso_forest, os.path.join(MODEL_DIR, "isolation_forest.pkl"))
    joblib.dump(le, os.path.join(MODEL_DIR, "label_encoder.pkl"))
    joblib.dump(feature_cols, os.path.join(MODEL_DIR, "feature_names.pkl"))
    if explainer:
        joblib.dump(explainer, os.path.join(MODEL_DIR, "shap_explainer.pkl"))
        joblib.dump(shap_values, os.path.join(MODEL_DIR, "shap_values.pkl"))

    per_class = {}
    for cls_name, metrics in report.items():
        if cls_name in ("accuracy", "macro avg", "weighted avg"):
            continue
        per_class[cls_name] = {
            "precision": round(metrics["precision"], 4),
            "recall": round(metrics["recall"], 4),
            "f1": round(metrics["f1"], 4),
            "support": int(metrics["support"]),
        }

    model_info = {
        "model_name": "XGBoost Classifier",
        "model_version": "1.0.0",
        "training_date": pd.Timestamp.now().isoformat(),
        "training_dataset": "Live Honeypot Events",
        "n_samples": len(df),
        "training_samples": len(X_train),
        "validation_samples": len(X_test),
        "accuracy": round(float(accuracy), 4),
        "feature_importance": [
            {"name": feature_cols[i], "importance": round(float(xgb_model.feature_importances_[i]), 6)}
            for i in range(len(feature_cols))
        ],
        "per_class_metrics": per_class,
        "classes": le.classes_.tolist(),
        "loaded": True,
        "model_type": "xgboost",
        "anomaly_ratio": 0.05,
    }

    with open(os.path.join(MODEL_DIR, "model_info.json"), "w") as f:
        json.dump(model_info, f, indent=2, default=str)

    logger.info(f"Models saved to {MODEL_DIR}")
    logger.info(f"Accuracy: {accuracy:.4f}")
    logger.info(f"Classes: {le.classes_.tolist()}")
    logger.info(f"Features: {len(feature_cols)}")


if __name__ == "__main__":
    asyncio.run(main())
