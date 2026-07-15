"""Train ML models on attack_events CSV exported from PostgreSQL."""

import csv, json, os, sys, logging, math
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
logger = logging.getLogger("train_csv")

MODEL_DIR = os.path.join(os.path.dirname(__file__), "../ml/models")


def load_events(csv_path: str):
    events = []
    with open(csv_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            for field in ("data", "raw"):
                val = row.get(field, "")
                if isinstance(val, str) and val.strip():
                    try:
                        row[field] = json.loads(val)
                    except (json.JSONDecodeError, TypeError):
                        pass
                elif not val or (isinstance(val, float) and math.isnan(val)):
                    row[field] = "" if field == "raw" else {}
            events.append(row)
    logger.info(f"Loaded {len(events)} events")
    return events


def main():
    events = load_events("/tmp/attack_events.csv")
    logger.info("Extracting features...")
    features_list = []
    skipped = 0
    for i, evt in enumerate(events):
        try:
            feats = extract_features(evt)
            feats["attack_type"] = evt.get("attack_type", "unknown")
            features_list.append(feats)
        except Exception as e:
            skipped += 1
            if skipped <= 3:
                logger.warning(f"Skipping event {i}: {e}")

    logger.info(f"Extracted features: {len(features_list)} (skipped {skipped})")
    df = pd.DataFrame(features_list).fillna(0).replace([np.inf, -np.inf], 0)

    attack_dist = df["attack_type"].value_counts()
    logger.info(f"Attack distribution:\n{attack_dist}")

    if len(df) < 10:
        logger.error("Too few events to train")
        return

    feature_cols = [c for c in df.columns if c != "attack_type"]
    logger.info(f"Using {len(feature_cols)} features")

    X = df[feature_cols].values.astype(np.float64)
    le = LabelEncoder()
    y = le.fit_transform(df["attack_type"].values)

    n_classes = len(le.classes_)
    logger.info(f"Classes ({n_classes}): {le.classes_.tolist()}")

    if n_classes < 2:
        logger.error("Need at least 2 classes to train")
        return

    min_samples = min(np.bincount(y))
    logger.info(f"Min class samples: {min_samples}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    logger.info(f"Train: {len(X_train)}, Test: {len(X_test)}")

    logger.info("Training XGBoost...")
    xgb_model = xgb.XGBClassifier(
        n_estimators=min(300, max(50, len(X_train) // 10)),
        max_depth=6, learning_rate=0.1,
        subsample=0.8, colsample_bytree=0.8,
        objective="multi:softprob", eval_metric="mlogloss",
        n_jobs=-1, random_state=42,
    )
    xgb_model.fit(X_train, y_train, eval_set=[(X_test, y_test)], verbose=False)

    y_pred = xgb_model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    logger.info(f"XGBoost Accuracy: {accuracy:.4f}")

    report = classification_report(y_test, y_pred, target_names=le.classes_, output_dict=True)

    logger.info("Training Isolation Forest...")
    iso_forest = IsolationForest(
        n_estimators=200, contamination=0.05, random_state=42, n_jobs=-1
    )
    iso_forest.fit(X_train)

    logger.info("Creating SHAP explainer...")
    try:
        import shap
        explainer = shap.TreeExplainer(xgb_model)
        shap_values = explainer.shap_values(X_test[:100])
        logger.info("SHAP explainer created")
    except Exception as e:
        logger.warning(f"SHAP explainer failed: {e}")
        explainer = shap_values = None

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
            "f1": round(metrics["f1-score"], 4),
            "support": int(metrics["support"]),
        }

    feature_importance = [
        {"name": feature_cols[i], "importance": round(float(xgb_model.feature_importances_[i]), 6)}
        for i in range(len(feature_cols))
    ]
    top5 = sorted(feature_importance, key=lambda x: x["importance"], reverse=True)[:5]
    for f in top5:
        logger.info(f"  Top feature: {f['name']} = {f['importance']:.4f}")

    model_info = {
        "model_name": "XGBoost Classifier",
        "model_version": "1.0.0",
        "training_date": pd.Timestamp.now().isoformat(),
        "training_dataset": "Live Honeypot Events",
        "n_samples": len(df),
        "training_samples": len(X_train),
        "validation_samples": len(X_test),
        "accuracy": round(float(accuracy), 4),
        "precision": round(float(report["weighted avg"]["precision"]), 4),
        "recall": round(float(report["weighted avg"]["recall"]), 4),
        "f1_score": round(float(report["weighted avg"]["f1-score"]), 4),
        "feature_importance": feature_importance,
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
    logger.info(f"Weighted Avg: P={model_info['precision']:.4f} R={model_info['recall']:.4f} F1={model_info['f1_score']:.4f}")
    logger.info("Per-class metrics:")
    for cls, m in sorted(per_class.items(), key=lambda x: x[1]["support"], reverse=True):
        logger.info(f"  {cls:25s} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f}  n={m['support']}")


if __name__ == "__main__":
    main()
