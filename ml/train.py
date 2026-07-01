"""Train Random Forest + Isolation Forest with SHAP feature importance."""
import os
import json
import logging
from typing import Dict, Any, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    precision_recall_fscore_support
)
from sklearn.preprocessing import LabelEncoder
import joblib

from ml.dataset import generate_dataset_with_features

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ml.train")

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")
os.makedirs(MODEL_DIR, exist_ok=True)


def train_models(data_path: str = None, n_samples: int = 10000) -> Dict[str, Any]:
    if data_path and os.path.exists(data_path):
        logger.info(f"Loading dataset from {data_path}")
        df = pd.read_csv(data_path)
    else:
        logger.info(f"Generating {n_samples} synthetic samples...")
        df = generate_dataset_with_features(n_samples)

    logger.info(f"Dataset shape: {df.shape}")
    logger.info(f"Attack distribution:\n{df['attack_type'].value_counts()}")

    # Prepare features
    feature_cols = [c for c in df.columns if c not in (
        "attack_type", "event_id", "src_ip"
    )]
    X = df[feature_cols].fillna(0).values
    le = LabelEncoder()
    y = le.fit_transform(df["attack_type"].values)

    logger.info(f"Features: {len(feature_cols)}")
    logger.info(f"Classes: {le.classes_}")

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # ─── Random Forest Classifier ────────────────────────────────
    logger.info("Training Random Forest...")
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    rf.fit(X_train, y_train)

    y_pred = rf.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=le.classes_, output_dict=True)

    logger.info(f"Random Forest Accuracy: {accuracy:.4f}")
    logger.info("\n" + classification_report(y_test, y_pred, target_names=le.classes_))

    # Per-class metrics
    precision, recall, f1, support = precision_recall_fscore_support(
        y_test, y_pred, average=None, labels=range(len(le.classes_))
    )
    per_class = {}
    for i, cls in enumerate(le.classes_):
        per_class[cls] = {
            "precision": float(precision[i]),
            "recall": float(recall[i]),
            "f1": float(f1[i]),
            "support": int(support[i]),
        }

    # ─── Isolation Forest (Anomaly Detection) ──────────────────
    logger.info("Training Isolation Forest...")
    iso_forest = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42,
        n_jobs=-1,
    )
    iso_forest.fit(X_train)

    anomaly_pred = iso_forest.predict(X_test)
    anomaly_ratio = (anomaly_pred == -1).mean()
    logger.info(f"Isolation Forest anomaly ratio: {anomaly_ratio:.4f}")

    # ─── Feature Importance ──────────────────────────────────────
    feature_importance = sorted(
        zip(feature_cols, rf.feature_importances_),
        key=lambda x: x[1],
        reverse=True,
    )

    logger.info("\nTop 20 features:")
    for name, imp in feature_importance[:20]:
        logger.info(f"  {name}: {imp:.4f}")

    # ─── SHAP Explainability ────────────────────────────────────
    shap_values = None
    try:
        import shap
        logger.info("Calculating SHAP values...")
        explainer = shap.TreeExplainer(rf)
        shap_values = explainer.shap_values(X_test[:100])
        logger.info("SHAP calculation complete")
    except ImportError:
        logger.warning("SHAP not installed, skipping explainability")

    # ─── Save Models ────────────────────────────────────────────
    model_info = {
        "accuracy": float(accuracy),
        "per_class_metrics": per_class,
        "feature_names": feature_cols,
        "feature_importance": [
            {"name": n, "importance": float(i)}
            for n, i in feature_importance
        ],
        "n_classes": len(le.classes_),
        "classes": le.classes_.tolist(),
        "anomaly_ratio": float(anomaly_ratio),
    }

    # Save Random Forest
    rf_path = os.path.join(MODEL_DIR, "random_forest.pkl")
    joblib.dump(rf, rf_path)
    logger.info(f"Saved RF model to {rf_path}")

    # Save Isolation Forest
    iso_path = os.path.join(MODEL_DIR, "isolation_forest.pkl")
    joblib.dump(iso_forest, iso_path)
    logger.info(f"Saved Isolation Forest to {iso_path}")

    # Save label encoder
    le_path = os.path.join(MODEL_DIR, "label_encoder.pkl")
    joblib.dump(le, le_path)
    logger.info(f"Saved label encoder to {le_path}")

    # Save feature names
    feat_path = os.path.join(MODEL_DIR, "feature_names.pkl")
    joblib.dump(feature_cols, feat_path)
    logger.info(f"Saved feature names to {feat_path}")

    # Save model info
    info_path = os.path.join(MODEL_DIR, "model_info.json")
    with open(info_path, "w") as f:
        json.dump(model_info, f, indent=2)
    logger.info(f"Saved model info to {info_path}")

    # Save SHAP values if available
    if shap_values is not None:
        shap_path = os.path.join(MODEL_DIR, "shap_values.pkl")
        joblib.dump(shap_values, shap_path)
        logger.info(f"Saved SHAP values to {shap_path}")

    return model_info


if __name__ == "__main__":
    info = train_models()
    print(f"\nTraining complete. Accuracy: {info['accuracy']:.4f}")
    print(f"Models saved to {MODEL_DIR}/")
