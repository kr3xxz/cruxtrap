"""Train XGBoost + Isolation Forest with SHAP explainability."""
import os
import json
import logging
from typing import Dict, Any, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    precision_recall_fscore_support
)
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import IsolationForest
import xgboost as xgb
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

    # ─── XGBoost Classifier ────────────────────────────────
    logger.info("Training XGBoost...")
    xgb_model = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=10,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        eval_metric="mlogloss",
        n_jobs=-1,
        random_state=42,
    )
    xgb_model.fit(
        X_train, y_train,
        eval_set=[(X_test, y_test)],
        verbose=False,
    )

    y_pred = xgb_model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=le.classes_, output_dict=True)

    logger.info(f"XGBoost Accuracy: {accuracy:.4f}")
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
        zip(feature_cols, xgb_model.feature_importances_),
        key=lambda x: x[1],
        reverse=True,
    )

    logger.info("\nTop 20 features:")
    for name, imp in feature_importance[:20]:
        logger.info(f"  {name}: {imp:.4f}")

    # ─── SHAP Explainability ────────────────────────────────────
    logger.info("Calculating SHAP values...")
    try:
        import shap
        explainer = shap.TreeExplainer(xgb_model, model_output="raw")
        sample_X = X_test[:100]
        shap_values = explainer.shap_values(sample_X)
        logger.info("SHAP calculation complete")

        joblib.dump(explainer, os.path.join(MODEL_DIR, "shap_explainer.pkl"))
        logger.info("Saved SHAP explainer")

        shap_values_path = os.path.join(MODEL_DIR, "shap_values.pkl")
        joblib.dump(shap_values, shap_values_path)
        logger.info(f"Saved SHAP values to {shap_values_path}")
    except Exception as exc:
        logger.warning(f"SHAP explainer init failed ({exc}), skipping pre-compute")
        explainer = None
        shap_values = None

    # ─── Build model info ──────────────────────────────────────
    model_info = {
        "model_type": "xgboost",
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

    # ─── Save Models ────────────────────────────────────────────
    xgb_path = os.path.join(MODEL_DIR, "xgboost_model.pkl")
    joblib.dump(xgb_model, xgb_path)
    logger.info(f"Saved XGBoost model to {xgb_path}")

    iso_path = os.path.join(MODEL_DIR, "isolation_forest.pkl")
    joblib.dump(iso_forest, iso_path)
    logger.info(f"Saved Isolation Forest to {iso_path}")

    le_path = os.path.join(MODEL_DIR, "label_encoder.pkl")
    joblib.dump(le, le_path)
    logger.info(f"Saved label encoder to {le_path}")

    feat_path = os.path.join(MODEL_DIR, "feature_names.pkl")
    joblib.dump(feature_cols, feat_path)
    logger.info(f"Saved feature names to {feat_path}")

    info_path = os.path.join(MODEL_DIR, "model_info.json")
    with open(info_path, "w") as f:
        json.dump(model_info, f, indent=2)
    logger.info(f"Saved model info to {info_path}")

    return model_info


if __name__ == "__main__":
    info = train_models()
    print(f"\nTraining complete. Accuracy: {info['accuracy']:.4f}")
    print(f"Models saved to {MODEL_DIR}/")
