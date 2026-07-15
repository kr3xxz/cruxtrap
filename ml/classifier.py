"""Online inference using trained ML models (XGBoost + SHAP)."""

import os
import json
import logging
import time
from collections import defaultdict
from typing import Dict, Any, Optional, List

import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
import xgboost as xgb

from ml.features import extract_features, FEATURE_CATEGORIES

logger = logging.getLogger("ml.classifier")

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")

RECENT_PREDICTIONS: List[Dict[str, Any]] = []
MAX_PREDICTIONS = 500


class MLClassifier:
    """ML classifier using XGBoost with SHAP explanations."""

    def __init__(self, model_dir: str = MODEL_DIR):
        self.model_dir = model_dir
        self.xgb: Optional[xgb.XGBClassifier] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.label_encoder: Optional[LabelEncoder] = None
        self.feature_names: List[str] = []
        self.model_info: Dict[str, Any] = {}
        self.explainer = None
        self._loaded = False
        self._inference_times: List[float] = []

    def load_models(self):
        if self._loaded:
            return

        xgb_path = os.path.join(self.model_dir, "xgboost_model.pkl")
        iso_path = os.path.join(self.model_dir, "isolation_forest.pkl")
        le_path = os.path.join(self.model_dir, "label_encoder.pkl")
        feat_path = os.path.join(self.model_dir, "feature_names.pkl")
        info_path = os.path.join(self.model_dir, "model_info.json")
        explainer_path = os.path.join(self.model_dir, "shap_explainer.pkl")

        if not os.path.exists(xgb_path):
            logger.warning(
                f"XGBoost model not found at {xgb_path}. Train first with ml/train.py"
            )
            return

        try:
            self.xgb = joblib.load(xgb_path)
            self.iso_forest = joblib.load(iso_path)
            self.label_encoder = joblib.load(le_path)
            self.feature_names = joblib.load(feat_path)

            if os.path.exists(explainer_path):
                self.explainer = joblib.load(explainer_path)

            if os.path.exists(info_path):
                with open(info_path) as f:
                    self.model_info = json.load(f)

            self._loaded = True
            logger.info(f"Loaded XGBoost models from {self.model_dir}")
            logger.info(f"Model accuracy: {self.model_info.get('accuracy', 'N/A')}")
        except Exception as e:
            logger.error(f"Failed to load models: {e}")

    def predict(
        self, event: Dict[str, Any], history: List[Dict] = None
    ) -> Dict[str, Any]:
        if not self._loaded:
            self.load_models()

        if not self._loaded or self.xgb is None:
            return self._fallback_prediction(event)

        try:
            t0 = time.perf_counter()
            features = extract_features(event, history)
            feature_vector = self._prepare_feature_vector(features)

            if feature_vector is None:
                return self._fallback_prediction(event)

            feature_2d = feature_vector.reshape(1, -1)

            xgb_proba = self.xgb.predict_proba(feature_2d)[0]
            xgb_pred = self.xgb.predict(feature_2d)[0]

            attack_type = self.label_encoder.inverse_transform([xgb_pred])[0]
            confidence = float(max(xgb_proba))

            anomaly_score = float(self.iso_forest.score_samples(feature_2d)[0])
            is_anomaly = bool(self.iso_forest.predict(feature_2d)[0] == -1)

            t1 = time.perf_counter()
            self._inference_times.append((t1 - t0) * 1000)
            if len(self._inference_times) > 100:
                self._inference_times.pop(0)

            classes = self.label_encoder.classes_.tolist()
            prob_dist = [
                {"class_name": str(classes[i]), "probability": round(float(xgb_proba[i]), 4)}
                for i in range(len(classes))
            ]

            result = {
                "attack_type": str(attack_type),
                "confidence": round(confidence, 4),
                "anomaly_score": round(float(anomaly_score), 4),
                "is_anomaly": is_anomaly,
                "model_used": "xgboost",
                "probability_distribution": prob_dist,
                "features": features,
            }

            global RECENT_PREDICTIONS
            ts = event.get("timestamp", "")
            if hasattr(ts, "isoformat"):
                ts = ts.isoformat()
            RECENT_PREDICTIONS.append({
                "id": event.get("id", ""),
                "timestamp": ts,
                "src_ip": event.get("src_ip", ""),
                "dst_ip": event.get("dst_ip", ""),
                "honeypot": event.get("honeypot", ""),
                "event_type": event.get("event_type", ""),
                "attack_type": str(attack_type),
                "confidence": round(confidence, 4),
                "severity": "critical" if confidence > 0.9 else "high" if confidence > 0.7 else "medium" if confidence > 0.4 else "low",
                "anomaly_score": float(anomaly_score),
                "is_anomaly": is_anomaly,
                "model_used": "xgboost",
                "campaign_id": event.get("campaign_id", ""),
                "session_id": event.get("session_id", ""),
            })
            if len(RECENT_PREDICTIONS) > MAX_PREDICTIONS:
                RECENT_PREDICTIONS = RECENT_PREDICTIONS[-MAX_PREDICTIONS:]

            return result

        except Exception as e:
            logger.error(f"ML prediction failed: {e}")
            return self._fallback_prediction(event)

    def predict_batch(
        self, events: List[Dict], history: List[Dict] = None
    ) -> List[Dict]:
        return [self.predict(evt, history) for evt in events]

    def explain(
        self, event: Dict[str, Any], history: List[Dict] = None
    ) -> List[Dict[str, Any]]:
        if not self._loaded:
            self.load_models()

        if not self._loaded or self.xgb is None:
            return []

        if self.explainer is None:
            try:
                import shap

                self.explainer = shap.TreeExplainer(self.xgb)
            except Exception as e:
                logger.error(f"Failed to create SHAP explainer: {e}")
                return []

        try:
            features = extract_features(event, history)
            feature_vector = self._prepare_feature_vector(features)

            if feature_vector is None:
                return []

            feature_2d = feature_vector.reshape(1, -1)
            shap_values = self.explainer.shap_values(feature_2d)

            if isinstance(shap_values, list):
                shap_vals = shap_values[
                    self.xgb.classes_.tolist().index(
                        self.label_encoder.transform([self.xgb.predict(feature_2d)[0]])[
                            0
                        ]
                    )
                ][0]
            else:
                shap_vals = shap_values[0]

            result = []
            for i, name in enumerate(self.feature_names):
                result.append(
                    {
                        "feature": name,
                        "value": float(feature_vector[i]),
                        "impact": float(shap_vals[i]),
                    }
                )

            result.sort(key=lambda x: abs(x["impact"]), reverse=True)
            return result

        except Exception as e:
            logger.error(f"SHAP explanation failed: {e}")
            return []

    def get_shap_importance(self) -> List[Dict[str, Any]]:
        if not self._loaded:
            self.load_models()

        if not self._loaded or self.explainer is None:
            return []

        try:
            dummy = np.zeros((1, len(self.feature_names)), dtype=np.float64)
            shap_values = self.explainer.shap_values(dummy)

            if isinstance(shap_values, list):
                shap_vals = np.abs(shap_values).mean(axis=1)
                global_importance = shap_vals.mean(axis=0)
            else:
                global_importance = np.abs(shap_values).mean(axis=0).flatten()

            importance = []
            for i, name in enumerate(self.feature_names):
                importance.append(
                    {
                        "feature": name,
                        "mean_abs_shap": float(global_importance[i]),
                    }
                )

            importance.sort(key=lambda x: x["mean_abs_shap"], reverse=True)
            return importance
        except Exception:
            return []

    def _prepare_feature_vector(
        self, features: Dict[str, float]
    ) -> Optional[np.ndarray]:
        try:
            vector = []
            for name in self.feature_names:
                vector.append(features.get(name, 0.0))
            return np.array(vector, dtype=np.float64)
        except Exception as e:
            logger.error(f"Feature vector preparation failed: {e}")
            return None

    def _fallback_prediction(self, event: Dict) -> Dict[str, Any]:
        from ml.baseline import BaselineClassifier

        baseline = BaselineClassifier()
        features = extract_features(event)
        return baseline.predict(features)

    def get_model_info(self) -> Dict[str, Any]:
        if not self._loaded:
            self.load_models()
        return {
            **self.model_info,
            "loaded": self._loaded,
            "model_dir": self.model_dir,
            "model_type": "xgboost",
        }
