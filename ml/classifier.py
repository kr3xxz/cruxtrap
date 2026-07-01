"""Online inference using trained ML models."""
import os
import json
import logging
from typing import Dict, Any, Optional, List

import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import LabelEncoder

from ml.features import extract_features

logger = logging.getLogger("ml.classifier")

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")


class MLClassifier:
    """ML classifier for attack type prediction and anomaly detection."""

    def __init__(self, model_dir: str = MODEL_DIR):
        self.model_dir = model_dir
        self.rf: Optional[RandomForestClassifier] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.label_encoder: Optional[LabelEncoder] = None
        self.feature_names: List[str] = []
        self.model_info: Dict[str, Any] = {}
        self._loaded = False

    def load_models(self):
        if self._loaded:
            return

        rf_path = os.path.join(self.model_dir, "random_forest.pkl")
        iso_path = os.path.join(self.model_dir, "isolation_forest.pkl")
        le_path = os.path.join(self.model_dir, "label_encoder.pkl")
        feat_path = os.path.join(self.model_dir, "feature_names.pkl")
        info_path = os.path.join(self.model_dir, "model_info.json")

        if not os.path.exists(rf_path):
            logger.warning(f"Model not found at {rf_path}. Train first with ml/train.py")
            return

        try:
            self.rf = joblib.load(rf_path)
            self.iso_forest = joblib.load(iso_path)
            self.label_encoder = joblib.load(le_path)
            self.feature_names = joblib.load(feat_path)

            if os.path.exists(info_path):
                with open(info_path) as f:
                    self.model_info = json.load(f)

            self._loaded = True
            logger.info(f"Loaded models from {self.model_dir}")
            logger.info(f"Model accuracy: {self.model_info.get('accuracy', 'N/A')}")
        except Exception as e:
            logger.error(f"Failed to load models: {e}")

    def predict(self, event: Dict[str, Any], history: List[Dict] = None) -> Dict[str, Any]:
        if not self._loaded:
            self.load_models()

        if not self._loaded or self.rf is None:
            return self._fallback_prediction(event)

        try:
            features = extract_features(event, history)
            feature_vector = self._prepare_feature_vector(features)

            if feature_vector is None:
                return self._fallback_prediction(event)

            feature_2d = feature_vector.reshape(1, -1)

            # Random Forest classification
            rf_proba = self.rf.predict_proba(feature_2d)[0]
            rf_pred = self.rf.predict(feature_2d)[0]

            attack_type = self.label_encoder.inverse_transform([rf_pred])[0]
            confidence = float(max(rf_proba))

            # Isolation Forest anomaly detection
            anomaly_score = float(self.iso_forest.score_samples(feature_2d)[0])
            is_anomaly = bool(self.iso_forest.predict(feature_2d)[0] == -1)

            return {
                "attack_type": str(attack_type),
                "confidence": round(confidence, 4),
                "anomaly_score": round(float(anomaly_score), 4),
                "is_anomaly": is_anomaly,
                "model_used": "random_forest",
            }

        except Exception as e:
            logger.error(f"ML prediction failed: {e}")
            return self._fallback_prediction(event)

    def predict_batch(self, events: List[Dict], history: List[Dict] = None) -> List[Dict]:
        return [self.predict(evt, history) for evt in events]

    def _prepare_feature_vector(self, features: Dict[str, float]) -> Optional[np.ndarray]:
        try:
            vector = []
            for name in self.feature_names:
                vector.append(features.get(name, 0.0))
            return np.array(vector, dtype=np.float64)
        except Exception as e:
            logger.error(f"Feature vector preparation failed: {e}")
            return None

    def _fallback_prediction(self, event: Dict) -> Dict[str, Any]:
        """Fallback when models are not available."""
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
        }
