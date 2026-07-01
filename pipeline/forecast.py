"""Time-series forecasting for attack volume prediction using ARIMA model."""
import os
import json
import asyncio
import logging
from datetime import datetime, timedelta
from typing import List, Tuple
import numpy as np

import asyncpg

logger = logging.getLogger("pipeline.forecast")

PG_DSN = os.environ.get("PG_DSN", "postgresql://cruxtrap:changeme_pr0ducti0n@postgres:5432/cruxtrap")
FORECAST_INTERVAL = int(os.environ.get("FORECAST_INTERVAL", "3600"))


class AttackForecaster:
    def __init__(self):
        self.pg_pool = None

    async def connect(self):
        self.pg_pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)

    async def run_forever(self):
        await self.connect()
        logger.info("Attack forecaster started...")
        while True:
            try:
                await self._generate_forecast()
            except Exception as e:
                logger.error(f"Forecast error: {e}")
            await asyncio.sleep(FORECAST_INTERVAL)

    async def _generate_forecast(self):
        hourly_counts = await self._get_hourly_counts(72)

        if len(hourly_counts) < 24:
            logger.info(f"Not enough data for forecast ({len(hourly_counts)} hours)")
            return

        values = np.array([c["count"] for c in hourly_counts], dtype=float)
        predicted, lower, upper = self._arima_forecast(values, steps=6)

        now = datetime.utcnow()
        async with self.pg_pool.acquire() as conn:
            await conn.execute("DELETE FROM forecast_cache WHERE forecast_hour < $1", now - timedelta(days=7))

            for i in range(min(6, len(predicted))):
                forecast_hour = now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=i + 1)
                pred_count = max(0, int(round(predicted[i])))
                lo = max(0, int(round(lower[i]))) if i < len(lower) else max(0, pred_count - 10)
                hi = max(pred_count + 10, int(round(upper[i]))) if i < len(upper) else pred_count + 10

                existing = await conn.fetchrow(
                    "SELECT id FROM forecast_cache WHERE forecast_hour = $1", forecast_hour,
                )
                if existing:
                    await conn.execute(
                        "UPDATE forecast_cache SET predicted_count = $1, lower_bound = $2, upper_bound = $3, created_at = NOW() WHERE id = $4",
                        pred_count, lo, hi, existing["id"],
                    )
                else:
                    await conn.execute(
                        """INSERT INTO forecast_cache (id, forecast_hour, predicted_count, lower_bound, upper_bound, model_version, created_at)
                           VALUES (gen_random_uuid(), $1, $2, $3, $4, 'v1', NOW())""",
                        forecast_hour, pred_count, lo, hi,
                    )

        next_hour = predicted[0] if len(predicted) > 0 else 0
        logger.info(f"Forecast generated: next hour ~{max(0, int(round(next_hour)))} attacks")

    async def _get_hourly_counts(self, hours: int) -> List[dict]:
        async with self.pg_pool.acquire() as conn:
            rows = await conn.fetch(
                """SELECT
                    date_trunc('hour', timestamp) AS hour,
                    COUNT(*) AS count
                   FROM attack_events
                   WHERE timestamp > NOW() - INTERVAL '1 day' * $1::int
                   GROUP BY hour
                   ORDER BY hour""",
                max(1, hours // 24),
            )
            return [{"hour": r["hour"], "count": r["count"]} for r in rows]

    def _arima_forecast(self, series: np.ndarray, steps: int = 6) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        try:
            from statsmodels.tsa.arima.model import ARIMA
            model = ARIMA(series, order=(2, 1, 2))
            fitted = model.fit()
            result = fitted.forecast(steps=steps)
            conf_int = fitted.get_forecast(steps=steps).conf_int()
            return (
                np.array(result),
                np.array([c[0] for c in conf_int]) if len(conf_int) > 0 else result - 10,
                np.array([c[1] for c in conf_int]) if len(conf_int) > 0 else result + 10,
            )
        except ImportError:
            return self._simple_forecast(series, steps)

    def _simple_forecast(self, series: np.ndarray, steps: int = 6) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        recent = series[-24:]
        mean_val = np.mean(recent)
        std_val = np.std(recent) if np.std(recent) > 1 else 1
        trend = np.polyfit(range(len(recent)), recent, 1)[0]
        predicted = np.array([mean_val + trend * (i + 1) for i in range(steps)])
        predicted = np.maximum(predicted, 0)
        lower = predicted - std_val * 1.96
        upper = predicted + std_val * 1.96
        return predicted, np.maximum(lower, 0), upper
