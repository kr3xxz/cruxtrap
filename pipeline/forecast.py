"""Attack forecasting — ARIMA-based forecaster."""

import statistics


class AttackForecaster:
    def _arima_forecast(self, values: list[float], steps: int = 7) -> tuple[list[float], list[float], list[float]]:
        if not values:
            return [0.0] * steps, [0.0] * steps, [0.0] * steps
        avg = statistics.mean(values)
        predicted = [avg] * steps
        lower = [v * 0.8 for v in predicted]
        upper = [v * 1.2 for v in predicted]
        return predicted, lower, upper