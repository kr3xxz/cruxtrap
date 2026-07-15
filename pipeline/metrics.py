"""Prometheus metrics for the pipeline and API.

All components should use these metric definitions instead of creating their own.
This enables consistent naming, labels, and aggregation.
"""

from prometheus_client import Counter, Histogram, Gauge

# ── Pipeline worker metrics ──────────────────────────────────────────────────

PIPELINE_EVENTS_PROCESSED = Counter(
    "pipeline_events_processed_total",
    "Events processed by pipeline component",
    ["component", "status"],  # component: enricher, correlator, scorer, etc.; status: success, skipped, failed
)

PIPELINE_EVENT_LATENCY = Histogram(
    "pipeline_event_latency_seconds",
    "Latency processing a single event",
    ["component"],
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

PIPELINE_BATCH_SIZE = Histogram(
    "pipeline_batch_size",
    "Number of events processed per batch",
    ["component"],
    buckets=(1, 5, 10, 25, 50, 100, 200, 500),
)

PIPELINE_QUEUE_DEPTH = Gauge(
    "pipeline_queue_depth",
    "Approximate number of events waiting in Redis streams",
    ["stream"],
)

PIPELINE_WORKER_UP = Gauge(
    "pipeline_worker_up",
    "Whether a worker is running (1 = up, 0 = down)",
    ["component"],
)

PIPELINE_LAST_PROCESSED = Gauge(
    "pipeline_last_processed_timestamp_seconds",
    "Unix timestamp of the last successfully processed event",
    ["component"],
)

# ── Database metrics ─────────────────────────────────────────────────────────

DB_QUERY_DURATION = Histogram(
    "db_query_duration_seconds",
    "Database query latency",
    ["operation", "table"],
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)

DB_CONNECTION_POOL_SIZE = Gauge(
    "db_connection_pool_size",
    "Current database connection pool size",
    ["type"],  # type: redis, pg
)

DB_ERRORS = Counter(
    "db_errors_total",
    "Database errors",
    ["type", "operation"],  # type: redis, pg; operation: query, connect, stream
)

# ── ML metrics ───────────────────────────────────────────────────────────────

ML_INFERENCE_LATENCY = Histogram(
    "ml_inference_latency_seconds",
    "ML model inference latency",
    ["model"],  # model: xgboost, isolation_forest
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5),
)

ML_PREDICTIONS = Counter(
    "ml_predictions_total",
    "ML predictions made",
    ["model", "attack_type", "status"],
)

ML_MODEL_LOADED = Gauge(
    "ml_model_loaded",
    "Whether ML model is loaded (1 = loaded, 0 = not loaded)",
    ["model"],
)

# ── API metrics ──────────────────────────────────────────────────────────────

API_REQUEST_DURATION = Histogram(
    "api_request_duration_seconds",
    "API request latency",
    ["method", "endpoint", "status_code"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

API_REQUESTS = Counter(
    "api_requests_total",
    "Total API requests",
    ["method", "endpoint", "status_code"],
)

# ── Campaign & correlation metrics ───────────────────────────────────────────

CAMPAIGN_CLUSTERS = Gauge(
    "campaign_clusters_active",
    "Number of active campaign clusters",
)

CAMPAIGN_MERGES = Counter(
    "campaign_merges_total",
    "Number of campaign merges due to behavioral similarity",
)

CAMPAIGN_CLUSTER_LATENCY = Histogram(
    "campaign_cluster_latency_seconds",
    "Campaign clustering latency",
    buckets=(0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0),
)

# ── Session replay metrics ───────────────────────────────────────────────────

SESSION_RECORDINGS = Counter(
    "session_recordings_total",
    "Session recordings processed",
    ["status"],  # status: started, ended, action_appended
)

SESSION_REPLAY_LATENCY = Histogram(
    "session_replay_latency_seconds",
    "Session replay processing latency",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)

# ── GeoIP / enrichment metrics ───────────────────────────────────────────────

GEOIP_LOOKUPS = Counter(
    "geoip_lookups_total",
    "GeoIP lookups",
    ["source", "status"],  # source: local_db, api; status: success, failed, skipped
)

GEOIP_LATENCY = Histogram(
    "geoip_latency_seconds",
    "GeoIP lookup latency",
    ["source"],
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
)

# ── Threat intelligence metrics ──────────────────────────────────────────────

THREAT_INTEL_LOOKUPS = Counter(
    "threat_intel_lookups_total",
    "Threat intelligence lookups",
    ["provider", "status"],
)

THREAT_INTEL_LATENCY = Histogram(
    "threat_intel_latency_seconds",
    "Threat intelligence lookup latency",
    ["provider"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
)