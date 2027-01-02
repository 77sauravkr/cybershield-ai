from prometheus_client import Counter, Gauge, Histogram

HTTP_LATENCY = Histogram(
    "http_request_duration_seconds",
    "HTTP latency",
    ["method", "route", "status"],
    buckets=(0.01, 0.025, 0.05, 0.08, 0.15, 0.3, 0.6, 1, 2.5, 5),
)
EVENTS_INGESTED = Counter("events_ingested_total", "Accepted telemetry items", ["engine"])
EVENTS_PROCESSED = Counter("events_processed_total", "Normalised events written", ["engine"])
EVENTS_DLQ = Counter("events_dead_lettered_total", "Malformed events sent to the dead-letter stream")
ALERTS_RAISED = Counter("alerts_raised_total", "New alerts", ["engine", "severity"])
PIPELINE_LATENCY = Histogram(
    "pipeline_latency_seconds", "Ingest to alert evaluation latency", buckets=(0.1, 0.25, 0.5, 1, 2, 5, 15, 60)
)
PAYMENT_CHECK = Histogram(
    "payment_check_seconds", "Time to answer a payment check", ["decision", "degraded"], buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.1, 0.25)
)
STREAM_LAG = Gauge("stream_consumer_lag", "Undelivered plus pending stream messages", ["stream"])
ML_LATENCY = Histogram(
    "ml_inference_seconds", "Model inference latency", ["engine"], buckets=(0.002, 0.005, 0.01, 0.025, 0.05, 0.1)
)
