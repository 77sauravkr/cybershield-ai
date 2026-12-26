"""Structured JSON logs with a scrubber that removes tokens, passwords and card numbers."""

import json
import logging
import re
import sys
import traceback

from app.core.context import correlation_id, log_org_id, utcnow

_SCRUB = [
    (re.compile(r"(?i)(bearer\s+)[a-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"cs_(live|agent)_[A-Za-z0-9_-]+"), "[REDACTED_KEY]"),
    (
        re.compile(r"(?i)(\"?(?:password|passwd|secret|token|api_key|cvv|pan|pin)\"?\s*[:=]\s*)\"?[^\s\",}]+"),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_NUMBER]"),
]


def scrub(text: str) -> str:
    for pattern, replacement in _SCRUB:
        text = pattern.sub(replacement, text)
    return text


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str):
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp_utc": utcnow().isoformat(),
            "level": record.levelname,
            "service": self.service,
            "correlation_id": correlation_id.get() or None,
            "organization_id": log_org_id.get() or None,
            "event": scrub(record.getMessage()),
        }
        for key, value in getattr(record, "fields", {}).items():
            entry[key] = scrub(value) if isinstance(value, str) else value
        if record.exc_info:
            entry["exception"] = scrub("".join(traceback.format_exception(*record.exc_info))[-4000:])
        return json.dumps(entry, default=str)


def setup_logging(service: str, level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    logging.getLogger("uvicorn.access").disabled = True
    for noisy in ("httpx", "httpcore", "botocore", "fontTools", "weasyprint"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
