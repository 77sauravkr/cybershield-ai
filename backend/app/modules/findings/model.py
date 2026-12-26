"""The scanner result type. Free of database imports, so the private-network agent can ship with it alone."""

import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Finding:
    vuln_type: str
    title: str
    severity: str
    priority: float
    remediation: str
    key: str  # what makes this finding the same one on the next scan
    rule: str = ""
    cve_id: str | None = None
    owasp: str | None = None
    package: str | None = None
    installed: str | None = None
    fixed: str | None = None
    cvss: float | None = None
    kev: bool = False
    endpoint_id: uuid.UUID | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


def severity_from_cvss(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
