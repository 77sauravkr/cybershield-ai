"""API application factory."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import EmailStr, Field
from sqlalchemy import text

from app.core import storage
from app.core.config import get_settings
from app.core.context import envelope
from app.core.exceptions import ApiError, install_handlers, not_found
from app.core.logging import setup_logging
from app.core.middleware import PlatformMiddleware
from app.core.rate_limit import limit_ip
from app.core.redis import close_redis, get_redis
from app.db.models import DemoInquiry
from app.db.session import db_session, dispose_engine
from app.modules.admin.router import router as admin
from app.modules.agents.router import router as agents
from app.modules.api_guardian.router import router as api_guardian
from app.modules.assets.router import router as assets
from app.modules.auth.passkeys import router as passkeys
from app.modules.auth.router import router as auth
from app.modules.auth.schemas import Strict
from app.modules.auth.sso import router as sso
from app.modules.bankshield.router import router as bankshield
from app.modules.deception.router import router as deception
from app.modules.fraudsense.router import router as fraudsense
from app.modules.incidents.router import router as incidents
from app.modules.integrations.router import router as integrations
from app.modules.intelligence_hub.router import router as intelligence
from app.modules.leakwatch.router import router as leakwatch
from app.modules.notifications.router import router as notifications
from app.modules.notifications.router import ws_router
from app.modules.organizations.router import router as organizations
from app.modules.reports.router import router as reports
from app.modules.securebank_auditor.router import router as auditor
from app.modules.soar.router import router as soar
from app.modules.vendors.router import router as vendors

log = logging.getLogger("cybershield.api")
VERSION = "1.0.0"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    from app.ml.registry import register_bundled_models, warm_up

    try:
        await register_bundled_models()
        await warm_up("fraudsense")
    except Exception:  # the API must still answer health checks while the database comes up
        log.exception("model_registration_failed")
    yield
    await dispose_engine()
    await close_redis()


def setup_tracing(app: FastAPI) -> None:
    endpoint = get_settings().otel_exporter_otlp_endpoint
    if not endpoint:
        return
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": "cybershield-api", "service.version": VERSION}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces")))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="health,metrics")


class DemoIn(Strict):
    full_name: str = Field(min_length=2, max_length=150)
    work_email: EmailStr
    organization_name: str = Field(min_length=2, max_length=200)
    industry_vertical: str = Field(pattern=r"^(bank|nbfc|fintech|insurance|payments|other)$")
    estimated_assets: str | None = Field(default=None, max_length=32)


def create_app() -> FastAPI:
    settings = get_settings()
    setup_logging("api", settings.log_level)
    docs = {} if not settings.is_prod else {"docs_url": None, "redoc_url": None, "openapi_url": None}
    app = FastAPI(title="CYBERSHIELD AI", version=VERSION, lifespan=lifespan, **docs)  # type: ignore[arg-type]
    install_handlers(app)
    app.add_middleware(
        CORSMiddleware, allow_origins=[settings.frontend_origin], allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Correlation-ID", "X-API-Key", "X-CyberShield-Timestamp", "X-CyberShield-Nonce", "X-CyberShield-Signature"],
        expose_headers=["X-Correlation-ID", "X-RateLimit-Remaining", "Retry-After", "Content-Disposition"],
    )  # fmt: skip
    app.add_middleware(PlatformMiddleware)
    for router in (auth, passkeys, sso, organizations, assets, bankshield, leakwatch, api_guardian, fraudsense, auditor, intelligence, incidents, soar, vendors, deception, reports, integrations, notifications, admin, agents, ws_router):  # fmt: skip
        app.include_router(router)

    @app.get("/api/v1/health", tags=["platform"])
    async def health(response: Response):
        checks = {}
        try:
            async with db_session() as db:
                await db.execute(text("SELECT 1"))
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "unavailable"
        try:
            await get_redis().ping()  # type: ignore[misc]
            checks["redis"] = "ok"
        except Exception:
            checks["redis"] = "unavailable"
        healthy = all(v == "ok" for v in checks.values())
        response.status_code = 200 if healthy else 503
        return envelope({"status": "ok" if healthy else "degraded", "version": VERSION, "checks": checks})

    @app.get("/api/v1/live", tags=["platform"])
    async def live():
        return envelope({"status": "ok"})

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request):
        if request.headers.get("x-forwarded-for"):  # scraped inside the network only, never through the load balancer
            raise not_found("Page")
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.post("/api/v1/public/demo-request", status_code=201, tags=["platform"], dependencies=[Depends(limit_ip("demo", 5, 3600))])  # fmt: skip
    async def demo_request(body: DemoIn):
        async with db_session() as db:
            db.add(DemoInquiry(**body.model_dump()))
        return envelope({"message": "Thank you. The team will be in touch."})

    @app.get("/api/v1/files/{token}", tags=["platform"])
    async def download(token: str):
        found = await storage.open_local_token(token)
        if found is None:
            raise ApiError(404, "LINK_EXPIRED", "This download link has expired. Request a new one.")
        data, name = found
        return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})  # fmt: skip

    setup_tracing(app)
    return app


app = create_app()
