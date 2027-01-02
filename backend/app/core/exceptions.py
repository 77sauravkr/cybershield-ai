"""Error envelope (RFC 9457 aligned) and the exception handlers that produce it."""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.context import meta
from app.core.redis import is_outage
from app.core.security import KeyUnavailable

log = logging.getLogger("cybershield.api")


class ApiError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        details: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.details, self.headers = details or [], headers or {}


def not_found(what: str = "Resource") -> ApiError:
    return ApiError(404, "NOT_FOUND", f"{what} not found.")


def forbidden(message: str = "You do not have permission to do this.", code: str = "FORBIDDEN") -> ApiError:
    return ApiError(403, code, message)


def invalid(message: str, code: str = "VALIDATION_ERROR", field: str | None = None) -> ApiError:
    return ApiError(422, code, message, [{"field": field, "issue": message}] if field else [])


def error_body(code: str, message: str, details: list[dict[str, Any]]) -> dict[str, Any]:
    return {"data": None, "meta": meta(), "error": {"code": code, "message": message, "details": details}}


_HTTP_CODES = {
    400: "BAD_REQUEST",
    401: "UNAUTHENTICATED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    413: "PAYLOAD_TOO_LARGE",
}


def install_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(error_body(exc.code, exc.message, exc.details), exc.status, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Never echo submitted values: they can hold passwords or card numbers.
        details = [
            {"field": ".".join(str(p) for p in e["loc"] if p != "body"), "issue": e["msg"]} for e in exc.errors()
        ]
        return JSONResponse(error_body("VALIDATION_ERROR", "Some fields are not valid.", details[:50]), 422)

    @app.exception_handler(KeyUnavailable)
    async def _no_key(_: Request, __: KeyUnavailable) -> JSONResponse:
        return JSONResponse(error_body("ENCRYPTION_KEY_UNAVAILABLE", "The encryption key of this organisation cannot be used. If you switched it off in AWS, switch it on again.", []), 409)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(error_body(_HTTP_CODES.get(exc.status_code, "HTTP_ERROR"), str(exc.detail), []), exc.status_code)

    @app.exception_handler(DataError)
    async def _bad_value(_: Request, __: DataError) -> JSONResponse:
        # The database refused a value the schema let through, such as a NUL byte or a number out of range.
        return JSONResponse(error_body("VALIDATION_ERROR", "A value contains characters or numbers that cannot be stored.", []), 422)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled_error", exc_info=exc)
        if is_outage(exc):
            return JSONResponse(error_body("SERVICE_UNAVAILABLE", "The service is briefly unavailable. Try again in a few seconds.", []), 503, {"Retry-After": "5"})
        return JSONResponse(error_body("INTERNAL_ERROR", "Something went wrong on our side.", []), 500)
