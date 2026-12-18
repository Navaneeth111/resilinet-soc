"""Centralized domain exceptions and FastAPI error handlers."""

from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from resilinet_soc.core.logging import get_correlation_id, get_logger

logger = get_logger(__name__)


class ResilinetError(Exception):
    """Base application exception carrying machine-readable error metadata."""

    default_code = "RESILINET_ERROR"
    default_status_code = status.HTTP_500_INTERNAL_SERVER_ERROR

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.status_code = status_code or self.default_status_code
        self.details = details
        self.headers = dict(headers) if headers else None


class ValidationError(ResilinetError):
    """Input validation or domain invariant error."""

    default_code = "VALIDATION_ERROR"
    default_status_code = status.HTTP_422_UNPROCESSABLE_CONTENT


class ResourceNotFoundError(ResilinetError):
    """Requested security entity was not found."""

    default_code = "RESOURCE_NOT_FOUND"
    default_status_code = status.HTTP_404_NOT_FOUND


class ConflictError(ResilinetError):
    """State conflict or duplicate operation (e.g. duplicate containment execution)."""

    default_code = "CONFLICT_ERROR"
    default_status_code = status.HTTP_409_CONFLICT


class AuthenticationRequiredError(ResilinetError):
    """Request lacks verified authentication credentials (fail-closed)."""

    default_code = "AUTHENTICATION_REQUIRED"
    default_status_code = status.HTTP_401_UNAUTHORIZED


class LoginThrottledError(ResilinetError):
    """Temporary login throttling triggered after repeated failed authentication attempts."""

    default_code = "LOGIN_THROTTLED"
    default_status_code = status.HTTP_429_TOO_MANY_REQUESTS


class SafetyPolicyViolationError(ResilinetError):
    """Action blocked by cybersecurity containment or approval guardrails."""

    default_code = "SAFETY_POLICY_VIOLATION"
    default_status_code = status.HTTP_403_FORBIDDEN


class EvidenceIntegrityError(ResilinetError):
    """Missing, invalid, or unlinked evidence/citation reference."""

    default_code = "EVIDENCE_INTEGRITY_ERROR"
    default_status_code = status.HTTP_422_UNPROCESSABLE_CONTENT


class ExternalDependencyError(ResilinetError):
    """External service (Kafka, Neo4j, Ollama, ChromaDB, DB) failure."""

    default_code = "EXTERNAL_DEPENDENCY_ERROR"
    default_status_code = status.HTTP_503_SERVICE_UNAVAILABLE


def build_error_payload(
    *,
    code: str,
    message: str,
    status_code: int,
    details: Any = None,
) -> dict[str, Any]:
    """Construct a consistent RFC-aligned JSON error envelope."""
    return {
        "success": False,
        "error": {
            "code": code,
            "message": message,
            "status_code": status_code,
            "details": details,
        },
        "meta": {
            "timestamp": datetime.now(UTC).isoformat(),
            "correlation_id": get_correlation_id(),
        },
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Attach centralized exception handlers to the FastAPI application."""

    @app.exception_handler(ResilinetError)
    async def handle_resilinet_error(
        request: Request,
        exc: ResilinetError,
    ) -> JSONResponse:
        logger.warning(
            "domain_exception",
            code=exc.code,
            status_code=exc.status_code,
            path=str(request.url.path),
            message=exc.message,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(
                code=exc.code,
                message=exc.message,
                status_code=exc.status_code,
                details=exc.details,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        errors = [
            {
                "location": [str(part) for part in err.get("loc", ())],
                "message": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        logger.info(
            "request_validation_failed",
            path=str(request.url.path),
            error_count=len(errors),
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=build_error_payload(
                code="REQUEST_VALIDATION_ERROR",
                message="Request validation failed.",
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                details=errors,
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(
                code=f"HTTP_{exc.status_code}",
                message=str(exc.detail),
                status_code=exc.status_code,
            ),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.exception(
            "unhandled_exception",
            path=str(request.url.path),
            error_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=build_error_payload(
                code="INTERNAL_SERVER_ERROR",
                message="An unexpected internal error occurred.",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ),
        )
