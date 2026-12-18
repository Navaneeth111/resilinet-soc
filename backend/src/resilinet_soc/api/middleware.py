"""HTTP middleware for correlation ID propagation and structured access logs."""

import re
import time
from uuid import uuid4

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from resilinet_soc.core.logging import bind_log_context, clear_log_context, get_logger

logger = get_logger(__name__)

_CORRELATION_HEADER = "X-Correlation-ID"
_SAFE_CORRELATION_RE = re.compile(r"^[a-zA-Z0-9._-]{4,128}$")


class CorrelationContextMiddleware(BaseHTTPMiddleware):
    """Attach a sanitized correlation ID to each request and structured log context."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        incoming = request.headers.get(_CORRELATION_HEADER, "").strip()
        correlation_id = incoming if _SAFE_CORRELATION_RE.match(incoming) else uuid4().hex

        bind_log_context(correlation_id=correlation_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            response.headers[_CORRELATION_HEADER] = correlation_id
            logger.info(
                "http_request_completed",
                method=request.method,
                path=str(request.url.path),
                status_code=response.status_code,
                duration_ms=duration_ms,
            )
            return response
        finally:
            clear_log_context()
