"""Unit tests for exception payloads and structured log secret redaction."""

import pytest

from resilinet_soc.core.exceptions import (
    ConflictError,
    EvidenceIntegrityError,
    SafetyPolicyViolationError,
    build_error_payload,
)
from resilinet_soc.core.logging import bind_log_context, clear_log_context, redact_sensitive_fields


@pytest.mark.unit
def test_redact_sensitive_fields_masks_nested_credentials() -> None:
    raw = {
        "event": "config_loaded",
        "neo4j_password": "secret-value",
        "nested": {
            "api_key": "key-123",
            "host": "localhost",
            "auth_token": "tok-abc",
        },
    }
    redacted = redact_sensitive_fields(None, "info", raw)
    assert redacted["neo4j_password"] == "***REDACTED***"
    assert redacted["nested"]["api_key"] == "***REDACTED***"
    assert redacted["nested"]["auth_token"] == "***REDACTED***"
    assert redacted["nested"]["host"] == "localhost"


@pytest.mark.unit
def test_build_error_payload_includes_correlation_id_and_metadata() -> None:
    bind_log_context(correlation_id="corr-test-123")
    try:
        err = SafetyPolicyViolationError("Human approval required.")
        payload = build_error_payload(
            code=err.code,
            message=err.message,
            status_code=err.status_code,
        )
        assert payload["success"] is False
        assert payload["error"]["code"] == "SAFETY_POLICY_VIOLATION"
        assert payload["error"]["status_code"] == 403
        assert payload["meta"]["correlation_id"] == "corr-test-123"
    finally:
        clear_log_context()


@pytest.mark.unit
def test_specialized_exception_status_codes() -> None:
    assert ConflictError("Duplicate").status_code == 409
    assert EvidenceIntegrityError("Missing citation").status_code == 422
