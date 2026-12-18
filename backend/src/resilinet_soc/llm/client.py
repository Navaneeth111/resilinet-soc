"""Privacy-preserving Ollama client and deterministic offline fake adapters."""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from resilinet_soc.core.config import OllamaSettings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.domain.enums import (
    AgentRole,
    ContainmentActionType,
    SeverityLevel,
)
from resilinet_soc.llm.schemas import (
    EnglishReportLlmDraft,
    InvestigationAdvisoryLlmOutput,
    MalayalamReportLlmDraft,
    NarrativeClaimDraft,
    ThreatIntelSynthesisLlmOutput,
    TriageHypothesisDraft,
    TriageLlmOutput,
)

ModelT = TypeVar("ModelT", bound=BaseModel)

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL)


class LlmProviderError(ExternalDependencyError):
    """Raised when Ollama or an LLM adapter fails, times out, or violates schemas."""

    default_code = "LLM_PROVIDER_ERROR"

    def __init__(
        self,
        message: str,
        *,
        error_kind: str,
        model_name: str,
        attempts: int = 1,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code=f"LLM_{error_kind.upper()}",
            details={
                "error_kind": error_kind,
                "model_name": model_name,
                "attempts": attempts,
                **(details or {}),
            },
        )
        self.error_kind = error_kind
        self.model_name = model_name
        self.attempts = attempts


@dataclass(frozen=True, slots=True)
class LlmInvocationResult[ModelT: BaseModel]:
    """Schema-validated structured response from an LLM provider."""

    parsed: ModelT
    model_name: str
    attempts: int
    raw_text: str


class LlmClientProtocol(Protocol):
    """Provider-agnostic interface for structured JSON generation across agent roles."""

    def resolve_model(self, role: AgentRole, override: str | None = None) -> str: ...

    async def generate_structured(
        self,
        *,
        role: AgentRole,
        prompt: str,
        system_prompt: str,
        response_model: type[ModelT],
        model_name: str | None = None,
        temperature: float | None = None,
        context: dict[str, Any] | None = None,
    ) -> LlmInvocationResult[ModelT]: ...


def _strip_json_fences(raw_text: str) -> str:
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _extract_ollama_content(body: dict[str, Any]) -> str:
    msg = body.get("message")
    if isinstance(msg, dict):
        content = msg.get("content")
        if isinstance(content, str):
            return content
    resp = body.get("response")
    if isinstance(resp, str):
        return resp
    raise ValueError("Ollama response JSON missing 'message.content' or 'response' field.")


class OllamaClient:
    """Async HTTP client for locally hosted Ollama inference with strict schema validation."""

    def __init__(
        self,
        settings: OllamaSettings | None = None,
        *,
        max_retries: int = 2,
        default_temperature: float = 0.1,
        num_ctx: int = 8192,
        model_overrides: dict[AgentRole, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0.")
        self._settings = settings or OllamaSettings()
        self._max_retries = max_retries
        self._default_temperature = default_temperature
        self._num_ctx = num_ctx
        self._model_overrides = dict(model_overrides or {})
        self._transport = transport

    def resolve_model(self, role: AgentRole, override: str | None = None) -> str:
        """Select configured Ollama model for the agent role."""
        if override:
            return override
        if role in self._model_overrides:
            return self._model_overrides[role]
        if role in (AgentRole.DETECTION_TRIAGE, AgentRole.CORRELATION):
            return self._settings.triage_model
        if role in (AgentRole.THREAT_INTELLIGENCE, AgentRole.INVESTIGATION):
            return self._settings.enrichment_model
        return self._settings.narrative_model

    async def generate_structured(
        self,
        *,
        role: AgentRole,
        prompt: str,
        system_prompt: str,
        response_model: type[ModelT],
        model_name: str | None = None,
        temperature: float | None = None,
        context: dict[str, Any] | None = None,
    ) -> LlmInvocationResult[ModelT]:
        """Call local Ollama `/api/chat`, retry bounded failures, and validate Pydantic schema."""
        resolved_model = self.resolve_model(role, model_name)
        if not self._settings.enabled:
            raise LlmProviderError(
                "Ollama inference requested while OLLAMA_ENABLED=False.",
                error_kind="disabled",
                model_name=resolved_model,
                attempts=0,
            )

        url = f"{self._settings.base_url.rstrip('/')}/api/chat"
        temp = self._default_temperature if temperature is None else temperature
        base_prompt = prompt
        last_error_kind = "malformed_output"
        last_error_msg = "Unknown LLM failure."
        total_attempts = 1 + self._max_retries

        async with httpx.AsyncClient(
            timeout=self._settings.request_timeout_seconds,
            transport=self._transport,
        ) as client:
            for attempt in range(1, total_attempts + 1):
                payload = {
                    "model": resolved_model,
                    "stream": False,
                    "format": "json",
                    "options": {
                        "temperature": temp,
                        "num_ctx": self._num_ctx,
                    },
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": base_prompt},
                    ],
                }
                try:
                    resp = await client.post(url, json=payload)
                except httpx.TimeoutException as exc:
                    last_error_kind = "timeout"
                    last_error_msg = f"Ollama request timed out after {attempt} attempt(s): {exc}"
                    continue
                except httpx.RequestError as exc:
                    last_error_kind = "connection_error"
                    last_error_msg = f"Ollama connection error on attempt {attempt}: {exc}"
                    continue

                if resp.status_code == 404:
                    raise LlmProviderError(
                        f"Configured Ollama model '{resolved_model}' is unavailable (HTTP 404).",
                        error_kind="model_unavailable",
                        model_name=resolved_model,
                        attempts=attempt,
                    )
                if resp.status_code >= 400:
                    last_error_kind = "http_error"
                    last_error_msg = f"Ollama HTTP {resp.status_code}: {resp.text[:256]}"
                    continue

                try:
                    body = resp.json()
                    raw_text = _extract_ollama_content(body)
                    cleaned_json = _strip_json_fences(raw_text)
                    parsed_obj = json.loads(cleaned_json)
                    validated = response_model.model_validate(parsed_obj)
                    return LlmInvocationResult(
                        parsed=validated,
                        model_name=resolved_model,
                        attempts=attempt,
                        raw_text=cleaned_json,
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    if isinstance(exc, ValidationError):
                        last_error_kind = "schema_validation"
                        last_error_msg = (
                            f"LLM output failed {response_model.__name__} schema validation: {exc}"
                        )
                    else:
                        last_error_kind = "malformed_output"
                        last_error_msg = f"LLM output was malformed JSON: {exc}"
                    base_prompt = (
                        f"{prompt}\n\n"
                        f"[CORRECTION ATTEMPT {attempt}] Previous response failed parsing/schema "
                        f"validation ({last_error_msg}). Return ONLY valid JSON matching schema "
                        f"{response_model.__name__}."
                    )

        raise LlmProviderError(
            f"Ollama failed after {total_attempts} attempt(s) for model '{resolved_model}': "
            f"{last_error_msg}",
            error_kind=last_error_kind,
            model_name=resolved_model,
            attempts=total_attempts,
        )


FakeResponseHandler = Callable[[AgentRole, type[BaseModel], dict[str, Any], int], str]


class DeterministicFakeLlmClient:
    """Offline schema-enforcing fake LLM client with deterministic scenarios & fault injection."""

    def __init__(
        self,
        settings: OllamaSettings | None = None,
        *,
        max_retries: int = 2,
        custom_handler: FakeResponseHandler | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0.")
        self._settings = settings or OllamaSettings()
        self._max_retries = max_retries
        self._custom_handler = custom_handler
        self._queued_raw_outputs: list[str] = []
        self._queued_timeouts: int = 0
        self._unavailable_models: set[str] = set()
        self.call_history: list[dict[str, Any]] = []

    def queue_raw_response(self, raw_text: str) -> None:
        """Queue a raw string (including malformed/invalid JSON) for upcoming calls."""
        self._queued_raw_outputs.append(raw_text)

    def queue_timeouts(self, count: int) -> None:
        """Simulate timeout errors on the next `count` invocation attempts."""
        self._queued_timeouts += count

    def mark_model_unavailable(self, model_name: str) -> None:
        self._unavailable_models.add(model_name)

    def resolve_model(self, role: AgentRole, override: str | None = None) -> str:
        if override:
            return override
        if role in (AgentRole.DETECTION_TRIAGE, AgentRole.CORRELATION):
            return f"fake/{self._settings.triage_model}"
        if role in (AgentRole.THREAT_INTELLIGENCE, AgentRole.INVESTIGATION):
            return f"fake/{self._settings.enrichment_model}"
        return f"fake/{self._settings.narrative_model}"

    def _build_default_payload(
        self,
        *,
        role: AgentRole,
        response_model: type[BaseModel],
        context: dict[str, Any],
    ) -> dict[str, Any]:
        if response_model is TriageLlmOutput:
            event_severity = str(context.get("event_severity", "medium")).lower()
            alert_type = str(context.get("alert_type", "Security Alert"))
            net_ref = str(context.get("network_evidence_ref", "network_flow:evt-001"))
            is_benign = event_severity == "info" or "benign" in alert_type.lower()
            if is_benign:
                return TriageLlmOutput(
                    severity=SeverityLevel.INFO,
                    hypotheses=[
                        TriageHypothesisDraft(
                            hypothesis_id="hyp-benign-01",
                            statement=(
                                f"Observed routine benign traffic ({alert_type}) [{net_ref}]."
                            ),
                            confidence=0.20,
                            support_score=0.20,
                            evidence_refs=[net_ref],
                        )
                    ],
                    recommended_actions=["Log routine observation and close as benign."],
                    evidence_refs=[net_ref],
                    confidence=0.25,
                    requires_correlation=False,
                    summary=f"Benign low-signal event [{net_ref}] closed without escalation.",
                ).model_dump(mode="json")

            sev_enum = SeverityLevel(event_severity)
            return TriageLlmOutput(
                severity=sev_enum,
                hypotheses=[
                    TriageHypothesisDraft(
                        hypothesis_id="hyp-primary-01",
                        statement=(
                            f"Suspected hostile {alert_type} activity observed in telemetry "
                            f"[{net_ref}]."
                        ),
                        confidence=0.86,
                        support_score=0.86,
                        evidence_refs=[net_ref],
                    ),
                    TriageHypothesisDraft(
                        hypothesis_id="hyp-secondary-02",
                        statement=(
                            f"Possible reconnaissance or automated scan correlation [{net_ref}]."
                        ),
                        confidence=0.58,
                        support_score=0.55,
                        evidence_refs=[net_ref],
                    ),
                ],
                recommended_actions=[
                    "Correlate related network flows and enrich with threat intelligence."
                ],
                evidence_refs=[net_ref],
                confidence=0.86,
                requires_correlation=True,
                summary=f"Suspicious {alert_type} requires multi-agent correlation [{net_ref}].",
            ).model_dump(mode="json")

        if response_model is ThreatIntelSynthesisLlmOutput:
            has_network_ctx = bool(context.get("has_network_target", True))
            refs = [str(r) for r in context.get("evidence_refs", [])]
            return ThreatIntelSynthesisLlmOutput(
                contextual_summary=(
                    "Contextual CVE and RAG matches supplement observed detection evidence "
                    "without proving vulnerability exploitability."
                ),
                requires_graph_investigation=has_network_ctx,
                reasoning=(
                    "Cross-host network endpoint context warrants bounded "
                    "dependency/path traversal."
                    if has_network_ctx
                    else "Single-host event without cross-host lateral context."
                ),
                cited_refs=refs[:5],
            ).model_dump(mode="json")

        if response_model is InvestigationAdvisoryLlmOutput:
            target = str(context.get("target_asset_id", "srv-unknown"))
            refs = [str(r) for r in context.get("evidence_refs", [])]
            return InvestigationAdvisoryLlmOutput(
                suggested_action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                target_asset_id=target,
                rationale=(
                    f"Advisory suggestion to simulate isolation on '{target}' pending "
                    "deterministic blast-radius policy and analyst review."
                ),
                evidence_refs=refs[:5],
                advisory_only=True,
            ).model_dump(mode="json")

        if response_model is EnglishReportLlmDraft:
            return self._build_default_english_report(context).model_dump(mode="json")

        if response_model is MalayalamReportLlmDraft:
            return self._build_default_malayalam_translation(context).model_dump(mode="json")

        raise LlmProviderError(
            f"Unsupported fake response schema '{response_model.__name__}'.",
            error_kind="unsupported_schema",
            model_name=self.resolve_model(role),
        )

    @staticmethod
    def _build_default_english_report(context: dict[str, Any]) -> EnglishReportLlmDraft:
        inc_id = str(context.get("incident_id", "inc-unknown"))
        title = str(context.get("incident_title", f"Security Incident {inc_id}"))
        severity = str(context.get("severity", "high"))
        source_ip = str(context.get("source_ip", "192.0.2.10"))
        dest_ip = str(context.get("dest_ip", "10.0.0.5"))
        mitre_ids = [str(m) for m in context.get("mitre_ids", [])]
        cve_ids = [str(c) for c in context.get("cve_ids", [])]
        primary_tags = [str(t) for t in context.get("primary_tags", [])]
        secondary_tags = [str(t) for t in context.get("secondary_tags", [])]
        contextual_tags = [str(t) for t in context.get("contextual_tags", [])]
        recommendations = [
            str(r) for r in context.get("recommendations", ["Review incident and approve policy."])
        ]

        primary_ref = primary_tags[0] if primary_tags else secondary_tags[0]
        sec_str = " ".join(secondary_tags[:4])
        ctx_str = " ".join(contextual_tags[:3])
        mitre_clause = (
            f" Mapped MITRE ATT&CK indicators include {', '.join(mitre_ids)}."
            if mitre_ids
            else ""
        )
        cve_clause = (
            f" Contextual service catalog references include {', '.join(cve_ids)} "
            f"(contextual observation only {ctx_str})."
            if cve_ids and ctx_str
            else ""
        )

        exec_summary = (
            f"Incident {inc_id} was escalated at {severity} severity after anomalous traffic "
            f"between {source_ip} and {dest_ip} was verified in network telemetry {primary_ref}. "
            "Automated multi-agent correlation and deterministic risk scoring evaluated "
            f"downstream impact using immutable evidence references {sec_str or primary_ref}. "
            "No containment action is authorized by LLM agents directly; any response remains "
            "subject to deterministic policy gates and analyst approval."
        )
        # Pad executive summary cleanly with evidence-grounded prose toward ~200 words if short
        filler = (
            f" Continuous monitoring and citation validation across {primary_ref} confirm that "
            "all analytical claims in this executive brief map directly to persisted evidence "
            f"artifacts for incident {inc_id}, preserving provenance across detection triage, "
            "correlation, enrichment, network graph exploration, and blast-radius scoring."
        )
        while len(exec_summary.split()) < 165:
            exec_summary += filler

        tech_narrative = (
            f"Technical investigation for incident {inc_id} confirmed primary observed network "
            f"telemetry from {source_ip} targeting {dest_ip} at severity {severity} {primary_ref}."
            f"{mitre_clause} Correlation and blast-radius assessment integrated downstream "
            f"evidence {sec_str or primary_ref}.{cve_clause} "
            f"Recommended containment controls remain strictly advisory and routed through "
            "deterministic policy checks."
        )
        tech_filler = (
            f" Evidence verification traces telemetry {primary_ref} through correlated analysis "
            f"{sec_str or primary_ref} so analysts can inspect exact provenance, blast-radius "
            "weights, and graph dependencies before deciding simulation containment."
        )
        while len(tech_narrative.split()) < 390:
            tech_narrative += tech_filler

        claims: list[NarrativeClaimDraft] = [
            NarrativeClaimDraft(
                statement=(
                    f"Primary network telemetry recorded anomalous traffic from {source_ip} to "
                    f"{dest_ip} at {severity} severity {primary_ref}."
                ),
                claims_observed_event_fact=True,
            ),
        ]
        for tag in secondary_tags[:3]:
            claims.append(
                NarrativeClaimDraft(
                    statement=(
                        f"Analytical correlation and assessment for {inc_id} is backed by "
                        f"evidence {tag}."
                    ),
                    claims_observed_event_fact=False,
                )
            )
        if contextual_tags:
            claims.append(
                NarrativeClaimDraft(
                    statement=(
                        f"Contextual threat catalog references supplement analysis "
                        f"{contextual_tags[0]} without serving as exploit proof."
                    ),
                    claims_observed_event_fact=False,
                    claimed_as_contextual_observation=True,
                )
            )

        return EnglishReportLlmDraft(
            title=title,
            executive_summary=exec_summary.strip(),
            technical_narrative=tech_narrative.strip(),
            recommendations=recommendations,
            claims=claims,
        )

    @staticmethod
    def _build_default_malayalam_translation(context: dict[str, Any]) -> MalayalamReportLlmDraft:
        en_title = str(context.get("english_title", "Incident Report"))
        inc_id = str(context.get("incident_id", "inc-unknown"))
        severity = str(context.get("severity", "high"))
        source_ip = str(context.get("source_ip", "192.0.2.10"))
        dest_ip = str(context.get("dest_ip", "10.0.0.5"))
        mitre_ids = [str(m) for m in context.get("mitre_ids", [])]
        cve_ids = [str(c) for c in context.get("cve_ids", [])]
        en_claims: list[dict[str, Any]] = list(context.get("english_claims", []))
        all_tags = [str(t) for t in context.get("citation_tags", [])]
        recs = [str(r) for r in context.get("recommendations", [])]

        # Extract exact inline [source:id] tags per English claim so citation parity holds 1:1
        tag_re = re.compile(r"\[[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.:/#-]+\]")
        translated_claims: list[NarrativeClaimDraft] = []
        for idx, cl in enumerate(en_claims, start=1):
            stmt = str(cl.get("statement", ""))
            tags = tag_re.findall(stmt)
            tag_block = " ".join(tags)
            translated_claims.append(
                NarrativeClaimDraft(
                    statement=(
                        f"സംഭവം {inc_id} ({severity}): {source_ip} -> {dest_ip} വിശകലന "
                        f"നിരീക്ഷണം #{idx} തെളിവ് അടിസ്ഥാനത്തിൽ സ്ഥിരീകരിച്ചു {tag_block}."
                    ).strip(),
                    claims_observed_event_fact=bool(cl.get("claims_observed_event_fact", True)),
                    claimed_as_contextual_observation=bool(
                        cl.get("claimed_as_contextual_observation", False)
                    ),
                )
            )

        formatted_tags = [f"[{t}]" if not t.startswith("[") else t for t in all_tags]
        tags_inline = " ".join(formatted_tags)
        ids_inline = " ".join([*mitre_ids, *cve_ids])
        ml_exec = (
            f"സുരക്ഷാ സംഭവം {inc_id} ({severity}) സംബന്ധിച്ച എക്സിക്യൂട്ടീവ് സംഗ്രഹം: "
            f"{source_ip} മുതൽ {dest_ip} വരെയുള്ള നെറ്റ്‌വർക്ക് പ്രവർത്തനം പരിശോധിച്ചു "
            f"{tags_inline}. {ids_inline}".strip()
        )
        ml_tech = (
            f"സാങ്കേതിക വിശകലനം ({inc_id}, {severity}): {source_ip} -> {dest_ip} "
            f"സാങ്കേതിക തെളിവുകളും ബ്ലാസ്റ്റ്-റേഡിയസ് മൂല്യനിർണ്ണയവും "
            f"രേഖപ്പെടുത്തി {tags_inline}. {ids_inline}".strip()
        )
        ml_recs = [f"ശുപാർശ: {rec}" for rec in recs] or [
            f"ശുപാർശ: {inc_id} നിയന്ത്രണ നടപടികൾ അനലിസ്റ്റ് അനുമതിക്കായി സമർപ്പിക്കുക."
        ]

        return MalayalamReportLlmDraft(
            title=f"{en_title} (മലയാളം)",
            executive_summary=ml_exec,
            technical_narrative=ml_tech,
            recommendations=ml_recs,
            translated_claims=translated_claims,
        )

    async def generate_structured(
        self,
        *,
        role: AgentRole,
        prompt: str,
        system_prompt: str,
        response_model: type[ModelT],
        model_name: str | None = None,
        temperature: float | None = None,
        context: dict[str, Any] | None = None,
    ) -> LlmInvocationResult[ModelT]:
        resolved_model = self.resolve_model(role, model_name)
        if resolved_model in self._unavailable_models or (
            model_name is not None and model_name in self._unavailable_models
        ):
            raise LlmProviderError(
                f"Fake model '{resolved_model}' marked unavailable.",
                error_kind="model_unavailable",
                model_name=resolved_model,
                attempts=1,
            )

        ctx = dict(context or {})
        total_attempts = 1 + self._max_retries
        last_kind = "malformed_output"
        last_msg = "Unknown fake LLM error."

        for attempt in range(1, total_attempts + 1):
            self.call_history.append(
                {
                    "role": role.value,
                    "model_name": resolved_model,
                    "response_model": response_model.__name__,
                    "attempt": attempt,
                }
            )
            if self._queued_timeouts > 0:
                self._queued_timeouts -= 1
                last_kind = "timeout"
                last_msg = f"Simulated LLM timeout on attempt {attempt}."
                continue

            if self._queued_raw_outputs:
                raw_text = self._queued_raw_outputs.pop(0)
            elif self._custom_handler is not None:
                raw_text = self._custom_handler(role, response_model, ctx, attempt)
            else:
                raw_text = json.dumps(
                    self._build_default_payload(
                        role=role, response_model=response_model, context=ctx
                    )
                )

            try:
                cleaned = _strip_json_fences(raw_text)
                parsed_obj = json.loads(cleaned)
                validated = response_model.model_validate(parsed_obj)
                return LlmInvocationResult(
                    parsed=validated,
                    model_name=resolved_model,
                    attempts=attempt,
                    raw_text=cleaned,
                )
            except (ValueError, json.JSONDecodeError) as exc:
                if isinstance(exc, ValidationError):
                    last_kind = "schema_validation"
                    last_msg = f"Schema validation error: {exc}"
                else:
                    last_kind = "malformed_output"
                    last_msg = f"Malformed JSON output: {exc}"

        raise LlmProviderError(
            f"Fake LLM failed after {total_attempts} attempt(s): {last_msg}",
            error_kind=last_kind,
            model_name=resolved_model,
            attempts=total_attempts,
        )
