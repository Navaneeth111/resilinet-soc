"""Optional live/runtime integration profiles (Native LangGraph and Live Ollama)."""

import importlib
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from resilinet_soc.agents import (
    AgentExecutionContext,
    AgentWorkflowState,
    ConditionalWorkflowOrchestrator,
    CorrelationAgent,
    DetectionTriageAgent,
    InvestigationAgent,
    ReportingAgent,
    ThreatIntelligenceAgent,
    build_native_langgraph,
    route_after_enrichment,
    route_after_triage,
    run_benign_summary_node,
    run_risk_assessment_node,
)
from resilinet_soc.audit import SqlAlchemyAuditRepository
from resilinet_soc.core.config import Settings
from resilinet_soc.domain.enums import AgentRole, DataOrigin, SeverityLevel
from resilinet_soc.domain.ocsf import NetworkEndpoint, NetworkTrafficMetrics, SecurityFindingEvent
from resilinet_soc.evaluation.models import IntegrationProfileReport
from resilinet_soc.evidence import SqlAlchemyEvidenceMapRepository
from resilinet_soc.llm import DeterministicFakeLlmClient, OllamaClient, TriageLlmOutput


async def run_native_langgraph_profile(
    session_factory: Any,
    settings: Settings,
) -> IntegrationProfileReport:
    """Compile and execute unmodified `build_native_langgraph` when langgraph is installed."""
    try:
        importlib.import_module("langgraph.graph")
    except ImportError as exc:
        return IntegrationProfileReport(
            profile_name="native_langgraph",
            status="NOT EXECUTED",
            reason=(
                f"Optional dependency 'langgraph' is not installed ({exc}). Install extra "
                "'resilinet-soc[ai]' to enable native StateGraph verification."
            ),
            details={"package": "langgraph", "installed": False},
        )

    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    now = datetime(2026, 12, 4, 7, 0, tzinfo=UTC)

    benign_evt = SecurityFindingEvent(
        event_id="evt-lg-benign",
        correlation_id="corr-lg-benign",
        data_origin=DataOrigin.SIMULATED.value,
        alert_type="BENIGN",
        severity=SeverityLevel.INFO.value,
        occurred_at=now,
        ingested_at=now,
        source=NetworkEndpoint(ip="192.0.2.10", port=41000),
        destination=NetworkEndpoint(ip="10.0.0.10", port=443),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="https", duration_seconds=0.1),
        raw_payload_sha256="d" * 64,
    )
    attack_evt = SecurityFindingEvent(
        event_id="evt-lg-attack",
        correlation_id="corr-lg-attack",
        data_origin=DataOrigin.SIMULATED.value,
        alert_type="SSH Brute Force",
        severity=SeverityLevel.HIGH.value,
        occurred_at=now,
        ingested_at=now,
        source=NetworkEndpoint(ip="198.51.100.12", port=41001),
        destination=NetworkEndpoint(ip="10.0.0.12", port=22, asset_id="srv-ssh-lg"),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh", duration_seconds=2.0),
        raw_payload_sha256="e" * 64,
    )

    triage = DetectionTriageAgent()
    corr = CorrelationAgent()
    ti = ThreatIntelligenceAgent()
    inv = InvestigationAgent()
    rep = ReportingAgent()

    checks_passed = 0
    checks_total = 2
    details: dict[str, Any] = {}

    for label, evt in (("benign", benign_evt), ("suspicious", attack_evt)):
        async with (
            audit_repo.serialized_transaction(),
            session_factory() as session,
        ):
            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )

            async def _n_triage(d: dict[str, Any]) -> dict[str, Any]:
                st = d["state"]
                nxt = await triage.run(st, d["ctx"])
                r = route_after_triage(nxt, d["ctx"].settings.agent)
                return {
                    "state": nxt.model_copy(update={"route_history": [*nxt.route_history, r]}),
                    "ctx": d["ctx"],
                }

            async def _n_benign(d: dict[str, Any]) -> dict[str, Any]:
                return {
                    "state": await run_benign_summary_node(d["state"], d["ctx"]),
                    "ctx": d["ctx"],
                }

            async def _n_corr(d: dict[str, Any]) -> dict[str, Any]:
                return {"state": await corr.run(d["state"], d["ctx"]), "ctx": d["ctx"]}

            async def _n_ti(d: dict[str, Any]) -> dict[str, Any]:
                return {"state": await ti.run(d["state"], d["ctx"]), "ctx": d["ctx"]}

            async def _n_inv(d: dict[str, Any]) -> dict[str, Any]:
                return {"state": await inv.run(d["state"], d["ctx"]), "ctx": d["ctx"]}

            async def _n_risk(d: dict[str, Any]) -> dict[str, Any]:
                return {
                    "state": await run_risk_assessment_node(
                        d["state"], d["ctx"], investigation_agent=inv
                    ),
                    "ctx": d["ctx"],
                }

            async def _n_rep(d: dict[str, Any]) -> dict[str, Any]:
                return {"state": await rep.run(d["state"], d["ctx"]), "ctx": d["ctx"]}

            compiled = build_native_langgraph(
                detection_triage=_n_triage,
                benign_summary=_n_benign,
                correlation=_n_corr,
                threat_intelligence=_n_ti,
                investigation=_n_inv,
                risk_assessment=_n_risk,
                reporting=_n_rep,
                triage_router=lambda d: route_after_triage(
                    d["state"], d["ctx"].settings.agent
                ).value,
                enrichment_router=lambda d: route_after_enrichment(d["state"]).value,
            )
            init = AgentWorkflowState(
                workflow_run_id=f"run-lg-{label}",
                correlation_id=evt.correlation_id,
                incident_id=f"inc-lg-{label}",
                event=evt,
            )
            lg_res = await compiled.ainvoke({"state": init, "ctx": ctx})
            lg_state: AgentWorkflowState = lg_res["state"]
            off_state = await ConditionalWorkflowOrchestrator().run(init, ctx)
            await session.rollback()

            parity_ok = (
                lg_state.status == off_state.status
                and lg_state.executed_agents == off_state.executed_agents
            )
            if parity_ok:
                checks_passed += 1
            details[label] = {
                "langgraph_status": lg_state.status,
                "offline_status": off_state.status,
                "langgraph_agents": [a.value for a in lg_state.executed_agents],
                "offline_agents": [a.value for a in off_state.executed_agents],
            }

    return IntegrationProfileReport(
        profile_name="native_langgraph",
        status="EXECUTED_PASSED" if checks_passed == checks_total else "EXECUTED_FAILED",
        reason=(
            "Compiled native LangGraph StateGraph and compared outputs vs "
            "ConditionalWorkflowOrchestrator."
        ),
        checks_passed=checks_passed,
        checks_total=checks_total,
        details=details,
    )


async def run_live_ollama_profile(settings: Settings) -> IntegrationProfileReport:
    """Connect to configured local Ollama daemon (without auto-pulling models) if enabled/up."""
    base_url = settings.ollama.base_url.rstrip("/")
    tags_url = f"{base_url}/api/tags"
    if not settings.ollama.enabled:
        # Probe reachability safely so operator sees accurate local daemon status too
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(tags_url)
            daemon_note = f"HTTP {resp.status_code} at {tags_url}, but OLLAMA_ENABLED=False."
        except Exception as exc:
            daemon_note = f"Daemon unreachable at {tags_url} ({type(exc).__name__})."
        return IntegrationProfileReport(
            profile_name="live_ollama",
            status="NOT EXECUTED",
            reason=f"Live Ollama profile skipped (disabled in config): {daemon_note}",
            details={"ollama_enabled": False, "base_url": base_url},
        )

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(tags_url)
            resp.raise_for_status()
            available_models = [
                str(m.get("name", "")) for m in resp.json().get("models", []) if isinstance(m, dict)
            ]
    except Exception as exc:
        return IntegrationProfileReport(
            profile_name="live_ollama",
            status="NOT EXECUTED",
            reason=f"Local Ollama daemon unreachable at {tags_url}: {type(exc).__name__}: {exc}",
            details={"ollama_enabled": True, "base_url": base_url},
        )

    required_model = settings.ollama.triage_model
    if not any(
        m == required_model or m.startswith(f"{required_model.split(':')[0]}:")
        for m in available_models
    ):
        return IntegrationProfileReport(
            profile_name="live_ollama",
            status="NOT EXECUTED",
            reason=(
                f"Configured triage model '{required_model}' is not available on Ollama at "
                f"{base_url} (auto-download prohibited). Available={available_models}"
            ),
            details={"available_models": available_models, "required_model": required_model},
        )

    client_adapter = OllamaClient(settings.ollama)
    t0 = time.perf_counter()
    try:
        res = await client_adapter.generate_structured(
            role=AgentRole.DETECTION_TRIAGE,
            prompt=(
                "Evaluate observed TCP/22 SSH traffic burst (24 packets in 12s) and emit valid "
                "TriageLlmOutput JSON citing [network_flow:evt-ollama-probe]."
            ),
            system_prompt="Respond only with strict JSON matching TriageLlmOutput.",
            response_model=TriageLlmOutput,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return IntegrationProfileReport(
            profile_name="live_ollama",
            status="EXECUTED_PASSED",
            reason="Verified live Ollama JSON schema inference without model auto-pull.",
            checks_passed=1,
            checks_total=1,
            details={
                "model": res.model_name,
                "attempts": res.attempts,
                "latency_ms": latency_ms,
                "predicted_severity": res.parsed.severity.value,
            },
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return IntegrationProfileReport(
            profile_name="live_ollama",
            status="EXECUTED_FAILED",
            reason=f"Live Ollama structured inference failed: {type(exc).__name__}: {exc}",
            checks_passed=0,
            checks_total=1,
            details={"model": required_model, "latency_ms": latency_ms},
        )
