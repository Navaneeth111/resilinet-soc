"""Stage-by-stage monotonic workflow latency evaluator without modifying production agents."""

import time
from typing import Any

from resilinet_soc.agents import (
    AgentExecutionContext,
    AgentWorkflowState,
    ConditionalWorkflowOrchestrator,
    CorrelationAgent,
    DetectionTriageAgent,
    InvestigationAgent,
    ReportingAgent,
    ThreatIntelligenceAgent,
    route_after_enrichment,
    route_after_triage,
)
from resilinet_soc.domain.enums import AgentRole, LangGraphRouteDecision
from resilinet_soc.evaluation.models import (
    ExecutionProfileKind,
    StageLatencySummary,
    WorkflowPerformanceReport,
    compute_ratio_metric,
)
from resilinet_soc.evidence.validator import EvidenceClaimValidator
from resilinet_soc.llm import (
    EnglishReportLlmDraft,
    LlmClientProtocol,
    LlmInvocationResult,
    LlmProviderError,
    MalayalamReportLlmDraft,
)
from resilinet_soc.reporting import EvidenceBackedReportingService
from resilinet_soc.risk import BlastRadiusService


class _TimingLlmSpy:
    """Transparent proxy measuring EN/ML LLM inference time, timeouts, and retries."""

    def __init__(self, inner: LlmClientProtocol) -> None:
        self._inner = inner
        self.en_ms: float = 0.0
        self.ml_ms: float = 0.0
        self.timeout_count: int = 0
        self.retry_count: int = 0

    def reset_run_counters(self) -> None:
        self.en_ms = 0.0
        self.ml_ms = 0.0
        self.timeout_count = 0
        self.retry_count = 0

    def resolve_model(self, role: AgentRole, override: str | None = None) -> str:
        return self._inner.resolve_model(role, override)

    async def generate_structured(
        self,
        *,
        role: AgentRole,
        prompt: str,
        system_prompt: str,
        response_model: type[Any],
        model_name: str | None = None,
        temperature: float | None = None,
        context: dict[str, Any] | None = None,
    ) -> LlmInvocationResult[Any]:
        t0 = time.perf_counter()
        try:
            res = await self._inner.generate_structured(
                role=role,
                prompt=prompt,
                system_prompt=system_prompt,
                response_model=response_model,
                model_name=model_name,
                temperature=temperature,
                context=context,
            )
        except LlmProviderError as exc:
            if exc.error_kind == "timeout":
                self.timeout_count += 1
            if exc.attempts > 1:
                self.retry_count += exc.attempts - 1
            raise
        elapsed = (time.perf_counter() - t0) * 1000.0
        if res.attempts > 1:
            self.retry_count += res.attempts - 1
        if response_model is EnglishReportLlmDraft:
            self.en_ms += elapsed
        elif response_model is MalayalamReportLlmDraft:
            self.ml_ms += elapsed
        return res


class _TimingValidatorSpy(EvidenceClaimValidator):
    """Wraps EvidenceClaimValidator solely to record validation stage latency."""

    def __init__(self, repository: Any, *, max_hallucination_rate: float) -> None:
        super().__init__(repository, max_hallucination_rate=max_hallucination_rate)
        self.validation_ms: float = 0.0

    def reset_run_counter(self) -> None:
        self.validation_ms = 0.0

    async def validate_claims(self, *args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter()
        out = await super().validate_claims(*args, **kwargs)
        self.validation_ms += (time.perf_counter() - t0) * 1000.0
        return out


class WorkflowPerformanceEvaluator:
    """Benchmarks stage latencies cleanly using monotonic `time.perf_counter()`."""

    @staticmethod
    def _summarize_stage(name: str, values: list[float]) -> StageLatencySummary:
        if not values:
            return StageLatencySummary(
                stage_name=name,
                sample_count=0,
                mean_ms=compute_ratio_metric(0, 0, formula=f"sum(ms[{name}]) / count"),
                min_ms=None,
                max_ms=None,
                p95_ms=None,
            )
        ordered = sorted(values)
        p95_idx = min(len(ordered) - 1, max(0, int(0.95 * (len(ordered) - 1))))
        total_ms = sum(ordered)
        return StageLatencySummary(
            stage_name=name,
            sample_count=len(ordered),
            mean_ms=compute_ratio_metric(
                round(total_ms, 6),
                len(ordered),
                formula=f"sum(ms[{name}]) / sample_count",
                decimals=3,
            ),
            min_ms=round(ordered[0], 3),
            max_ms=round(ordered[-1], 3),
            p95_ms=round(ordered[p95_idx], 3),
        )

    async def run_instrumented_batch(
        self,
        initial_states: list[AgentWorkflowState],
        *,
        ctx_factory: Any,
        llm_client: LlmClientProtocol,
        execution_profile: ExecutionProfileKind,
        warmth_mode: str,
        rag_service: Any = None,
        graph_repository: Any = None,
    ) -> tuple[list[AgentWorkflowState], WorkflowPerformanceReport]:
        """Execute states via unmodified workflow components with per-stage timing."""
        stage_times: dict[str, list[float]] = {
            "total_workflow": [],
            "triage": [],
            "correlation": [],
            "threat_intelligence": [],
            "investigation": [],
            "blast_radius": [],
            "reporting": [],
            "english_generation": [],
            "malayalam_translation": [],
            "evidence_validation": [],
        }

        completed_cnt = 0
        failed_cnt = 0
        benign_cnt = 0
        graph_cnt = 0
        timeout_cnt = 0
        retry_cnt = 0
        rag_deg_cnt = 0
        regen_cnt = 0
        results: list[AgentWorkflowState] = []

        triage_agent = DetectionTriageAgent()
        corr_agent = CorrelationAgent()
        ti_agent = ThreatIntelligenceAgent(rag_service=rag_service)
        inv_agent = InvestigationAgent(graph_repository=graph_repository)

        for init_state in initial_states:
            ctx = ctx_factory()
            llm_spy = _TimingLlmSpy(llm_client)
            val_spy = _TimingValidatorSpy(
                ctx.evidence_repository,
                max_hallucination_rate=ctx.settings.agent.max_hallucination_rate,
            )
            rep_svc = EvidenceBackedReportingService(
                llm_client=llm_spy,
                agent_settings=ctx.settings.agent,
                evidence_repository=ctx.evidence_repository,
                claim_validator=val_spy,
                audit_repository=ctx.audit_repository,
                event_bus=ctx.event_bus,
            )
            rep_agent = ReportingAgent(reporting_service=rep_svc)

            timed_ctx = AgentExecutionContext(
                session=ctx.session,
                settings=ctx.settings,
                llm_client=llm_spy,
                evidence_repository=ctx.evidence_repository,
                audit_repository=ctx.audit_repository,
                event_bus=ctx.event_bus,
                dependency_outcome=ctx.dependency_outcome,
                attack_path_outcome=ctx.attack_path_outcome,
                metadata=ctx.metadata,
            )

            # Wrap agent run callables solely to measure stage boundaries
            class _AgentAdapter:
                def __init__(self, agent: Any, role: AgentRole, bucket: str) -> None:
                    self._agent = agent
                    self.role = role
                    self._bucket = bucket

                async def run(
                    self, st: AgentWorkflowState, c: AgentExecutionContext
                ) -> AgentWorkflowState:
                    t0 = time.perf_counter()
                    out: AgentWorkflowState = await self._agent.run(st, c)
                    stage_times[self._bucket].append((time.perf_counter() - t0) * 1000.0)
                    return out

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._agent, name)

            class _TimedRiskService(BlastRadiusService):
                async def assess_from_input(self, *args: Any, **kwargs: Any) -> Any:
                    t0 = time.perf_counter()
                    out = await super().assess_from_input(*args, **kwargs)
                    stage_times["blast_radius"].append((time.perf_counter() - t0) * 1000.0)
                    return out

            t_total0 = time.perf_counter()
            llm_spy.reset_run_counters()
            val_spy.reset_run_counter()

            timed_risk = _TimedRiskService(
                settings=ctx.settings.risk,
                evidence_repository=ctx.evidence_repository,
                audit_repository=ctx.audit_repository,
            )

            orchestrator = ConditionalWorkflowOrchestrator(
                triage_agent=_AgentAdapter(  # type: ignore[arg-type]
                    triage_agent, AgentRole.DETECTION_TRIAGE, "triage"
                ),
                correlation_agent=_AgentAdapter(  # type: ignore[arg-type]
                    corr_agent, AgentRole.CORRELATION, "correlation"
                ),
                threat_intel_agent=_AgentAdapter(  # type: ignore[arg-type]
                    ti_agent, AgentRole.THREAT_INTELLIGENCE, "threat_intelligence"
                ),
                investigation_agent=_AgentAdapter(  # type: ignore[arg-type]
                    inv_agent, AgentRole.INVESTIGATION, "investigation"
                ),
                reporting_agent=_AgentAdapter(  # type: ignore[arg-type]
                    rep_agent, AgentRole.REPORTING, "reporting"
                ),
                risk_service=timed_risk,
            )
            final_state = await orchestrator.run_with_recovery(init_state, timed_ctx)
            total_ms = (time.perf_counter() - t_total0) * 1000.0
            stage_times["total_workflow"].append(total_ms)
            if llm_spy.en_ms > 0.0:
                stage_times["english_generation"].append(llm_spy.en_ms)
            if llm_spy.ml_ms > 0.0:
                stage_times["malayalam_translation"].append(llm_spy.ml_ms)
            if val_spy.validation_ms > 0.0:
                stage_times["evidence_validation"].append(val_spy.validation_ms)

            results.append(final_state)
            if final_state.status == "failed":
                failed_cnt += 1
            else:
                completed_cnt += 1
            if (
                route_after_triage(final_state, timed_ctx.settings.agent)
                == LangGraphRouteDecision.CLOSE_BENIGN
            ):
                benign_cnt += 1
            elif (
                route_after_enrichment(final_state) == LangGraphRouteDecision.INVESTIGATE_GRAPH
                and AgentRole.INVESTIGATION in final_state.executed_agents
            ):
                graph_cnt += 1

            timeout_cnt += llm_spy.timeout_count
            retry_cnt += llm_spy.retry_count
            if any("RAG contextual retrieval degraded" in w for w in final_state.warnings):
                rag_deg_cnt += 1
            if (
                final_state.english_report is not None
                and final_state.english_report.regeneration_attempts > 0
            ):
                regen_cnt += 1

        runs = len(initial_states)
        summaries = [
            self._summarize_stage(stage_name, stage_times[stage_name])
            for stage_name in (
                "total_workflow",
                "triage",
                "correlation",
                "threat_intelligence",
                "investigation",
                "blast_radius",
                "reporting",
                "english_generation",
                "malayalam_translation",
                "evidence_validation",
            )
        ]
        suspicious_runs = runs - benign_cnt
        report = WorkflowPerformanceReport(
            execution_profile=execution_profile,
            warmth_mode=(
                "cold_start"
                if warmth_mode == "cold_start"
                else ("warm" if warmth_mode == "warm" else "mixed")
            ),
            runs_attempted=runs,
            workflow_completion_rate=compute_ratio_metric(
                completed_cnt, runs, formula="completed_runs / runs_attempted"
            ),
            workflow_failure_rate=compute_ratio_metric(
                failed_cnt, runs, formula="failed_runs / runs_attempted"
            ),
            benign_shortcut_frequency=compute_ratio_metric(
                benign_cnt, runs, formula="benign_shortcut_runs / runs_attempted"
            ),
            graph_investigation_frequency=compute_ratio_metric(
                graph_cnt,
                suspicious_runs,
                formula="graph_investigated_runs / suspicious_runs",
            ),
            llm_timeout_frequency=compute_ratio_metric(
                timeout_cnt, runs, formula="llm_timeouts / runs_attempted"
            ),
            llm_retry_frequency=compute_ratio_metric(
                retry_cnt, runs, formula="llm_retries / runs_attempted"
            ),
            rag_degradation_frequency=compute_ratio_metric(
                rag_deg_cnt,
                suspicious_runs,
                formula="rag_degraded_runs / suspicious_runs",
            ),
            report_regeneration_frequency=compute_ratio_metric(
                regen_cnt,
                suspicious_runs,
                formula="en_report_regenerated_runs / suspicious_runs",
            ),
            stage_latencies=summaries,
            note=(
                f"Monotonic perf_counter() latencies collected under '{execution_profile}' "
                f"({warmth_mode}) profile excluding dataset loading/fixture setup. Do not compare "
                "offline DeterministicFakeLlmClient latencies with live Ollama daemon latency."
            ),
        )
        return results, report
