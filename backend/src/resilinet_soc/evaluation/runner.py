"""Reproducible Milestone 6B EvaluationExperimentRunner & MetricsAggregator."""

import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

from resilinet_soc.agents import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.audit import SqlAlchemyAuditRepository
from resilinet_soc.containment import POLICY_VERSION
from resilinet_soc.core.config import (
    AgentSettings,
    DatabaseSettings,
    Neo4jSettings,
    RiskSettings,
    SafetySettings,
    Settings,
)
from resilinet_soc.domain.enums import DataOrigin
from resilinet_soc.evaluation.blast_radius_eval import BlastRadiusEvaluator
from resilinet_soc.evaluation.containment_eval import ContainmentPolicyEvaluatorSuite
from resilinet_soc.evaluation.dataset_loader import CicIds2017DatasetLoader
from resilinet_soc.evaluation.evidence_eval import EvidenceEvaluator
from resilinet_soc.evaluation.exporter import ResultExporter, sanitize_artifact_payload
from resilinet_soc.evaluation.fault_injection import FaultInjectionSuite
from resilinet_soc.evaluation.ground_truth import GroundTruthAdapter
from resilinet_soc.evaluation.models import (
    BilingualHumanAnnotation,
    BlindedEvaluationItem,
    DatasetSplitConfig,
    EvaluationSuiteResult,
    ExperimentManifest,
    ReportingSampleOutcome,
)
from resilinet_soc.evaluation.profiles import (
    run_live_ollama_profile,
    run_native_langgraph_profile,
)
from resilinet_soc.evaluation.reporting_eval import ReportingEvaluator
from resilinet_soc.evaluation.triage_eval import TriageEvaluator
from resilinet_soc.evaluation.workflow_eval import WorkflowPerformanceEvaluator
from resilinet_soc.evidence import PersistentEvidenceMapHook, SqlAlchemyEvidenceMapRepository
from resilinet_soc.graph import (
    AssetNode,
    GraphEdge,
    GraphRelationshipType,
    InMemoryNetworkGraphRepository,
    ServiceNode,
)
from resilinet_soc.infrastructure.database import (
    Base,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput
from resilinet_soc.knowledge import KnowledgeDocument, KnowledgeRagService
from resilinet_soc.llm import DeterministicFakeLlmClient
from resilinet_soc.risk import BASELINE_FORMULA_VERSION


def _detect_git_commit(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return "unavailable"


def _detect_software_version() -> str:
    try:
        return pkg_version("resilinet-soc")
    except PackageNotFoundError:
        return "0.1.0-workspace"


class MetricsAggregator:
    """Computes aggregated EvaluationSuiteResult fields consistently from raw sub-reports."""

    @staticmethod
    def build_manifest(
        *,
        experiment_id: str,
        settings: Settings,
        dataset_validation: Any,
        split_config: DatasetSplitConfig,
        evaluated_count: int,
        warnings: list[str],
        repo_root: Path,
        timestamp_utc: datetime | None = None,
    ) -> ExperimentManifest:
        provider_cfg = sanitize_artifact_payload(
            {
                "ollama_enabled": settings.ollama.enabled,
                "ollama_base_url": settings.ollama.base_url,
                "chroma_enabled": settings.chroma.enabled,
                "neo4j_enabled": settings.neo4j.enabled,
                "kafka_enabled": settings.kafka.enabled,
                "containment_mode": settings.safety.containment_mode,
            }
        )
        return ExperimentManifest(
            experiment_id=experiment_id,
            timestamp_utc=timestamp_utc or datetime.now(UTC),
            dataset_name=dataset_validation.dataset_name,
            dataset_version=dataset_validation.dataset_version,
            dataset_kind=dataset_validation.dataset_kind,
            dataset_file_hashes=dataset_validation.source_file_sha256s,
            split_config=split_config,
            random_seed=split_config.random_seed,
            provider_config=provider_cfg,
            model_names={
                "triage": f"fake/{settings.ollama.triage_model}"
                if not settings.ollama.enabled
                else settings.ollama.triage_model,
                "enrichment": f"fake/{settings.ollama.enrichment_model}"
                if not settings.ollama.enabled
                else settings.ollama.enrichment_model,
                "narrative": f"fake/{settings.ollama.narrative_model}"
                if not settings.ollama.enabled
                else settings.ollama.narrative_model,
            },
            evaluation_config={
                "max_bfs_depth": settings.neo4j.max_bfs_depth,
                "max_dfs_depth": settings.neo4j.max_dfs_depth,
                "max_path_results": settings.neo4j.max_path_results,
                "max_hallucination_rate": settings.agent.max_hallucination_rate,
                "max_regeneration_attempts": settings.agent.max_regeneration_attempts,
                "weights": {
                    "asset_importance": settings.risk.weight_asset_importance,
                    "network_dependency": settings.risk.weight_network_dependency,
                    "service_criticality": settings.risk.weight_service_criticality,
                    "operational_impact": settings.risk.weight_operational_impact,
                },
            },
            formula_version=BASELINE_FORMULA_VERSION,
            policy_version=POLICY_VERSION,
            software_version=_detect_software_version(),
            git_commit=_detect_git_commit(repo_root),
            evaluated_samples_count=evaluated_count,
            excluded_samples_count=dataset_validation.excluded_rows_count,
            warnings=warnings,
            failed_or_excluded_cases=[
                row.model_dump(mode="json") for row in dataset_validation.excluded_samples
            ],
        )


class EvaluationExperimentRunner:
    """Runs complete offline/optional-live Milestone 6B experiments reproducibly."""

    def __init__(self, *, repo_root: Path | None = None) -> None:
        self._repo_root = repo_root or Path(__file__).resolve().parents[3]
        self._loader = CicIds2017DatasetLoader()
        self._gt_adapter = GroundTruthAdapter()
        self._triage_eval = TriageEvaluator()
        self._evidence_eval = EvidenceEvaluator()
        self._reporting_eval = ReportingEvaluator()
        self._br_eval = BlastRadiusEvaluator()
        self._ct_eval = ContainmentPolicyEvaluatorSuite()
        self._wf_eval = WorkflowPerformanceEvaluator()
        self._fi_suite = FaultInjectionSuite()
        self._exporter = ResultExporter()

    async def run_full_suite(
        self,
        *,
        experiment_id: str,
        work_dir: Path,
        output_dir: Path | None = None,
        csv_paths: list[Path] | None = None,
        split_config: DatasetSplitConfig | None = None,
        human_annotations: Sequence[BilingualHumanAnnotation] = (),
        settings_override: Settings | None = None,
        fixed_timestamp: datetime | None = None,
    ) -> tuple[EvaluationSuiteResult, dict[str, Path]]:
        """Execute full reproducible M6B suite & export artifacts cleanly."""
        work_dir.mkdir(parents=True, exist_ok=True)
        cfg_split = split_config or DatasetSplitConfig(
            strategy="capture_file_aware",
            train_ratio=0.25,
            tuning_ratio=0.25,
            eval_ratio=0.50,
            random_seed=42,
        )

        # 1. Load & validate CIC-IDS2017 dataset (real CSVs if supplied, else labeled synthetic)
        if csv_paths:
            samples, validation_rep = self._loader.load_from_csv_files(csv_paths)
        else:
            samples, validation_rep = self._loader.load_synthetic_validation_corpus()

        split_manifest = self._loader.split_dataset(samples, cfg_split)
        eval_id_set = set(split_manifest.eval_ids)
        eval_samples = [s for s in samples if s.sample_id in eval_id_set]
        if not eval_samples:
            eval_samples = samples

        blinded_items: list[BlindedEvaluationItem] = [
            self._gt_adapter.build_evaluation_item(s, mode="blinded_telemetry_only")
            for s in eval_samples
        ]
        replay_items: list[BlindedEvaluationItem] = [
            self._gt_adapter.build_evaluation_item(s, mode="ocsf_replay_labelled")
            for s in eval_samples
        ]

        # Initialize isolated SQLite environment for evaluation execution
        main_db = work_dir / f"{experiment_id}.db"
        settings = settings_override or Settings(
            database=DatabaseSettings(url=f"sqlite+aiosqlite:///{main_db.as_posix()}"),
            neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=4, max_path_results=15),
            agent=AgentSettings(
                min_hypotheses=1,
                max_hypotheses=3,
                hypothesis_min_support=0.40,
                max_hallucination_rate=0.05,
                max_regeneration_attempts=2,
            ),
            risk=RiskSettings(),
            safety=SafetySettings(),
        )
        engine = create_db_engine(settings)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = create_session_factory(engine)
        audit_repo = SqlAlchemyAuditRepository()
        evidence_repo = SqlAlchemyEvidenceMapRepository()
        fake_llm = DeterministicFakeLlmClient(settings.ollama)

        try:
            # 2a. Blinded Telemetry-Only Triage Evaluation (strictly isolated DB & labels)
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(session_factory) as session,
            ):
                blind_ctx = AgentExecutionContext(
                    session=session,
                    settings=settings,
                    llm_client=fake_llm,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                triage_blinded = await self._triage_eval.evaluate_samples(
                    session,
                    blinded_items,
                    ctx_template=blind_ctx,
                    evaluation_mode="blinded_telemetry_only",
                    dataset_kind=validation_rep.dataset_kind,
                )

            # 2b. OCSF Labelled Compatibility Replay & End-to-End Multi-Agent Workflow
            wf_db = work_dir / f"{experiment_id}_workflow.db"
            wf_settings = settings.model_copy(
                update={
                    "database": DatabaseSettings(url=f"sqlite+aiosqlite:///{wf_db.as_posix()}")
                }
            )
            wf_engine = create_db_engine(wf_settings)
            async with wf_engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            wf_sf = create_session_factory(wf_engine)
            wf_audit_repo = SqlAlchemyAuditRepository()
            wf_ev_repo = SqlAlchemyEvidenceMapRepository()

            try:
                now_ref = datetime(2026, 12, 4, 6, 0, tzinfo=UTC)
                rag_svc = KnowledgeRagService(
                    evidence_repository=wf_ev_repo,
                    audit_repository=wf_audit_repo,
                )
                await rag_svc.ingest_documents(
                    [
                        KnowledgeDocument(
                            doc_id="doc-eval-ddos",
                            title="DDoS Mitigation Runbook",
                            source_name="RESILINET-KB",
                            category="playbook",
                            mitre_technique="T1498",
                            content="Volumetric HTTP flood targeting TCP/80 mitigation guide.",
                        ),
                        KnowledgeDocument(
                            doc_id="doc-eval-ssh",
                            title="SSH Brute Force Runbook",
                            source_name="RESILINET-KB",
                            category="playbook",
                            mitre_technique="T1110.001",
                            content="SSH-Patator brute force targeting TCP/22 response guide.",
                        ),
                    ]
                )
                graph_repo = InMemoryNetworkGraphRepository()
                for n in (
                    AssetNode(
                        node_id="asset-edge-web",
                        hostname="10.0.1.50",
                        importance=0.80,
                        is_critical_asset=False,
                        source_evidence_ids=("ev-cmdb-web",),
                        provenance="cmdb",
                        observed_at=now_ref,
                    ),
                    AssetNode(
                        node_id="asset-core-db",
                        hostname="core-db.internal",
                        importance=0.95,
                        is_critical_asset=True,
                        source_evidence_ids=("ev-cmdb-db",),
                        provenance="cmdb",
                        observed_at=now_ref,
                    ),
                    ServiceNode(
                        node_id="svc-http-80",
                        service_name="http",
                        port=80,
                        criticality=0.85,
                        source_evidence_ids=("ev-cmdb-http",),
                        provenance="cmdb",
                        observed_at=now_ref,
                    ),
                ):
                    await graph_repo.upsert_node(n)
                await graph_repo.upsert_edge(
                    GraphEdge(
                        source_node_id="asset-edge-web",
                        target_node_id="asset-core-db",
                        relationship_type=GraphRelationshipType.DEPENDS_ON,
                        source_evidence_ids=("ev-nf-dep",),
                        provenance="netflow",
                        first_seen_at=now_ref - timedelta(minutes=10),
                        last_seen_at=now_ref,
                    )
                )
                await graph_repo.upsert_edge(
                    GraphEdge(
                        source_node_id="asset-edge-web",
                        target_node_id="svc-http-80",
                        relationship_type=GraphRelationshipType.RUNS_SERVICE,
                        source_evidence_ids=("ev-cmdb-svc",),
                        provenance="cmdb",
                        first_seen_at=now_ref - timedelta(minutes=10),
                        last_seen_at=now_ref,
                    )
                )

                # Seed ingestion outside latency timer so setup is excluded from workflow timing
                hook = PersistentEvidenceMapHook(
                    wf_sf, repository=wf_ev_repo, audit_repository=wf_audit_repo
                )
                ingest_svc = IngestionService(
                    wf_sf, audit_repository=wf_audit_repo, evidence_hook=hook
                )
                sample_by_id = {s.sample_id: s for s in eval_samples}
                init_states: list[AgentWorkflowState] = []
                for idx, item in enumerate(replay_items):
                    s_rec = sample_by_id[item.sample_id]
                    ing = await ingest_svc.ingest_event(
                        RawEventInput(
                            source_id="src-eval-replay",
                            source_name="CIC-IDS2017 Replay Feed",
                            data_origin=DataOrigin.CIC_IDS2017,
                            raw_payload=dict(s_rec.raw_payload),
                            raw_format="csv_row",
                            source_record_id=s_rec.ground_truth.source_record_id,
                        )
                    )
                    assert ing.event is not None
                    ev_in = ing.event.model_copy(
                        update={"ingested_at": s_rec.ground_truth.occurred_at}
                    )
                    init_states.append(
                        AgentWorkflowState(
                            workflow_run_id=f"eval-wf-{idx + 1}-{item.sample_id}",
                            correlation_id=ev_in.correlation_id,
                            incident_id=f"inc-eval-{item.sample_id}",
                            event=ev_in,
                            requires_graph_investigation=item.ground_truth.binary_is_attack,
                        )
                    )

                async with (
                    wf_audit_repo.serialized_transaction(),
                    transaction_scope(wf_sf) as wf_sess,
                ):
                    def _wf_ctx() -> AgentExecutionContext:
                        return AgentExecutionContext(
                            session=wf_sess,
                            settings=wf_settings,
                            llm_client=fake_llm,
                            evidence_repository=wf_ev_repo,
                            audit_repository=wf_audit_repo,
                        )

                    # Cold-start first item, Warm remaining items (excluding setup time!)
                    cold_states, cold_perf = await self._wf_eval.run_instrumented_batch(
                        init_states[:1],
                        ctx_factory=_wf_ctx,
                        llm_client=fake_llm,
                        execution_profile="offline_deterministic_fake",
                        warmth_mode="cold_start",
                        rag_service=rag_svc,
                        graph_repository=graph_repo,
                    )
                    warm_states, warm_perf = await self._wf_eval.run_instrumented_batch(
                        init_states[1:],
                        ctx_factory=_wf_ctx,
                        llm_client=fake_llm,
                        execution_profile="offline_deterministic_fake",
                        warmth_mode="warm",
                        rag_service=rag_svc,
                        graph_repository=graph_repo,
                    )
                    all_wf_states = [*cold_states, *warm_states]

                    # Build compatibility triage summary from pipeline replay states cleanly
                    replay_outcomes = []
                    for item, st in zip(replay_items, all_wf_states, strict=True):
                        tri = st.triage_result
                        pred_b, ambig, amb_reason = self._triage_eval.interpret_binary_prediction(
                            state=st, ctx=_wf_ctx()
                        )
                        from resilinet_soc.evaluation.models import TriageSampleOutcome
                        from resilinet_soc.evaluation.triage_eval import _SEVERITY_GROUP_LABELS

                        pred_sev = (
                            tri.severity
                            if tri is not None
                            else item.ground_truth.expected_severity_reference
                        )
                        replay_outcomes.append(
                            TriageSampleOutcome(
                                sample_id=item.sample_id,
                                evaluation_mode="ocsf_replay_labelled",
                                actual_is_attack=item.ground_truth.binary_is_attack,
                                actual_class=_SEVERITY_GROUP_LABELS[
                                    item.ground_truth.expected_severity_reference
                                ],
                                predicted_is_attack=pred_b,
                                predicted_class=(
                                    _SEVERITY_GROUP_LABELS[pred_sev] if tri is not None else "Error"
                                ),
                                predicted_severity=pred_sev,
                                raw_confidence=tri.confidence if tri is not None else 0.0,
                                accepted_hypotheses=(
                                    sum(1 for h in tri.hypotheses if h.accepted) if tri else 0
                                ),
                                total_hypotheses=len(tri.hypotheses) if tri else 0,
                                ambiguous_prediction=ambig,
                                ambiguity_reason=amb_reason,
                                requires_correlation=st.triage_requires_correlation,
                                model_name=tri.model_name if tri else "unavailable",
                                latency_ms=0.0,
                            )
                        )
                    triage_replay = self._triage_eval.aggregate_outcomes(
                        replay_outcomes,
                        evaluation_mode="ocsf_replay_labelled",
                        dataset_kind=validation_rep.dataset_kind,
                    )

                    # Evaluate Evidence Map grounding directly from committed/flushed DB records
                    await wf_sess.flush()
                    ev_report = await self._evidence_eval.evaluate_from_db(
                        wf_sess,
                        incident_ids=[st.incident_id for st in all_wf_states],
                    )

                # Reporting evaluation over suspicious workflows producing EN/ML pairs
                rep_outcomes: list[ReportingSampleOutcome] = []
                for st in all_wf_states:
                    if st.status == "completed_benign":
                        continue
                    en_r = st.english_report
                    ml_r = st.malayalam_report
                    ips = tuple(
                        ip
                        for ip in (
                            str(st.event.source.ip),
                            str(st.event.destination.ip) if st.event.destination else "",
                        )
                        if ip
                    )
                    enr = st.enrichment_result
                    cves = tuple(c.cve_id for c in enr.cve_context) if enr else ()
                    mitres = tuple(m.technique_id for m in enr.mitre_techniques) if enr else ()
                    sev_val = st.incident.severity.value if st.incident else st.event.severity
                    rep_outcomes.append(
                        self._reporting_eval.evaluate_pair(
                            incident_id=st.incident_id,
                            severity_value=sev_val,
                            english_report=en_r,
                            malayalam_report=ml_r,
                            en_generated=en_r is not None,
                            ml_generated=ml_r is not None,
                            expected_ips=ips,
                            expected_cves=cves,
                            expected_mitre=mitres,
                        )
                    )
                rep_report = self._reporting_eval.aggregate(
                    rep_outcomes, human_annotations=human_annotations
                )
            finally:
                await wf_engine.dispose()

            # 3. Deterministic Blast-Radius & Containment Matrix Evaluations
            br_report = self._br_eval.run_suite(settings.risk)
            ct_report = await self._ct_eval.run_matrix(session_factory)

            # 4. Fault-Injection Suite
            fi_report = await self._fi_suite.run_all(work_dir / "fault_injection")

            # 5. Optional Live Integration Profiles (never fabricate pass when missing)
            lg_profile = await run_native_langgraph_profile(session_factory, settings)
            ollama_profile = await run_live_ollama_profile(settings)

            warnings = [
                *validation_rep.limitations,
                *split_manifest.limitations,
                f"LangGraph profile: {lg_profile.status} ({lg_profile.reason})",
                f"Ollama profile: {ollama_profile.status} ({ollama_profile.reason})",
            ]
            manifest = MetricsAggregator.build_manifest(
                experiment_id=experiment_id,
                settings=settings,
                dataset_validation=validation_rep,
                split_config=cfg_split,
                evaluated_count=len(eval_samples),
                warnings=warnings,
                repo_root=self._repo_root,
                timestamp_utc=fixed_timestamp,
            )
            suite = EvaluationSuiteResult(
                manifest=manifest,
                dataset_validation=validation_rep,
                split_manifest=split_manifest,
                triage_blinded=triage_blinded,
                triage_ocsf_replay=triage_replay,
                evidence=ev_report,
                reporting=rep_report,
                blast_radius=br_report,
                containment=ct_report,
                workflow_performance_cold=cold_perf,
                workflow_performance_warm=warm_perf,
                fault_injection=fi_report,
                langgraph_profile=lg_profile,
                ollama_profile=ollama_profile,
            )

            out_dir = output_dir or (self._repo_root / "artifacts" / "evaluation" / experiment_id)
            exported = self._exporter.export_suite(suite, out_dir)
            return suite, exported
        finally:
            await engine.dispose()
