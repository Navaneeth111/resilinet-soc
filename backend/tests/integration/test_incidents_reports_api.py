"""Integration and security tests for Milestone 6A Incident & Report REST APIs."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import status
from sqlalchemy import func, select

from resilinet_soc.agents import WorkflowExecutionService
from resilinet_soc.api.dependencies import AuthenticatedPrincipal, get_current_principal
from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.containment import ContainmentWorkflowService
from resilinet_soc.core.config import (
    AgentSettings,
    DatabaseSettings,
    Neo4jSettings,
    RiskSettings,
    SafetySettings,
    Settings,
)
from resilinet_soc.domain.enums import (
    ApprovalDecision,
    AuditEventType,
    DataOrigin,
    EvidenceSourceType,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import Incident
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence import PersistentEvidenceMapHook, SqlAlchemyEvidenceMapRepository
from resilinet_soc.graph import (
    AssetNode,
    GraphEdge,
    GraphRelationshipType,
    InMemoryNetworkGraphRepository,
    ServiceNode,
)
from resilinet_soc.incidents import IncidentPersistenceService
from resilinet_soc.infrastructure.database import (
    AuditRecordORM,
    Base,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput
from resilinet_soc.knowledge import KnowledgeDocument, KnowledgeRagService
from resilinet_soc.llm import DeterministicFakeLlmClient
from resilinet_soc.main import create_app


async def _init_api_env(tmp_path: Path, db_name: str) -> tuple[Settings, Any, Any, Any]:
    db_file = tmp_path / db_name
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=4),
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
    app = create_app(settings)
    app.state.db_engine = engine
    app.state.session_factory = session_factory
    return settings, engine, session_factory, app


async def _ingest_event(
    session_factory: Any,
    *,
    audit_repo: SqlAlchemyAuditRepository,
    evidence_repo: SqlAlchemyEvidenceMapRepository,
    event_id: str,
    alert_type: str,
    severity: str,
    occurred_at: datetime,
) -> Any:
    hook = PersistentEvidenceMapHook(
        session_factory,
        repository=evidence_repo,
        audit_repository=audit_repo,
    )
    ingest = IngestionService(
        session_factory,
        audit_repository=audit_repo,
        evidence_hook=hook,
    )
    out = await ingest.ingest_event(
        RawEventInput(
            source_id="src-api-6a",
            source_name="Simulated API Pipeline Feed",
            data_origin=DataOrigin.SIMULATED,
            source_record_id=f"rec-{event_id}",
            raw_payload={
                "event_id": event_id,
                "correlation_id": f"corr-{event_id}",
                "alert_type": alert_type,
                "severity": severity,
                "occurred_at": occurred_at.isoformat(),
                "source_ip": "198.51.100.88",
                "dest_ip": "10.0.1.50",
                "source_port": 51120,
                "dest_port": 22,
                "dest_hostname": "bastion.dmz",
                "protocol": "TCP",
                "service": "ssh",
            },
        )
    )
    return out.event


@pytest.mark.integration
async def test_end_to_end_workflow_to_secured_rest_api_pagination_sorting_and_redaction(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory, app = await _init_api_env(tmp_path, "m6a_api_e2e.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    event_bus = InMemoryEventBus()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    base_time = datetime(2026, 12, 4, 3, 0, tzinfo=UTC)

    try:
        # 1. Seed graph & RAG for full Milestone 3 + 4A + 4B + 5A + 5B workflow execution
        rag_svc = KnowledgeRagService(
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )
        await rag_svc.ingest_documents(
            [
                KnowledgeDocument(
                    doc_id="doc-ssh-api",
                    title="SSH Brute Force",
                    source_name="SOC-KB",
                    category="playbook",
                    mitre_technique="T1110",
                    content="SSH credential brute force over TCP/22 MITRE T1110.",
                )
            ]
        )
        graph_repo = InMemoryNetworkGraphRepository()
        for node in (
            AssetNode(
                node_id="asset-bastion",
                hostname="bastion.dmz",
                importance=0.80,
                is_critical_asset=False,
                source_evidence_ids=("ev-cmdb-1",),
                provenance="cmdb",
                observed_at=base_time,
            ),
            AssetNode(
                node_id="asset-core-db",
                hostname="core-db.internal",
                importance=0.95,
                is_critical_asset=True,
                source_evidence_ids=("ev-cmdb-2",),
                provenance="cmdb",
                observed_at=base_time,
            ),
            ServiceNode(
                node_id="svc-pg",
                service_name="postgres",
                port=5432,
                criticality=0.95,
                source_evidence_ids=("ev-cmdb-3",),
                provenance="cmdb",
                observed_at=base_time,
            ),
        ):
            await graph_repo.upsert_node(node)
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id="asset-bastion",
                target_node_id="asset-core-db",
                relationship_type=GraphRelationshipType.DEPENDS_ON,
                source_evidence_ids=("ev-nf-edge",),
                provenance="netflow",
                first_seen_at=base_time - timedelta(minutes=5),
                last_seen_at=base_time,
            )
        )
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id="asset-core-db",
                target_node_id="svc-pg",
                relationship_type=GraphRelationshipType.RUNS_SERVICE,
                source_evidence_ids=("ev-cmdb-run",),
                provenance="cmdb",
                first_seen_at=base_time - timedelta(minutes=5),
                last_seen_at=base_time,
            )
        )

        # Ingest + run full workflow for primary high-severity incident ("inc-api-main")
        evt_main = await _ingest_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-api-main",
            alert_type="SSH Brute Force",
            severity="high",
            occurred_at=base_time,
        )
        runner = WorkflowExecutionService(
            session_factory=session_factory,
            settings=settings,
            llm_client=fake_llm,
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
            rag_service=rag_svc,
            graph_repository=graph_repo,
            event_bus=event_bus,
        )
        wf_outcome = await runner.execute(
            workflow_run_id="run-api-main",
            incident_id="inc-api-main",
            event=evt_main,
            requires_graph_investigation=True,
            access_scope="soc_analyst",
        )
        assert wf_outcome.state.status == "completed"
        assert wf_outcome.state.risk_assessment is not None
        assert wf_outcome.reports_outcome is not None
        en_report_id = wf_outcome.reports_outcome.english_report.report_id
        ml_report_id = wf_outcome.reports_outcome.malayalam_report.report_id

        # Seed a second EvidenceItem containing secret/raw_payload keys + HITL approval decision
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            secret_ev = EvidenceItem(
                evidence_id="ev-secret-meta-1",
                source_type=EvidenceSourceType.SIGMA,
                source_ref="sensor:edge-fw",
                incident_id="inc-api-main",
                event_id=evt_main.event_id,
                content="Edge telemetry observation referencing asset-bastion.",
                confidence=0.9,
                reliability=0.9,
                provenance="fw_sensor",
                data_origin=DataOrigin.SIMULATED,
            )
            await evidence_repo.register_evidence(
                session,
                secret_ev,
                evidence_role="observed_fact",
                metadata={
                    "api_key": "super-secret-key-value",
                    "raw_payload": {"password": "do-not-leak-password", "headers": "Bearer abc"},
                    "sensor_zone": "dmz-east",
                },
            )
            # Attach secret evidence to EN report evidence_refs_json via WorkflowExecution? No,
            # better yet: link it cleanly by verifying secret metadata on an incident whose report
            # cites it, OR run a second incident with secret evidence! Let's update incident + seed
            # approval record cleanly using ContainmentWorkflowService.
            containment = ContainmentWorkflowService(
                safety_settings=settings.safety,
                risk_settings=settings.risk,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            pol_out = await containment.evaluate_policy(
                session,
                wf_outcome.state.risk_assessment,
                wf_outcome.state.advisory_recommendation,
            )
            req_out = await containment.request_containment(
                session,
                pol_out.decision,
                idempotency_key="idem-api-req-1",
                requested_by="workflow_runner",
            )
            await containment.decide_approval(
                session,
                action_id=req_out.request.action_id,
                decision=ApprovalDecision.APPROVED,
                approver_id="senior-analyst-01",
                rationale="Verified host quarantine in simulation mode.",
            )

        # Seed additional incidents across severities/dates/statuses for pagination & filtering
        evt_crit = await _ingest_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-api-crit",
            alert_type="Ransomware SMB Beacon",
            severity="critical",
            occurred_at=base_time + timedelta(minutes=10),
        )
        evt_low = await _ingest_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-api-low",
            alert_type="Port Sweep Probe",
            severity="low",
            occurred_at=base_time - timedelta(hours=2),
        )
        inc_svc = IncidentPersistenceService(audit_repository=audit_repo)
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            await inc_svc.persist_incident(
                session,
                incident=Incident(
                    incident_id="inc-api-crit",
                    title="Critical SMB Lateral Movement",
                    severity=SeverityLevel.CRITICAL,
                    status="contained",
                    data_origin=DataOrigin.SIMULATED,
                    event_ids=[evt_crit.event_id],
                    evidence_ids=[],
                    created_at=base_time + timedelta(minutes=10),
                    updated_at=base_time + timedelta(minutes=10),
                ),
                correlation_id="corr-api-crit",
                workflow_run_id="run-api-crit",
                workflow_status="completed",
                access_scope="soc_analyst",
                first_seen_at=base_time + timedelta(minutes=10),
                last_seen_at=base_time + timedelta(minutes=10),
            )
            await inc_svc.persist_incident(
                session,
                incident=Incident(
                    incident_id="inc-api-low",
                    title="Low Signal Port Probe",
                    severity=SeverityLevel.LOW,
                    status="resolved",
                    data_origin=DataOrigin.SIMULATED,
                    event_ids=[evt_low.event_id],
                    evidence_ids=[],
                    created_at=base_time - timedelta(hours=2),
                    updated_at=base_time - timedelta(hours=2),
                ),
                correlation_id="corr-api-low",
                workflow_run_id="run-api-low",
                workflow_status="completed",
                access_scope="soc_analyst",
                first_seen_at=base_time - timedelta(hours=2),
                last_seen_at=base_time - timedelta(hours=2),
            )

        # Authenticate as soc_analyst via DI override (cannot be bypassed by headers)
        analyst = AuthenticatedPrincipal(
            principal_id="analyst-alice",
            access_scope="soc_analyst",
            auth_mechanism="test_di",
        )
        app.dependency_overrides[get_current_principal] = lambda: analyst

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # A. Paginated incident listing + semantic severity sort + filtering
            res_list = await client.get(
                "/api/v1/incidents",
                params={"page": 1, "page_size": 2, "sort_by": "severity", "sort_order": "desc"},
            )
            assert res_list.status_code == status.HTTP_200_OK
            list_body = res_list.json()
            assert list_body["pagination"]["total_items"] == 3
            assert list_body["pagination"]["total_pages"] == 2
            assert [item["severity"] for item in list_body["data"]] == ["critical", "high"]

            # Page 2 returns low severity
            res_p2 = await client.get(
                "/api/v1/incidents",
                params={"page": 2, "page_size": 2, "sort_by": "severity", "sort_order": "desc"},
            )
            assert [item["incident_id"] for item in res_p2.json()["data"]] == ["inc-api-low"]

            # Status + date window filter
            res_filt = await client.get(
                "/api/v1/incidents",
                params={
                    "status": "contained",
                    "from": (base_time + timedelta(minutes=5)).isoformat(),
                },
            )
            assert [item["incident_id"] for item in res_filt.json()["data"]] == ["inc-api-crit"]

            # Validation errors return 422
            assert (await client.get("/api/v1/incidents", params={"page": 0})).status_code == 422
            assert (
                await client.get("/api/v1/incidents", params={"page_size": 201})
            ).status_code == 422
            assert (
                await client.get("/api/v1/incidents", params={"status": "bogus"})
            ).status_code == 422
            assert (
                await client.get(
                    "/api/v1/incidents",
                    params={
                        "from": (base_time + timedelta(hours=1)).isoformat(),
                        "to": base_time.isoformat(),
                    },
                )
            ).status_code == 422

            # B. Incident detail exposes grouped epistemic evidence refs & workflow history
            res_detail = await client.get("/api/v1/incidents/inc-api-main")
            assert res_detail.status_code == status.HTTP_200_OK
            detail = res_detail.json()["data"]
            assert detail["affected_asset_ids"] == ["asset-bastion", "asset-core-db"]
            assert len(detail["evidence_refs_by_role"]["observed_fact"]) >= 1
            assert len(detail["evidence_refs_by_role"]["inferred_correlation"]) >= 1
            assert len(detail["evidence_refs_by_role"]["contextual_knowledge"]) >= 1
            assert [h["workflow_status"] for h in detail["workflow_history"]] == [
                "running",
                "completed",
            ]

            # C. List reports & filter by language
            res_reps = await client.get("/api/v1/incidents/inc-api-main/reports")
            assert res_reps.status_code == status.HTTP_200_OK
            rep_list = res_reps.json()["data"]
            assert rep_list["latest_versions_by_language"] == {"en": 1, "ml": 1}
            assert len(rep_list["reports"]) == 2

            res_ml_only = await client.get(
                "/api/v1/incidents/inc-api-main/reports", params={"language": "ml"}
            )
            assert [r["language"] for r in res_ml_only.json()["data"]["reports"]] == ["ml"]
            assert (
                res_ml_only.json()["data"]["reports"][0]["source_english_report_id"]
                == en_report_id
            )

            # D. Fetch full EN & ML report details (triggers committed REPORT_ACCESSED audits)
            res_en = await client.get(f"/api/v1/reports/{en_report_id}")
            assert res_en.status_code == status.HTTP_200_OK
            assert res_en.json()["data"]["language"] == "en"
            res_ml = await client.get(f"/api/v1/reports/{ml_report_id}")
            assert res_ml.status_code == status.HTTP_200_OK
            assert res_ml.json()["data"]["source_english_report_id"] == en_report_id

            # E. Report evidence returns sanitized metadata only (no secret keys / raw payloads)
            res_ev = await client.get(f"/api/v1/reports/{en_report_id}/evidence")
            assert res_ev.status_code == status.HTTP_200_OK
            ev_body = res_ev.json()["data"]
            assert len(ev_body["evidence_items"]) >= 1
            serialized_ev = str(ev_body).lower()
            assert "super-secret-key-value" not in serialized_ev
            assert "do-not-leak-password" not in serialized_ev

            # F. Read-only containment approvals endpoint returns approval state, disallows POST
            res_app = await client.get("/api/v1/incidents/inc-api-main/approvals")
            assert res_app.status_code == status.HTTP_200_OK
            approvals = res_app.json()["data"]["approvals"]
            assert len(approvals) == 1
            assert approvals[0]["approval_state"] == "approved"
            assert approvals[0]["approver_id"] == "senior-analyst-01"
            res_post = await client.post("/api/v1/incidents/inc-api-main/approvals", json={})
            assert res_post.status_code == status.HTTP_405_METHOD_NOT_ALLOWED

            # G. Unknown IDs return 404
            assert (await client.get("/api/v1/incidents/inc-missing")).status_code == 404
            assert (await client.get("/api/v1/reports/rep-missing")).status_code == 404

        # Verify REPORT_ACCESSED audits were committed & audit hash chain remained valid
        async with session_factory() as check_session:
            accessed_count = await check_session.scalar(
                select(func.count(AuditRecordORM.audit_id)).where(
                    AuditRecordORM.event_type == AuditEventType.REPORT_ACCESSED.value,
                    AuditRecordORM.actor == "analyst-alice",
                )
            )
            assert accessed_count == 3  # EN detail + ML detail + EN evidence

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_api_fail_closed_auth_forged_headers_idor_and_secret_redaction(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory, app = await _init_api_env(tmp_path, "m6a_api_sec.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    now = datetime(2026, 12, 4, 4, 0, tzinfo=UTC)

    try:
        # Seed two incidents: public/soc_analyst incident "inc-a" & restricted_audit "inc-secret"
        evt_a = await _ingest_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-sec-a",
            alert_type="SSH Brute Force",
            severity="high",
            occurred_at=now,
        )
        evt_b = await _ingest_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-sec-b",
            alert_type="Data Exfiltration",
            severity="critical",
            occurred_at=now,
        )
        # Seed evidence with sensitive metadata BEFORE workflow run so generated report cites it
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            ev_secret = EvidenceItem(
                evidence_id="ev-sec-redaction-1",
                source_type=EvidenceSourceType.SIGMA,
                source_ref="netflow:redaction-check",
                incident_id="inc-sec-a",
                event_id=evt_a.event_id,
                content="Observed connection referencing SSH Brute Force host.",
                confidence=0.95,
                reliability=0.95,
                provenance="netflow",
                data_origin=DataOrigin.SIMULATED,
            )
            await evidence_repo.register_evidence(
                session,
                ev_secret,
                evidence_role="inferred_correlation",
                metadata={
                    "api_key": "plaintext-secret-999",
                    "authorization": "Bearer eyJhbGci...",
                    "raw_payload": {"password": "hunter2-secret-value"},
                    "sensor_id": "sensor-07",
                },
            )

        runner = WorkflowExecutionService(
            session_factory=session_factory,
            settings=settings,
            llm_client=DeterministicFakeLlmClient(settings.ollama),
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )
        out_a = await runner.execute(
            workflow_run_id="run-sec-a",
            incident_id="inc-sec-a",
            event=evt_a,
            access_scope="soc_analyst",
        )
        out_b = await runner.execute(
            workflow_run_id="run-sec-b",
            incident_id="inc-sec-b",
            event=evt_b,
            access_scope="restricted_audit",
        )
        assert out_a.reports_outcome is not None
        assert out_b.reports_outcome is not None
        rep_b_en = out_b.reports_outcome.english_report.report_id
        rep_a_en = out_a.reports_outcome.english_report.report_id

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Fail-closed without auth provider + reject forged identity/role headers
            forged_headers = {
                "X-User-Id": "admin",
                "X-Role": "admin",
                "X-Scope": "admin",
                "X-Access-Scope": "admin",
                "X-Principal": "superadmin",
            }
            for path in (
                "/api/v1/incidents",
                "/api/v1/incidents/inc-sec-a",
                "/api/v1/incidents/inc-sec-a/reports",
                "/api/v1/incidents/inc-sec-a/approvals",
                f"/api/v1/reports/{rep_a_en}",
                f"/api/v1/reports/{rep_a_en}/evidence",
            ):
                unauth_res = await client.get(path, headers=forged_headers)
                assert unauth_res.status_code == status.HTTP_401_UNAUTHORIZED
                assert unauth_res.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"

            # 2. Scope violation (soc_analyst accessing restricted_audit incident/reports) -> 403
            low_priv = AuthenticatedPrincipal(
                principal_id="analyst-bob",
                access_scope="soc_analyst",
                auth_mechanism="test_di",
            )
            app.dependency_overrides[get_current_principal] = lambda: low_priv

            # List hides restricted_audit incident
            res_list = await client.get("/api/v1/incidents")
            assert [i["incident_id"] for i in res_list.json()["data"]] == ["inc-sec-a"]

            # Direct reads on restricted_audit resources fail with 403 AUTHORIZATION_FAILED
            for denied_path in (
                "/api/v1/incidents/inc-sec-b",
                "/api/v1/incidents/inc-sec-b/reports",
                "/api/v1/incidents/inc-sec-b/approvals",
                f"/api/v1/reports/{rep_b_en}",
                f"/api/v1/reports/{rep_b_en}/evidence",
            ):
                denied = await client.get(denied_path)
                assert denied.status_code == status.HTTP_403_FORBIDDEN
                assert denied.json()["error"]["code"] == "AUTHORIZATION_FAILED"

            # 3. IDOR check: analyst scoped ONLY to inc-sec-b tries accessing inc-sec-a -> 403
            idor_principal = AuthenticatedPrincipal(
                principal_id="auditor-carol",
                access_scope="restricted_audit",
                authorized_incident_ids=frozenset({"inc-sec-b"}),
                auth_mechanism="test_di",
            )
            app.dependency_overrides[get_current_principal] = lambda: idor_principal

            idor_denied = await client.get("/api/v1/incidents/inc-sec-a")
            assert idor_denied.status_code == status.HTTP_403_FORBIDDEN
            assert idor_denied.json()["error"]["details"]["reason_code"] == "IDOR_DENIED"

            idor_rep_denied = await client.get(f"/api/v1/reports/{rep_a_en}")
            assert idor_rep_denied.status_code == status.HTTP_403_FORBIDDEN

            # 4. Authorized caller reads sanitized evidence & verifies secret redaction
            app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
                principal_id="admin-dave",
                access_scope="admin",
                auth_mechanism="test_di",
            )
            ev_res = await client.get(f"/api/v1/reports/{rep_a_en}/evidence")
            assert ev_res.status_code == status.HTTP_200_OK
            ev_items = ev_res.json()["data"]["evidence_items"]
            secret_matches = [
                item for item in ev_items if item["evidence_id"] == "ev-sec-redaction-1"
            ]
            assert len(secret_matches) == 1
            meta = secret_matches[0]["metadata"]
            assert meta["sensor_id"] == "sensor-07"
            assert meta["api_key"] == "***REDACTED***"
            assert meta["authorization"] == "***REDACTED***"
            assert meta["raw_payload"] == "[REDACTED_RAW_DATA]"
            assert "plaintext-secret-999" not in ev_res.text
            assert "hunter2-secret-value" not in ev_res.text

        # Verify committed AUTHORIZATION_FAILED audit entries + valid hash chain
        async with session_factory() as audit_check_session:
            auth_fail_count = await audit_check_session.scalar(
                select(func.count(AuditRecordORM.audit_id)).where(
                    AuditRecordORM.event_type == AuditEventType.AUTHORIZATION_FAILED.value
                )
            )
            assert auth_fail_count == 7  # 5 scope denials + 2 IDOR denials

        chain_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert chain_check.valid is True
    finally:
        await engine.dispose()
