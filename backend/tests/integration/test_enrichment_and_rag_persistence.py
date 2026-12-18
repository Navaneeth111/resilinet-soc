"""Integration tests for modular enrichment and RAG contextual evidence registration."""

from pathlib import Path

import pytest

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import DatabaseSettings, Settings
from resilinet_soc.domain.enums import ClaimVerificationStatus, DataOrigin, EvidenceSourceType
from resilinet_soc.enrichment import ModularEnrichmentService
from resilinet_soc.evidence import (
    ClaimCandidate,
    EvidenceClaimValidator,
    PersistentEvidenceMapHook,
    SqlAlchemyEvidenceMapRepository,
)
from resilinet_soc.infrastructure.database import (
    Base,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput
from resilinet_soc.knowledge import KnowledgeDocument, KnowledgeRagService


@pytest.mark.integration
async def test_end_to_end_enrichment_and_rag_evidence_registration(tmp_path: Path) -> None:
    db_file = tmp_path / "enrichment_rag.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    hook = PersistentEvidenceMapHook(
        session_factory, repository=evidence_repo, audit_repository=audit_repo
    )
    ingestion_service = IngestionService(
        session_factory, audit_repository=audit_repo, evidence_hook=hook
    )

    try:
        ingest_outcome = await ingestion_service.ingest_event(
            RawEventInput(
                source_id="src-sim-e2e",
                source_name="Simulated E2E",
                data_origin=DataOrigin.SIMULATED,
                raw_payload={
                    "event_id": "sim-e2e-1",
                    "alert_type": "SSH Brute Force",
                    "severity": "high",
                    "occurred_at": "2026-12-03T16:00:00Z",
                    "source_ip": "198.51.100.200",
                    "dest_ip": "10.0.0.22",
                    "dest_port": 22,
                    "protocol": "TCP",
                },
            )
        )
        assert ingest_outcome.event is not None

        enrichment_service = ModularEnrichmentService(
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
            enable_mitre=True,
            enable_sigma=True,
            enable_cve=True,
        )
        rag_service = KnowledgeRagService(
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
            default_top_k=1,
        )
        await rag_service.ingest_documents(
            [
                KnowledgeDocument(
                    doc_id="playbook-ssh",
                    title="SSH Brute Force Triage Runbook",
                    source_name="Internal_SOC_Docs",
                    category="runbook",
                    mitre_technique="T1110.001",
                    content=(
                        "For SSH Brute Force targeting port 22, inspect failed PAM authentication "
                        "events and check source IP reputation before containment."
                    ),
                ),
                KnowledgeDocument(
                    doc_id="playbook-dns",
                    title="DNS Tunneling Runbook",
                    source_name="Internal_SOC_Docs",
                    category="runbook",
                    content="Monitor abnormal TXT query lengths on UDP port 53.",
                ),
            ]
        )

        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            enrich_res = await enrichment_service.enrich_event(
                session,
                ingest_outcome.event,
                incident_id="inc-e2e-1",
            )
            assert len(enrich_res.mitre_techniques) == 1
            assert len(enrich_res.sigma_matches) == 1
            assert len(enrich_res.cve_context) == 1
            assert len(enrich_res.registered_evidence_ids) == 3

            rag_res = await rag_service.retrieve_and_register_evidence(
                session,
                "SSH Brute Force port 22 authentication",
                event_id=ingest_outcome.event.event_id,
                incident_id="inc-e2e-1",
                metadata_filter={"category": "runbook"},
                data_origin=DataOrigin.SIMULATED,
            )
            assert len(rag_res.chunks) == 1
            assert rag_res.chunks[0].doc_id == "playbook-ssh"
            assert len(rag_res.evidence_ids) == 1

            # Verify stored evidence items preserve distinct provenance and roles
            all_event_evidence = await evidence_repo.list_by_event(
                session, ingest_outcome.event.event_id
            )
            roles_by_type = {rec.item.source_type: rec.evidence_role for rec in all_event_evidence}
            assert roles_by_type == {
                EvidenceSourceType.NETWORK_FLOW: "observed_fact",
                EvidenceSourceType.MITRE: "inferred_correlation",
                EvidenceSourceType.SIGMA: "inferred_correlation",
                EvidenceSourceType.CVE: "contextual_knowledge",
                EvidenceSourceType.RAG_KNOWLEDGE: "contextual_knowledge",
            }

            # Verify CVE/RAG alone cannot substantiate an exploitation fact claim
            validator = EvidenceClaimValidator(evidence_repo)
            overclaim = await validator.validate_claim(
                session,
                ClaimCandidate(
                    claim_id="clm-cve-overclaim",
                    statement=(
                        "Exploitation occurred "
                        f"[cve:CVE-2023-38408:{ingest_outcome.event.event_id}]."
                    ),
                    claims_observed_event_fact=True,
                ),
                event_id=ingest_outcome.event.event_id,
            )
            assert overclaim.downgraded_from_overclaim is True
            assert overclaim.claim.status == ClaimVerificationStatus.UNSUPPORTED

        # Verify optional enrichment independence (only Sigma enabled)
        sigma_only = ModularEnrichmentService(
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
            enable_mitre=False,
            enable_sigma=True,
            enable_cve=False,
        )
        async with transaction_scope(session_factory) as session:
            sigma_res = await sigma_only.enrich_event(
                session, ingest_outcome.event, record_audit=False
            )
            assert sigma_res.mitre_techniques == ()
            assert sigma_res.cve_context == ()
            assert len(sigma_res.sigma_matches) == 1

        audit_integrity = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_integrity.valid is True
        assert audit_integrity.checked_count == 6
    finally:
        await engine.dispose()
