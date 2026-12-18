"""Integration tests for Evidence Map ingestion hook and Algorithm 1 claim validation."""

from pathlib import Path

import pytest
from sqlalchemy import func, select

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import DatabaseSettings, Settings
from resilinet_soc.domain.enums import (
    CitationTier,
    ClaimVerificationStatus,
    DataOrigin,
    EvidenceSourceType,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.evidence import (
    ClaimCandidate,
    EvidenceClaimValidator,
    PersistentEvidenceMapHook,
    SqlAlchemyEvidenceMapRepository,
)
from resilinet_soc.infrastructure.database import (
    Base,
    EvidenceClaimLinkORM,
    EvidenceItemORM,
    SecurityEventORM,
    create_db_engine,
    create_session_factory,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput


@pytest.mark.integration
async def test_ingestion_hook_registers_evidence_and_deduplicates(tmp_path: Path) -> None:
    db_file = tmp_path / "evidence_ingestion.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    hook = PersistentEvidenceMapHook(
        session_factory,
        repository=evidence_repo,
        audit_repository=audit_repo,
    )
    ingestion_service = IngestionService(
        session_factory,
        audit_repository=audit_repo,
        evidence_hook=hook,
    )

    raw_input = RawEventInput(
        source_id="src-sim-ev",
        source_name="Simulated Evidence Source",
        data_origin=DataOrigin.SIMULATED,
        raw_payload={
            "event_id": "sim-ev-001",
            "alert_type": "SSH Brute Force",
            "severity": "high",
            "occurred_at": "2026-12-03T15:00:00Z",
            "source_ip": "198.51.100.77",
            "dest_ip": "10.0.0.22",
            "dest_port": 22,
        },
    )

    try:
        first = await ingestion_service.ingest_event(raw_input)
        assert first.status == "normalized"
        assert first.event_id is not None
        assert first.evidence_hook_ref == f"ev-nf-{first.event_id}"

        # Duplicate event delivery must NOT create a duplicate evidence row
        second = await ingestion_service.ingest_event(raw_input)
        assert second.status == "duplicate"

        async with session_factory() as session:
            ev_count = await session.scalar(select(func.count(EvidenceItemORM.evidence_id)))
            assert ev_count == 1

            stored_ev = await evidence_repo.get_by_id(session, first.evidence_hook_ref)
            assert stored_ev is not None
            assert stored_ev.raw_payload_id == first.raw_payload_id
            assert stored_ev.item.event_id == first.event_id
            assert stored_ev.item.source_ref == f"network_flow:{first.event_id}"
            assert stored_ev.evidence_role == "observed_fact"

            event_row = await session.get(SecurityEventORM, first.event_id)
            assert event_row is not None
            assert event_row.evidence_ready_ref == first.evidence_hook_ref

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
        # 1st ingest = EVIDENCE_CREATED + EVENT_INGESTED; duplicate ingest = EVENT_INGESTED
        assert audit_check.checked_count == 3
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_claim_validator_enforces_algorithm1_and_epistemic_boundaries(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "claim_validation.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    hook = PersistentEvidenceMapHook(session_factory, repository=evidence_repo)
    ingestion_service = IngestionService(session_factory, evidence_hook=hook)

    try:
        outcome = await ingestion_service.ingest_event(
            RawEventInput(
                source_id="src-sim-val",
                source_name="Sim Validation",
                data_origin=DataOrigin.SIMULATED,
                raw_payload={
                    "event_id": "sim-val-1",
                    "alert_type": "SSH Brute Force",
                    "severity": "high",
                    "occurred_at": "2026-12-03T15:10:00Z",
                    "source_ip": "198.51.100.88",
                    "dest_ip": "10.0.0.22",
                    "dest_port": 22,
                },
            )
        )
        assert outcome.event_id is not None
        nf_ref = f"network_flow:{outcome.event_id}"

        async with session_factory() as session:
            # Register inferred MITRE correlation and contextual RAG knowledge items
            await evidence_repo.register_evidence(
                session,
                EvidenceItem(
                    evidence_id=f"ev-mitre-{outcome.event_id}-T1110.001",
                    source_type=EvidenceSourceType.MITRE,
                    source_ref=f"mitre:T1110.001:{outcome.event_id}",
                    event_id=outcome.event_id,
                    content="Inferred brute-force technique T1110.001.",
                    confidence=1.0,
                    provenance="enrichment:mitre_mapper",
                    data_origin=DataOrigin.SIMULATED,
                ),
                evidence_role="inferred_correlation",
            )
            await evidence_repo.register_evidence(
                session,
                EvidenceItem(
                    evidence_id="ev-rag-ssh-0",
                    source_type=EvidenceSourceType.RAG_KNOWLEDGE,
                    source_ref="rag_knowledge:doc-ssh#chunk-0",
                    event_id=outcome.event_id,
                    content="[Contextual Knowledge - Not Event Proof] SSH hardening guide.",
                    confidence=0.85,
                    provenance="rag:SOC_Playbooks:doc-ssh#chunk-0",
                    data_origin=DataOrigin.SIMULATED,
                ),
                evidence_role="contextual_knowledge",
            )
            await session.commit()

            validator = EvidenceClaimValidator(evidence_repo, max_hallucination_rate=0.05)
            batch = await validator.validate_claims(
                session,
                [
                    ClaimCandidate(
                        claim_id="clm-fact-1",
                        statement=f"SSH brute force traffic targeted 10.0.0.22:22 [{nf_ref}].",
                        claims_observed_event_fact=True,
                    ),
                    ClaimCandidate(
                        claim_id="clm-corr-2",
                        statement=(
                            "Activity aligns with MITRE T1110.001 "
                            f"[mitre:T1110.001:{outcome.event_id}]."
                        ),
                        claims_observed_event_fact=False,
                    ),
                    ClaimCandidate(
                        claim_id="clm-overclaim-3",
                        statement=(
                            "Host 10.0.0.22 was compromised via SSH "
                            "[rag_knowledge:doc-ssh#chunk-0]."
                        ),
                        claims_observed_event_fact=True,
                    ),
                    ClaimCandidate(
                        claim_id="clm-invalid-4",
                        statement="Attacker dropped malware [sigma:nonexistent_999].",
                        claims_observed_event_fact=True,
                    ),
                    ClaimCandidate(
                        claim_id="clm-ctx-5",
                        statement="Port 22 traffic often warrants reviewing sshd key-only auth.",
                        claims_observed_event_fact=False,
                        claimed_as_contextual_observation=True,
                    ),
                ],
                event_id=outcome.event_id,
            )
            await session.commit()

            results = {c.claim.claim_id: c for c in batch.claims}
            assert results["clm-fact-1"].claim.status == ClaimVerificationStatus.SUPPORTED
            assert results["clm-fact-1"].tier == CitationTier.PRIMARY

            assert results["clm-corr-2"].claim.status == ClaimVerificationStatus.SUPPORTED
            assert results["clm-corr-2"].tier == CitationTier.SECONDARY

            assert results["clm-overclaim-3"].downgraded_from_overclaim is True
            assert results["clm-overclaim-3"].claim.status == ClaimVerificationStatus.UNSUPPORTED

            assert results["clm-invalid-4"].claim.status == ClaimVerificationStatus.UNSUPPORTED
            assert results["clm-invalid-4"].invalid_refs == ("sigma:nonexistent_999",)

            assert (
                results["clm-ctx-5"].claim.status
                == ClaimVerificationStatus.CONTEXTUAL_UNVERIFIED
            )

            assert batch.summary.total_claims == 5
            assert batch.summary.supported_claims == 2
            assert batch.summary.unsupported_claims == 2
            assert batch.summary.contextual_observations == 1
            assert batch.summary.hallucination_rate == 0.4
            assert batch.summary.requires_regeneration is True

            # Verify bidirectional EvidenceItem -> associated_claim_ids lookup
            reloaded_nf = await evidence_repo.get_by_id(session, f"ev-nf-{outcome.event_id}")
            assert reloaded_nf is not None
            assert "clm-fact-1" in reloaded_nf.item.associated_claim_ids
            link_count = await session.scalar(select(func.count(EvidenceClaimLinkORM.link_id)))
            assert link_count == 3
    finally:
        await engine.dispose()
