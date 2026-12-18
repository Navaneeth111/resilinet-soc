"""Unit tests for modular MITRE/Sigma/Port-CVE enrichment and RAG chunk/vector modules."""

import builtins
from datetime import UTC, datetime
from pathlib import Path

import pytest

from resilinet_soc.core.config import ChromaSettings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.domain.ocsf import (
    NetworkEndpoint,
    NetworkTrafficMetrics,
    SecurityFindingEvent,
)
from resilinet_soc.enrichment import (
    MitreAttackMapper,
    PortCveResolver,
    SigmaRuleMatcher,
)
from resilinet_soc.knowledge import (
    ChromaVectorStoreAdapter,
    DeterministicHashEmbeddingProvider,
    DocumentChunker,
    InMemoryCosineVectorStore,
    KnowledgeDocument,
)


def _sample_ssh_event() -> SecurityFindingEvent:
    return SecurityFindingEvent(
        event_id="evt-ssh-001",
        correlation_id="corr-ssh-001",
        data_origin=DataOrigin.SIMULATED.value,
        alert_type="SSH Brute Force",
        severity=SeverityLevel.HIGH.value,
        occurred_at=datetime(2026, 12, 3, 14, 0, tzinfo=UTC),
        source=NetworkEndpoint(ip="203.0.113.5", port=41234),
        destination=NetworkEndpoint(ip="10.0.0.22", port=22),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh", packets_in=45, bytes_in=4096),
        raw_payload_sha256="a" * 64,
    )


@pytest.mark.unit
def test_mitre_mapper_maps_and_persists_local_cache(tmp_path: Path) -> None:
    cache_file = tmp_path / "mitre_cache.json"
    mapper = MitreAttackMapper(cache_path=cache_file)
    assert mapper.source_mode == "fallback"

    mapped = mapper.map_event(_sample_ssh_event())
    assert len(mapped) == 1
    tech_ref, evidence, meta = mapped[0]
    assert tech_ref.technique_id == "T1110.001"
    assert tech_ref.confidence == 1.0
    assert evidence.source_ref == "mitre:T1110.001:evt-ssh-001"
    assert meta["is_inferred"] is True
    assert meta["score_type"] == "heuristic_uncalibrated"
    assert meta["calculation_method"] == "matched_signals_over_rule_signals"

    saved = mapper.save_cache()
    assert saved.exists()
    cached_mapper = MitreAttackMapper(cache_path=cache_file)
    assert cached_mapper.source_mode == "local_cache"
    assert cached_mapper.map_event(_sample_ssh_event())[0][0].technique_id == "T1110.001"


@pytest.mark.unit
def test_sigma_matcher_and_port_cve_resolver() -> None:
    event = _sample_ssh_event()
    sigma = SigmaRuleMatcher()
    sigma_matches = sigma.match_event(event)
    assert len(sigma_matches) == 1
    sigma_ref, sigma_ev, sigma_meta = sigma_matches[0]
    assert sigma_ref.rule_id == "sigma_net_003"
    assert "destination.port" in sigma_ref.matched_fields
    assert sigma_ev.confidence == 1.0
    assert sigma_meta["is_inferred"] is True
    assert sigma_meta["score_type"] == "heuristic_uncalibrated"
    assert sigma_meta["calculation_method"] == "matched_conditions_over_total_rule_conditions"

    cve_resolver = PortCveResolver()
    cve_matches = cve_resolver.resolve_event(event)
    assert len(cve_matches) == 1
    cve_ref, cve_ev, cve_meta = cve_matches[0]
    assert cve_ref.cve_id == "CVE-2023-38408"
    assert cve_ref.port == 22
    assert cve_meta["is_event_proof"] is False
    assert cve_meta["product_version_verified"] is False
    assert cve_meta["applicability_status"] == "contextual_port_only"
    assert "does not prove exploitation" in cve_ev.content

    benign_event = event.model_copy(
        update={
            "alert_type": "CIC-IDS2017:BENIGN",
            "severity": "info",
            "destination": NetworkEndpoint(ip="10.0.0.9", port=59999),
        }
    )
    assert sigma.match_event(benign_event) == []
    assert cve_resolver.resolve_event(benign_event) == []


@pytest.mark.unit
async def test_chunker_embeddings_and_cosine_store_filtering() -> None:
    chunker = DocumentChunker(chunk_size=120, chunk_overlap=20)
    docs = [
        KnowledgeDocument(
            doc_id="doc-ssh",
            title="SSH Brute Force Playbook",
            source_name="SOC_Playbooks",
            category="playbook",
            mitre_technique="T1110.001",
            content=(
                "Repeated failed SSH login attempts on TCP port 22 indicate brute-force "
                "password guessing. Verify auth logs before isolating host."
            ),
        ),
        KnowledgeDocument(
            doc_id="doc-sql",
            title="SQL Injection Hardening Guide",
            source_name="OWASP",
            category="guidance",
            mitre_technique="T1190",
            content=(
                "Parameterized database queries prevent SQL injection payloads targeting "
                "public HTTP web applications."
            ),
        ),
    ]
    chunks = chunker.chunk_documents(docs)
    assert len(chunks) >= 2
    assert chunks[0].metadata["category"] == "playbook"

    embedder = DeterministicHashEmbeddingProvider()
    vecs = await embedder.embed_texts([c.content for c in chunks])
    store = InMemoryCosineVectorStore()
    await store.upsert_chunks(chunks, vecs)

    q_vec = (await embedder.embed_texts(["SSH login brute force port 22"]))[0]
    top_hits = await store.query_cosine(q_vec, top_k=2)
    assert top_hits[0].doc_id == "doc-ssh"
    assert top_hits[0].similarity_score > top_hits[1].similarity_score

    filtered = await store.query_cosine(
        q_vec,
        top_k=5,
        metadata_filter={"category": "guidance"},
    )
    assert all(hit.doc_id == "doc-sql" for hit in filtered)

    with pytest.raises(ValueError, match="chunk_overlap"):
        DocumentChunker(chunk_size=100, chunk_overlap=100)


@pytest.mark.unit
async def test_chroma_adapter_raises_clear_error_when_extra_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def _block_chromadb(name: str, *args: object, **kwargs: object) -> object:
        if name == "chromadb":
            raise ImportError("No module named 'chromadb'")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", _block_chromadb)
    adapter = ChromaVectorStoreAdapter(ChromaSettings(enabled=True))
    with pytest.raises(ExternalDependencyError, match="chromadb is not installed"):
        await adapter.query_cosine([0.1, 0.2], top_k=2)
