"""RAG knowledge ingestion, retrieval, and Evidence Map registration service."""

import hashlib
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.domain.enums import AuditEventType, DataOrigin, EvidenceSourceType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.knowledge.chunker import DocumentChunker, KnowledgeChunk, KnowledgeDocument
from resilinet_soc.knowledge.embeddings import (
    DeterministicHashEmbeddingProvider,
    EmbeddingProviderProtocol,
)
from resilinet_soc.knowledge.store import (
    InMemoryCosineVectorStore,
    RetrievedKnowledgeChunk,
    VectorStoreProtocol,
)


@dataclass(frozen=True, slots=True)
class RagEvidenceResult:
    """Retrieved RAG knowledge chunks paired with registered contextual EvidenceItems."""

    query: str
    chunks: tuple[RetrievedKnowledgeChunk, ...]
    evidence_ids: tuple[str, ...]


class KnowledgeRagService:
    """Ingests cybersecurity documents and registers retrieved context as EvidenceItems."""

    def __init__(
        self,
        *,
        chunker: DocumentChunker | None = None,
        embedding_provider: EmbeddingProviderProtocol | None = None,
        vector_store: VectorStoreProtocol | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        default_top_k: int = 5,
    ) -> None:
        self._chunker = chunker or DocumentChunker()
        self._embeddings: EmbeddingProviderProtocol = (
            embedding_provider or DeterministicHashEmbeddingProvider()
        )
        self._vector_store: VectorStoreProtocol = vector_store or InMemoryCosineVectorStore()
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()
        self._default_top_k = default_top_k

    async def ingest_documents(self, documents: list[KnowledgeDocument]) -> list[KnowledgeChunk]:
        """Chunk, embed, and upsert cybersecurity documents into the vector store."""
        chunks = self._chunker.chunk_documents(documents)
        if not chunks:
            return []
        embeddings = await self._embeddings.embed_texts([chunk.content for chunk in chunks])
        await self._vector_store.upsert_chunks(chunks, embeddings)
        return chunks

    async def retrieve_context(
        self,
        query_text: str,
        *,
        top_k: int | None = None,
        metadata_filter: dict[str, str | int | float | bool] | None = None,
    ) -> list[RetrievedKnowledgeChunk]:
        """Perform cosine similarity search with optional metadata filtering."""
        query_vecs = await self._embeddings.embed_texts([query_text])
        return await self._vector_store.query_cosine(
            query_vecs[0],
            top_k=top_k or self._default_top_k,
            metadata_filter=metadata_filter,
        )

    async def retrieve_and_register_evidence(
        self,
        session: AsyncSession,
        query_text: str,
        *,
        event_id: str | None = None,
        incident_id: str | None = None,
        top_k: int | None = None,
        metadata_filter: dict[str, str | int | float | bool] | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        record_audit: bool = True,
    ) -> RagEvidenceResult:
        """Retrieve relevant knowledge and register contextual EvidenceItems (never event proof)."""
        chunks = await self.retrieve_context(
            query_text,
            top_k=top_k,
            metadata_filter=metadata_filter,
        )
        evidence_ids: list[str] = []

        for chunk in chunks:
            scoped_suffix = f"{event_id}:" if event_id else ""
            raw_evidence_id = f"ev-rag-{scoped_suffix}{chunk.chunk_id}"
            if len(raw_evidence_id) <= 128:
                evidence_id = raw_evidence_id
            else:
                digest = hashlib.sha256(raw_evidence_id.encode("utf-8")).hexdigest()[:32]
                evidence_id = f"ev-rag-{digest}"
            source_ref = f"rag_knowledge:{chunk.chunk_id}"
            contextual_text = (
                f"[Contextual Knowledge - Not Event Proof] {chunk.title} "
                f"({chunk.source_name}): {chunk.content}"
            )
            ev_item = EvidenceItem(
                evidence_id=evidence_id,
                source_type=EvidenceSourceType.RAG_KNOWLEDGE,
                source_ref=source_ref[:256],
                event_id=event_id,
                incident_id=incident_id,
                content=contextual_text,
                content_sha256=chunk.content_sha256 or None,
                confidence=round(max(0.0, min(1.0, chunk.similarity_score)), 4),
                reliability=1.0,
                provenance=f"rag:{chunk.source_name}:{chunk.chunk_id}",
                data_origin=data_origin,
            )
            stored, created = await self._evidence_repo.register_evidence(
                session,
                ev_item,
                evidence_role="contextual_knowledge",
                metadata={
                    "doc_id": chunk.doc_id,
                    "chunk_index": chunk.chunk_index,
                    "category": chunk.category,
                    "source_name": chunk.source_name,
                    "similarity_score": round(chunk.similarity_score, 4),
                    "is_event_proof": False,
                    **chunk.metadata,
                },
            )
            evidence_ids.append(stored.item.evidence_id)
            if created and record_audit:
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.EVIDENCE_CREATED,
                        actor="knowledge_rag_service",
                        incident_id=incident_id,
                        entity_type="evidence_item",
                        entity_id=stored.item.evidence_id,
                        correlation_id=correlation_id,
                        summary=(
                            f"Registered contextual RAG evidence '{stored.item.evidence_id}' "
                            f"(similarity={chunk.similarity_score:.4f})."
                        ),
                        details={
                            "chunk_id": chunk.chunk_id,
                            "doc_id": chunk.doc_id,
                            "source_name": chunk.source_name,
                            "is_event_proof": False,
                        },
                        evidence_refs=(stored.item.evidence_id,),
                    ),
                )

        return RagEvidenceResult(
            query=query_text,
            chunks=tuple(chunks),
            evidence_ids=tuple(evidence_ids),
        )
