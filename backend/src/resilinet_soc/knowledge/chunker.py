"""Cybersecurity knowledge document model and deterministic text chunker."""

import hashlib
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class KnowledgeDocument:
    """Cybersecurity reference document ingested into the RAG knowledge base."""

    doc_id: str
    title: str
    source_name: str
    category: str
    content: str
    mitre_technique: str | None = None
    metadata: dict[str, str | int | float | bool] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class KnowledgeChunk:
    """Chunked knowledge unit carrying source metadata and content digest."""

    chunk_id: str
    doc_id: str
    chunk_index: int
    title: str
    source_name: str
    category: str
    content: str
    content_sha256: str
    metadata: dict[str, str | int | float | bool] = field(default_factory=dict)


class DocumentChunker:
    """Deterministic overlapping character-window chunker preserving metadata."""

    def __init__(self, *, chunk_size: int = 400, chunk_overlap: int = 80) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive.")
        if chunk_overlap < 0 or chunk_overlap >= chunk_size:
            raise ValueError("chunk_overlap must satisfy 0 <= chunk_overlap < chunk_size.")
        self._chunk_size = chunk_size
        self._chunk_overlap = chunk_overlap

    def chunk_document(self, doc: KnowledgeDocument) -> list[KnowledgeChunk]:
        """Split a KnowledgeDocument into deterministic overlapping KnowledgeChunks."""
        text = " ".join(doc.content.split())
        if not text:
            return []

        step = self._chunk_size - self._chunk_overlap
        chunks: list[KnowledgeChunk] = []
        start = 0
        idx = 0

        while start < len(text):
            end = min(len(text), start + self._chunk_size)
            slice_text = text[start:end].strip()
            if slice_text:
                chunk_id = f"{doc.doc_id}#chunk-{idx}"
                meta: dict[str, str | int | float | bool] = {
                    **doc.metadata,
                    "doc_id": doc.doc_id,
                    "chunk_index": idx,
                    "title": doc.title,
                    "source_name": doc.source_name,
                    "category": doc.category,
                }
                if doc.mitre_technique:
                    meta["mitre_technique"] = doc.mitre_technique
                chunks.append(
                    KnowledgeChunk(
                        chunk_id=chunk_id,
                        doc_id=doc.doc_id,
                        chunk_index=idx,
                        title=doc.title,
                        source_name=doc.source_name,
                        category=doc.category,
                        content=slice_text,
                        content_sha256=hashlib.sha256(slice_text.encode("utf-8")).hexdigest(),
                        metadata=meta,
                    )
                )
                idx += 1
            if end >= len(text):
                break
            start += step

        return chunks

    def chunk_documents(self, documents: list[KnowledgeDocument]) -> list[KnowledgeChunk]:
        """Chunk a batch of KnowledgeDocuments sequentially."""
        all_chunks: list[KnowledgeChunk] = []
        for doc in documents:
            all_chunks.extend(self.chunk_document(doc))
        return all_chunks
