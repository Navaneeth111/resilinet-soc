"""Cosine vector store abstractions with ChromaDB and in-memory adapters."""

import importlib
import math
from dataclasses import dataclass
from typing import Any, Protocol

from resilinet_soc.core.config import ChromaSettings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.knowledge.chunker import KnowledgeChunk


@dataclass(frozen=True, slots=True)
class RetrievedKnowledgeChunk:
    """Chunk retrieved via cosine similarity search with metadata."""

    chunk_id: str
    doc_id: str
    chunk_index: int
    title: str
    source_name: str
    category: str
    content: str
    content_sha256: str
    similarity_score: float
    metadata: dict[str, Any]


class VectorStoreProtocol(Protocol):
    """Vector database contract supporting cosine similarity and metadata filtering."""

    async def upsert_chunks(
        self,
        chunks: list[KnowledgeChunk],
        embeddings: list[list[float]],
    ) -> int: ...

    async def query_cosine(
        self,
        query_embedding: list[float],
        *,
        top_k: int = 5,
        metadata_filter: dict[str, str | int | float | bool] | None = None,
    ) -> list[RetrievedKnowledgeChunk]: ...


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    raw = dot / (norm_a * norm_b)
    return max(-1.0, min(1.0, raw))


class InMemoryCosineVectorStore:
    """In-memory cosine similarity vector store for offline development and tests."""

    def __init__(self) -> None:
        self._records: dict[str, tuple[KnowledgeChunk, list[float]]] = {}

    async def upsert_chunks(
        self,
        chunks: list[KnowledgeChunk],
        embeddings: list[list[float]],
    ) -> int:
        if len(chunks) != len(embeddings):
            raise ValueError("chunks and embeddings must have identical lengths.")
        for chunk, emb in zip(chunks, embeddings, strict=True):
            self._records[chunk.chunk_id] = (chunk, list(emb))
        return len(chunks)

    async def query_cosine(
        self,
        query_embedding: list[float],
        *,
        top_k: int = 5,
        metadata_filter: dict[str, str | int | float | bool] | None = None,
    ) -> list[RetrievedKnowledgeChunk]:
        scored: list[RetrievedKnowledgeChunk] = []
        for chunk, emb in self._records.values():
            if metadata_filter and not all(
                chunk.metadata.get(k) == v for k, v in metadata_filter.items()
            ):
                continue
            sim = _cosine_similarity(query_embedding, emb)
            scored.append(
                RetrievedKnowledgeChunk(
                    chunk_id=chunk.chunk_id,
                    doc_id=chunk.doc_id,
                    chunk_index=chunk.chunk_index,
                    title=chunk.title,
                    source_name=chunk.source_name,
                    category=chunk.category,
                    content=chunk.content,
                    content_sha256=chunk.content_sha256,
                    similarity_score=max(0.0, sim),
                    metadata=dict(chunk.metadata),
                )
            )
        scored.sort(key=lambda item: item.similarity_score, reverse=True)
        return scored[:top_k]


class ChromaVectorStoreAdapter:
    """ChromaDB vector store adapter enforcing cosine similarity space."""

    def __init__(self, settings: ChromaSettings) -> None:
        self._settings = settings
        self._collection: Any = None

    def _ensure_collection(self) -> Any:
        if self._collection is not None:
            return self._collection
        try:
            chromadb_mod = importlib.import_module("chromadb")
        except ImportError as exc:
            raise ExternalDependencyError(
                "chromadb is not installed. Install optional dependency group '[ai]'."
            ) from exc

        if self._settings.mode == "persistent":
            client = chromadb_mod.PersistentClient(path=self._settings.persist_directory)
        else:
            client = chromadb_mod.HttpClient(
                host=self._settings.host,
                port=self._settings.port,
            )

        self._collection = client.get_or_create_collection(
            name=self._settings.collection_name,
            metadata={"hnsw:space": self._settings.distance_space},
        )
        return self._collection

    async def upsert_chunks(
        self,
        chunks: list[KnowledgeChunk],
        embeddings: list[list[float]],
    ) -> int:
        if not chunks:
            return 0
        if len(chunks) != len(embeddings):
            raise ValueError("chunks and embeddings must have identical lengths.")
        collection = self._ensure_collection()
        collection.upsert(
            ids=[chunk.chunk_id for chunk in chunks],
            embeddings=embeddings,
            documents=[chunk.content for chunk in chunks],
            metadatas=[
                {**chunk.metadata, "content_sha256": chunk.content_sha256}
                for chunk in chunks
            ],
        )
        return len(chunks)

    async def query_cosine(
        self,
        query_embedding: list[float],
        *,
        top_k: int = 5,
        metadata_filter: dict[str, str | int | float | bool] | None = None,
    ) -> list[RetrievedKnowledgeChunk]:
        collection = self._ensure_collection()
        query_kwargs: dict[str, Any] = {
            "query_embeddings": [query_embedding],
            "n_results": top_k,
            "include": ["documents", "metadatas", "distances"],
        }
        if metadata_filter:
            query_kwargs["where"] = dict(metadata_filter)

        raw = collection.query(**query_kwargs)
        ids = (raw.get("ids") or [[]])[0]
        docs = (raw.get("documents") or [[]])[0]
        metas = (raw.get("metadatas") or [[]])[0]
        distances = (raw.get("distances") or [[]])[0]

        results: list[RetrievedKnowledgeChunk] = []
        for chunk_id, content, meta, dist in zip(ids, docs, metas, distances, strict=True):
            meta_dict = dict(meta or {})
            similarity = max(0.0, min(1.0, 1.0 - float(dist)))
            results.append(
                RetrievedKnowledgeChunk(
                    chunk_id=str(chunk_id),
                    doc_id=str(meta_dict.get("doc_id", chunk_id)),
                    chunk_index=int(meta_dict.get("chunk_index", 0)),
                    title=str(meta_dict.get("title", "")),
                    source_name=str(meta_dict.get("source_name", "chromadb")),
                    category=str(meta_dict.get("category", "general")),
                    content=str(content),
                    content_sha256=str(meta_dict.get("content_sha256", "")),
                    similarity_score=similarity,
                    metadata=meta_dict,
                )
            )
        return results
