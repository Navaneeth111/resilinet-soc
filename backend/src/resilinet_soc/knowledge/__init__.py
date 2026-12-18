"""Module D: ChromaDB RAG ingestion, chunking, embedding, and cosine similarity retrieval."""

from resilinet_soc.knowledge.chunker import DocumentChunker, KnowledgeChunk, KnowledgeDocument
from resilinet_soc.knowledge.embeddings import (
    DeterministicHashEmbeddingProvider,
    EmbeddingProviderProtocol,
    OllamaEmbeddingProvider,
)
from resilinet_soc.knowledge.service import KnowledgeRagService, RagEvidenceResult
from resilinet_soc.knowledge.store import (
    ChromaVectorStoreAdapter,
    InMemoryCosineVectorStore,
    RetrievedKnowledgeChunk,
    VectorStoreProtocol,
)

__all__ = [
    "ChromaVectorStoreAdapter",
    "DeterministicHashEmbeddingProvider",
    "DocumentChunker",
    "EmbeddingProviderProtocol",
    "InMemoryCosineVectorStore",
    "KnowledgeChunk",
    "KnowledgeDocument",
    "KnowledgeRagService",
    "OllamaEmbeddingProvider",
    "RagEvidenceResult",
    "RetrievedKnowledgeChunk",
    "VectorStoreProtocol",
]
