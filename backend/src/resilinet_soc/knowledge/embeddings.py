"""Embedding provider abstractions for local Ollama and offline test embeddings."""

import hashlib
import math
import re
from typing import Protocol

import httpx

from resilinet_soc.core.config import OllamaSettings
from resilinet_soc.core.exceptions import ExternalDependencyError

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.:-]+")


class EmbeddingProviderProtocol(Protocol):
    """Contract for generating dense embeddings from text chunks."""

    async def embed_texts(self, texts: list[str]) -> list[list[float]]: ...


class DeterministicHashEmbeddingProvider:
    """Zero-dependency L2-normalized feature-hashing embeddings for offline dev/tests."""

    def __init__(self, *, dimension: int = 128) -> None:
        if dimension <= 0:
            raise ValueError("dimension must be positive.")
        self._dimension = dimension

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self._dimension
        tokens = _TOKEN_RE.findall(text.lower())
        if not tokens:
            vec[0] = 1.0
            return vec

        for token in tokens:
            features = [token]
            if len(token) >= 4:
                features.extend(token[i : i + 3] for i in range(len(token) - 2))
            for feat in features:
                digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
                bucket = int.from_bytes(digest[:4], "big") % self._dimension
                sign = 1.0 if (digest[4] & 1) == 0 else -1.0
                vec[bucket] += sign

        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            vec[0] = 1.0
            return vec
        return [v / norm for v in vec]

    async def embed_texts(self, texts: list[str]) -> list[list[float]]:
        """Embed a list of strings deterministically without external network calls."""
        return [self._embed_one(text) for text in texts]


class OllamaEmbeddingProvider:
    """Embedding provider calling local Ollama /api/embeddings."""

    def __init__(self, settings: OllamaSettings) -> None:
        self._settings = settings

    async def embed_texts(self, texts: list[str]) -> list[list[float]]:
        url = f"{self._settings.base_url.rstrip('/')}/api/embeddings"
        embeddings: list[list[float]] = []
        try:
            async with httpx.AsyncClient(
                timeout=self._settings.request_timeout_seconds
            ) as client:
                for text in texts:
                    resp = await client.post(
                        url,
                        json={"model": self._settings.embedding_model, "prompt": text},
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    raw_vec = data.get("embedding")
                    if not isinstance(raw_vec, list) or not raw_vec:
                        raise ExternalDependencyError(
                            "Ollama returned an invalid or empty embedding vector."
                        )
                    embeddings.append([float(x) for x in raw_vec])
        except httpx.HTTPError as exc:
            raise ExternalDependencyError(
                f"Ollama embedding request failed: {type(exc).__name__}"
            ) from exc
        return embeddings
