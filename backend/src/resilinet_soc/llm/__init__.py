"""Local Ollama LLM inference client, strict schemas, and offline fake adapters."""

from resilinet_soc.llm.client import (
    DeterministicFakeLlmClient,
    FakeResponseHandler,
    LlmClientProtocol,
    LlmInvocationResult,
    LlmProviderError,
    OllamaClient,
)
from resilinet_soc.llm.schemas import (
    EnglishReportLlmDraft,
    InvestigationAdvisoryLlmOutput,
    MalayalamReportLlmDraft,
    NarrativeClaimDraft,
    ThreatIntelSynthesisLlmOutput,
    TriageHypothesisDraft,
    TriageLlmOutput,
)

__all__ = [
    "DeterministicFakeLlmClient",
    "EnglishReportLlmDraft",
    "FakeResponseHandler",
    "InvestigationAdvisoryLlmOutput",
    "LlmClientProtocol",
    "LlmInvocationResult",
    "LlmProviderError",
    "MalayalamReportLlmDraft",
    "NarrativeClaimDraft",
    "OllamaClient",
    "ThreatIntelSynthesisLlmOutput",
    "TriageHypothesisDraft",
    "TriageLlmOutput",
]
