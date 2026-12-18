"""Modular threat-intelligence enrichment extensions inspired by Cognitive SOC."""

from resilinet_soc.enrichment.mitre_mapper import MitreAttackMapper, MitreMappingRule
from resilinet_soc.enrichment.port_cve_resolver import PortCveEntry, PortCveResolver
from resilinet_soc.enrichment.service import EventEnrichmentOutcome, ModularEnrichmentService
from resilinet_soc.enrichment.sigma_matcher import SigmaRuleDefinition, SigmaRuleMatcher

__all__ = [
    "EventEnrichmentOutcome",
    "MitreAttackMapper",
    "MitreMappingRule",
    "ModularEnrichmentService",
    "PortCveEntry",
    "PortCveResolver",
    "SigmaRuleDefinition",
    "SigmaRuleMatcher",
]
