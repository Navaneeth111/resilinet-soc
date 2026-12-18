"""Module B: Conditional LangGraph multi-agent orchestration for RESILINET-SOC."""

from resilinet_soc.agents.correlation import CorrelationAgent
from resilinet_soc.agents.investigation import InvestigationAgent
from resilinet_soc.agents.reporting_agent import ReportingAgent
from resilinet_soc.agents.runner import PersistedWorkflowOutcome, WorkflowExecutionService
from resilinet_soc.agents.state import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.agents.threat_intel import ThreatIntelligenceAgent
from resilinet_soc.agents.triage import DetectionTriageAgent
from resilinet_soc.agents.workflow import (
    ConditionalWorkflowOrchestrator,
    build_native_langgraph,
    route_after_enrichment,
    route_after_triage,
    run_benign_summary_node,
    run_risk_assessment_node,
)

__all__ = [
    "AgentExecutionContext",
    "AgentWorkflowState",
    "ConditionalWorkflowOrchestrator",
    "CorrelationAgent",
    "DetectionTriageAgent",
    "InvestigationAgent",
    "PersistedWorkflowOutcome",
    "ReportingAgent",
    "ThreatIntelligenceAgent",
    "WorkflowExecutionService",
    "build_native_langgraph",
    "route_after_enrichment",
    "route_after_triage",
    "run_benign_summary_node",
    "run_risk_assessment_node",
]
