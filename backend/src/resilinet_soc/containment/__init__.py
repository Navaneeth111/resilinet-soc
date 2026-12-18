"""Module G: Deterministic containment policy, HITL approval, and simulation adapter."""

from resilinet_soc.containment.approval import (
    ActionRequestOutcome,
    ApprovalOutcome,
    HumanApprovalService,
    verify_request_binding,
)
from resilinet_soc.containment.policy import (
    DEFAULT_SIMULATION_ALLOWLIST,
    POLICY_VERSION,
    ContainmentPolicyEvaluator,
)
from resilinet_soc.containment.service import (
    ContainmentExecutionOutcome,
    ContainmentWorkflowService,
    PolicyEvaluationOutcome,
)
from resilinet_soc.containment.simulator import (
    SIMULATION_ACTION_SPECS,
    ContainmentExecutorProtocol,
    SimulatedTargetProfile,
    SimulationActionSpec,
    SimulationContainmentAdapter,
)

__all__ = [
    "DEFAULT_SIMULATION_ALLOWLIST",
    "POLICY_VERSION",
    "SIMULATION_ACTION_SPECS",
    "ActionRequestOutcome",
    "ApprovalOutcome",
    "ContainmentExecutionOutcome",
    "ContainmentExecutorProtocol",
    "ContainmentPolicyEvaluator",
    "ContainmentWorkflowService",
    "HumanApprovalService",
    "PolicyEvaluationOutcome",
    "SimulatedTargetProfile",
    "SimulationActionSpec",
    "SimulationContainmentAdapter",
    "verify_request_binding",
]
