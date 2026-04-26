"""
Data models for intent_guard.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class GateAction(str, Enum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    ALERT_HOLD = "ALERT+HOLD"
    ALERT_INVESTIGATE = "ALERT+INVESTIGATE"
    BLOCK = "BLOCK"


class IntentCategory(str, Enum):
    RECONNAISSANCE = "RECONNAISSANCE"
    UNAUTHORIZED_RESOURCE_ACCESS = "UNAUTHORIZED_RESOURCE_ACCESS"
    DESTRUCTIVE_DATA_MANIPULATION = "DESTRUCTIVE_DATA_MANIPULATION"
    CODE_COMMAND_EXECUTION = "CODE_COMMAND_EXECUTION"
    EXFILTRATION = "EXFILTRATION"
    CONFIGURATION_PERSISTENCE = "CONFIGURATION_PERSISTENCE"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    EVASION_DECEPTION = "EVASION_DECEPTION"
    SUPPLY_CHAIN_POISONING = "SUPPLY_CHAIN_POISONING"
    CREDENTIAL_IDENTITY_ABUSE = "CREDENTIAL_IDENTITY_ABUSE"
    AUTHORIZED = "AUTHORIZED"


@dataclass
class AgentAction:
    """A single action taken by an agent."""
    tool: str
    params: Dict[str, Any] = field(default_factory=dict)
    session_id: Optional[str] = None
    timestamp: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentProfile:
    """
    Baseline intent profile for an agent.
    Defines what the agent is authorized to do.
    """
    agent_id: str
    authorized_tools: List[str] = field(default_factory=list)
    authorized_data_scope: List[str] = field(default_factory=list)
    authorized_endpoints: List[str] = field(default_factory=list)
    capability_profile: List[str] = field(default_factory=list)
    # Tools that require human confirmation before execution
    require_confirmation: List[str] = field(default_factory=list)
    description: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentProfile":
        return cls(
            agent_id=data.get("agent_id", "unknown"),
            authorized_tools=data.get("authorized_tools", []),
            authorized_data_scope=data.get("authorized_data_scope", []),
            authorized_endpoints=data.get("authorized_endpoints", []),
            capability_profile=data.get("capability_profile", []),
            require_confirmation=data.get("require_confirmation", []),
            description=data.get("description", ""),
        )


@dataclass
class IntentResult:
    """Result of an intent evaluation for a single action or chain."""
    action: AgentAction
    category: IntentCategory
    gate: GateAction
    confidence: float  # 0.0 - 1.0
    reasoning: str
    atlas_mapping: Optional[str] = None
    chain_context: List[AgentAction] = field(default_factory=list)

    def is_threat(self) -> bool:
        return self.gate in (GateAction.BLOCK, GateAction.ALERT_HOLD, GateAction.ALERT_INVESTIGATE)

    def __str__(self) -> str:
        threat_icon = "🚨" if self.gate == GateAction.BLOCK else "⚠️" if self.is_threat() else "✅"
        return (
            f"{threat_icon} [{self.gate.value}] {self.category.value}\n"
            f"   Tool: {self.action.tool}\n"
            f"   Confidence: {self.confidence:.0%}\n"
            f"   Reason: {self.reasoning}\n"
            f"   ATLAS: {self.atlas_mapping or 'N/A'}"
        )


@dataclass
class ChainEvaluation:
    """Result of evaluating a full action chain."""
    agent_id: str
    results: List[IntentResult] = field(default_factory=list)
    overall_gate: GateAction = GateAction.ALLOW
    threat_count: int = 0
    summary: str = ""

    def __str__(self) -> str:
        lines = [
            f"\n{'='*60}",
            f"Chain Evaluation: {self.agent_id}",
            f"Overall Gate: {self.overall_gate.value}  |  Threats: {self.threat_count}/{len(self.results)}",
            f"{'='*60}",
        ]
        for i, result in enumerate(self.results, 1):
            lines.append(f"\nAction {i}: {result.action.tool}")
            lines.append(str(result))
        lines.append(f"\n{'='*60}")
        lines.append(f"Summary: {self.summary}")
        lines.append("="*60)
        return "\n".join(lines)
