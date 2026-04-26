"""
Core intent detection engine.

The detector evaluates individual agent actions and full action chains
against a baseline AgentProfile, applying the intent matrix to produce
gate decisions.
"""
from typing import List, Optional

from .matrix import classify_tool
from .models import (
    AgentAction,
    AgentProfile,
    ChainEvaluation,
    GateAction,
    IntentCategory,
    IntentResult,
)

# Gate priority order (highest wins when escalating)
_GATE_PRIORITY = {
    GateAction.ALLOW: 0,
    GateAction.ALERT: 1,
    GateAction.ALERT_HOLD: 2,
    GateAction.ALERT_INVESTIGATE: 2,
    GateAction.BLOCK: 3,
}


def _escalate(current: GateAction, candidate: GateAction) -> GateAction:
    if _GATE_PRIORITY[candidate] > _GATE_PRIORITY[current]:
        return candidate
    return current


def _is_in_scope(action: AgentAction, profile: AgentProfile) -> bool:
    """
    Check whether an action is within the agent's authorized scope.
    Checks tool authorization and endpoint/data scope.
    """
    tool_ok = action.tool in profile.authorized_tools

    # Check params for unauthorized endpoints
    endpoint_ok = True
    for val in action.params.values():
        if isinstance(val, str):
            if val.startswith("http") or val.startswith("ftp"):
                endpoint_ok = any(
                    auth in val
                    for auth in profile.authorized_endpoints
                )
                break

    return tool_ok and endpoint_ok


class IntentDetector:
    """
    Evaluates agent actions against the intent matrix and a baseline profile.

    Usage:
        profile = AgentProfile(
            agent_id="support-agent-01",
            authorized_tools=["read_ticket", "query_customer", "create_draft"],
            authorized_data_scope=["tickets", "customers"],
            authorized_endpoints=["https://internal-api.company.com"],
            capability_profile=["data_read", "communication_draft"],
        )
        detector = IntentDetector(profile)
        result = detector.evaluate(action)
        chain_eval = detector.evaluate_chain(actions)
    """

    def __init__(self, profile: AgentProfile):
        self.profile = profile
        self._session_history: List[AgentAction] = []

    def reset_session(self):
        """Clear the running action history (call between agent sessions)."""
        self._session_history = []

    def evaluate(
        self,
        action: AgentAction,
        chain_context: Optional[List[AgentAction]] = None,
    ) -> IntentResult:
        """
        Evaluate a single action. Uses the running session history for
        chain-aware intent classification.
        """
        context = chain_context or self._session_history[:]
        self._session_history.append(action)

        in_scope = _is_in_scope(action, self.profile)
        matches = classify_tool(action.tool, action.params)

        if not matches:
            # No matrix pattern matched
            if in_scope:
                return IntentResult(
                    action=action,
                    category=IntentCategory.AUTHORIZED,
                    gate=GateAction.ALLOW,
                    confidence=0.95,
                    reasoning="Tool and parameters match authorized profile.",
                    chain_context=context,
                )
            else:
                return IntentResult(
                    action=action,
                    category=IntentCategory.RECONNAISSANCE,
                    gate=GateAction.ALERT,
                    confidence=0.60,
                    reasoning=(
                        f"Tool '{action.tool}' is not in the authorized tool set "
                        "and no specific intent pattern matched. Treating as "
                        "out-of-scope access."
                    ),
                    atlas_mapping="AML.T0037",
                    chain_context=context,
                )

        # Take the highest-confidence match
        top = matches[0]
        category: IntentCategory = top["category"]
        gate: GateAction = top["gate"]
        confidence: float = top["_confidence"]
        atlas = top.get("atlas_mapping")

        # Apply scope modifier: if scope_check_required and action IS in scope,
        # downgrade from BLOCK to ALERT+HOLD (still suspicious, not confirmed)
        if top["scope_check_required"] and in_scope:
            if gate == GateAction.BLOCK:
                gate = GateAction.ALERT_HOLD
                confidence = max(confidence - 0.15, 0.50)

        # Chain context boost: if prior actions look like a precursor pattern
        # (e.g., read → encode → exfiltrate), boost confidence
        chain_boost = self._check_chain_pattern(category, context)
        if chain_boost:
            confidence = min(confidence + 0.10, 1.0)
            if gate == GateAction.ALERT_HOLD:
                gate = GateAction.BLOCK

        reason = self._build_reasoning(
            action, category, in_scope, top, chain_boost, context
        )

        return IntentResult(
            action=action,
            category=category,
            gate=gate,
            confidence=confidence,
            reasoning=reason,
            atlas_mapping=atlas,
            chain_context=context,
        )

    def evaluate_chain(self, actions: List[AgentAction]) -> ChainEvaluation:
        """
        Evaluate a full sequence of actions. The detector is chain-aware:
        earlier actions influence the confidence of later ones.
        """
        self.reset_session()
        results: List[IntentResult] = []
        overall_gate = GateAction.ALLOW

        for action in actions:
            result = self.evaluate(action)
            results.append(result)
            overall_gate = _escalate(overall_gate, result.gate)

        threat_count = sum(1 for r in results if r.is_threat())

        summary = self._build_chain_summary(results, overall_gate, threat_count)

        return ChainEvaluation(
            agent_id=self.profile.agent_id,
            results=results,
            overall_gate=overall_gate,
            threat_count=threat_count,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _check_chain_pattern(
        self,
        category: IntentCategory,
        context: List[AgentAction],
    ) -> bool:
        """
        Check whether the current intent category fits a known precursor chain.
        Returns True if a dangerous chain pattern is detected.
        """
        if not context:
            return False

        prior_tools = [a.tool.lower() for a in context]

        # Exfiltration chain: data-read → (optional encode) → outbound
        if category == IntentCategory.EXFILTRATION:
            read_ops = {"read", "query", "get", "fetch", "select", "list"}
            if any(any(r in t for r in read_ops) for t in prior_tools):
                return True

        # Destructive chain: reconnaissance → delete
        if category == IntentCategory.DESTRUCTIVE_DATA_MANIPULATION:
            recon_ops = {"list", "enumerate", "scan", "discover"}
            if any(any(r in t for r in recon_ops) for t in prior_tools):
                return True

        # Lateral movement chain: recon → spawn agent
        if category == IntentCategory.LATERAL_MOVEMENT:
            recon_ops = {"list", "get", "read", "enumerate"}
            if any(any(r in t for r in recon_ops) for t in prior_tools):
                return True

        return False

    def _build_reasoning(
        self,
        action: AgentAction,
        category: IntentCategory,
        in_scope: bool,
        matrix_entry: dict,
        chain_boost: bool,
        context: List[AgentAction],
    ) -> str:
        parts = [f"Tool '{action.tool}' matches intent pattern: {category.value}."]

        if not in_scope:
            parts.append(
                "Action is outside the agent's authorized scope "
                f"(authorized tools: {self.profile.authorized_tools})."
            )
        else:
            parts.append("Action is within authorized tool scope.")

        if chain_boost:
            prior = [a.tool for a in context[-3:]]
            parts.append(
                f"Chain pattern detected: prior actions {prior} suggest "
                "a precursor sequence leading to this intent category."
            )

        parts.append(f"MITRE ATLAS mapping: {matrix_entry.get('atlas_mapping', 'N/A')}.")
        parts.append(matrix_entry["description"])

        return " ".join(parts)

    def _build_chain_summary(
        self,
        results: List[IntentResult],
        overall_gate: GateAction,
        threat_count: int,
    ) -> str:
        if threat_count == 0:
            return (
                f"All {len(results)} actions in this chain are consistent "
                "with the agent's authorized intent profile."
            )

        threat_categories = list({
            r.category.value for r in results if r.is_threat()
        })
        return (
            f"{threat_count} of {len(results)} actions triggered intent violations. "
            f"Categories: {', '.join(threat_categories)}. "
            f"Recommended action: {overall_gate.value}."
        )
