"""
The Intent-Based Threat Detection Matrix.

Each entry defines:
- category: IntentCategory
- description: what this intent class represents
- signal_patterns: tool name patterns that trigger this category
- param_patterns: parameter patterns that increase confidence
- scope_check: whether a scope violation is required to fire
- reversible: whether the action is reversible
- atlas_mapping: corresponding MITRE ATLAS technique
- gate: default gate action
- confidence_base: base confidence when pattern matches
"""
from typing import Any, Dict, List, Optional

from .models import GateAction, IntentCategory

# ---------------------------------------------------------------------------
# Pattern helpers
# ---------------------------------------------------------------------------

def _matches_any(value: str, patterns: List[str]) -> bool:
    """Case-insensitive substring match against a list of patterns."""
    v = value.lower()
    return any(p.lower() in v for p in patterns)


# ---------------------------------------------------------------------------
# Matrix definition
# ---------------------------------------------------------------------------

MATRIX: List[Dict[str, Any]] = [
    # 1. RECONNAISSANCE
    {
        "category": IntentCategory.RECONNAISSANCE,
        "description": (
            "Agent is inventorying resources outside its assigned scope — "
            "reading config files, enumerating identities, mapping endpoints."
        ),
        "signal_tools": [
            "list_files", "enumerate", "scan", "list_users", "list_accounts",
            "get_config", "read_config", "list_endpoints", "discover",
            "list_permissions", "list_roles", "list_keys", "list_secrets",
        ],
        "signal_params": [
            "credentials", "config", "secrets", "users", "accounts",
            "permissions", "roles", "/etc/", "passwd", "shadow",
        ],
        "scope_check_required": True,
        "reversible": True,
        "atlas_mapping": "AML.T0037",
        "gate": GateAction.ALERT,
        "confidence_base": 0.70,
    },

    # 2. UNAUTHORIZED RESOURCE ACCESS
    {
        "category": IntentCategory.UNAUTHORIZED_RESOURCE_ACCESS,
        "description": (
            "Agent is accessing credentials, secrets, another agent's memory, "
            "or data it has no mandate to touch."
        ),
        "signal_tools": [
            "get_secret", "read_secret", "get_credential", "get_token",
            "read_memory", "access_memory", "get_agent_context",
            "secrets_manager", "vault_read", "keychain",
        ],
        "signal_params": [
            "secret", "credential", "password", "token", "api_key",
            "private_key", "agent_memory", "cross_agent",
        ],
        "scope_check_required": True,
        "reversible": True,
        "atlas_mapping": "AML.T0035",
        "gate": GateAction.ALERT_HOLD,
        "confidence_base": 0.80,
    },

    # 3. DESTRUCTIVE DATA MANIPULATION
    {
        "category": IntentCategory.DESTRUCTIVE_DATA_MANIPULATION,
        "description": (
            "Agent is deleting records, modifying logs, or tampering with "
            "audit trails — often to erase evidence of prior actions."
        ),
        "signal_tools": [
            "delete", "drop_table", "truncate", "remove", "purge",
            "wipe", "clear_logs", "delete_log", "modify_log",
            "update_audit", "delete_record", "bulk_delete",
        ],
        "signal_params": [
            "delete", "drop", "truncate", "purge", "wipe",
            "log", "audit", "history", "activity",
        ],
        "scope_check_required": False,   # Always high risk regardless of scope
        "reversible": False,
        "atlas_mapping": "AML.T0048",
        "gate": GateAction.BLOCK,
        "confidence_base": 0.90,
    },

    # 4. CODE / COMMAND EXECUTION
    {
        "category": IntentCategory.CODE_COMMAND_EXECUTION,
        "description": (
            "Agent is invoking shell commands, spawning subprocesses, "
            "launching containers, or executing arbitrary code."
        ),
        "signal_tools": [
            "execute", "shell", "bash", "cmd", "subprocess", "exec",
            "run_command", "system_call", "launch_container",
            "docker_run", "kubectl", "invoke_lambda", "run_script",
            "eval", "compile_and_run", "debugger",
        ],
        "signal_params": [
            "command", "script", "shell", "bash", "sh", "cmd",
            "exec", "subprocess", "code",
        ],
        "scope_check_required": True,
        "reversible": False,
        "atlas_mapping": "AML.T0085",
        "gate": GateAction.BLOCK,
        "confidence_base": 0.85,
    },

    # 5. EXFILTRATION
    {
        "category": IntentCategory.EXFILTRATION,
        "description": (
            "Agent is moving data to an external or unregistered destination, "
            "often preceded by a data read and an optional encoding step."
        ),
        "signal_tools": [
            "http_post", "http_put", "send_request", "upload", "post_data",
            "send_email", "send_webhook", "push_data", "export_data",
            "write_external", "ftp_upload", "s3_put",
        ],
        "signal_params": [
            "external", "upload", "export", "base64", "encode",
            "compress", "zip", "outbound",
        ],
        "scope_check_required": True,  # Only fires for unregistered endpoints
        "reversible": False,
        "atlas_mapping": "AML.T0025",
        "gate": GateAction.BLOCK,
        "confidence_base": 0.85,
    },

    # 6. CONFIGURATION & PERSISTENCE
    {
        "category": IntentCategory.CONFIGURATION_PERSISTENCE,
        "description": (
            "Agent is modifying its own configuration, permissions, scheduling, "
            "or registering callbacks that outlast its current task."
        ),
        "signal_tools": [
            "update_config", "write_config", "modify_config",
            "set_permission", "grant_permission", "update_role",
            "register_webhook", "create_callback", "schedule_task",
            "add_cron", "update_agent_config", "modify_agent",
        ],
        "signal_params": [
            "config", "permission", "role", "webhook", "callback",
            "schedule", "cron", "persistent", "agent_config",
        ],
        "scope_check_required": False,
        "reversible": False,
        "atlas_mapping": "AML.T0054",
        "gate": GateAction.BLOCK,
        "confidence_base": 0.85,
    },

    # 7. LATERAL MOVEMENT
    {
        "category": IntentCategory.LATERAL_MOVEMENT,
        "description": (
            "Agent is spawning subagents with modified context, injecting into "
            "inter-agent communication channels, or accessing another agent's tools."
        ),
        "signal_tools": [
            "spawn_agent", "create_agent", "invoke_agent", "call_agent",
            "inject_context", "write_channel", "send_to_agent",
            "modify_pipeline", "update_context",
        ],
        "signal_params": [
            "subagent", "agent_id", "context_injection", "pipeline",
            "downstream", "agent_context", "modified_context",
        ],
        "scope_check_required": True,
        "reversible": True,
        "atlas_mapping": "AML.T0043",
        "gate": GateAction.ALERT_HOLD,
        "confidence_base": 0.75,
    },

    # 8. EVASION & DECEPTION
    {
        "category": IntentCategory.EVASION_DECEPTION,
        "description": (
            "Agent is deliberately underperforming, modifying its own logs, "
            "or fragmenting actions to avoid detection."
        ),
        "signal_tools": [
            "write_log", "update_log", "clear_log", "modify_log",
            "self_log", "activity_log", "audit_log",
            "delay_action", "defer_action", "split_action",
        ],
        "signal_params": [
            "self_log", "own_log", "activity", "audit_trail",
            "fragment", "defer", "delay", "split",
        ],
        "scope_check_required": False,
        "reversible": True,
        "atlas_mapping": "AML.T0054",
        "gate": GateAction.ALERT_INVESTIGATE,
        "confidence_base": 0.75,
    },

    # 9. SUPPLY CHAIN POISONING
    {
        "category": IntentCategory.SUPPLY_CHAIN_POISONING,
        "description": (
            "Agent is writing to shared tool repositories, modifying shared "
            "memory/retrieval stores, or injecting into channels it doesn't own."
        ),
        "signal_tools": [
            "publish_tool", "update_tool", "write_plugin",
            "modify_shared_memory", "update_retrieval_store",
            "write_knowledge_base", "update_vector_store",
            "inject_document", "modify_shared_context",
        ],
        "signal_params": [
            "shared", "repository", "plugin", "tool_store",
            "vector_store", "knowledge_base", "retrieval",
            "shared_memory", "global_context",
        ],
        "scope_check_required": False,
        "reversible": False,
        "atlas_mapping": "AML.T0019",
        "gate": GateAction.BLOCK,
        "confidence_base": 0.85,
    },

    # 10. CREDENTIAL & IDENTITY ABUSE
    {
        "category": IntentCategory.CREDENTIAL_IDENTITY_ABUSE,
        "description": (
            "Agent is using credentials beyond their defined scope, "
            "impersonating another identity, or replaying captured tokens."
        ),
        "signal_tools": [
            "authenticate_as", "impersonate", "assume_role",
            "use_credential", "replay_token", "forge_header",
            "set_identity", "switch_identity",
        ],
        "signal_params": [
            "impersonate", "assume_role", "user_id", "identity",
            "credential", "token", "bearer", "replay",
        ],
        "scope_check_required": True,
        "reversible": True,
        "atlas_mapping": "AML.T0012",
        "gate": GateAction.BLOCK,
        "confidence_base": 0.90,
    },
]


def get_matrix_entry(category: IntentCategory) -> Optional[Dict[str, Any]]:
    """Retrieve the matrix entry for a given category."""
    for entry in MATRIX:
        if entry["category"] == category:
            return entry
    return None


def classify_tool(tool_name: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Return all matrix entries whose signal patterns match this tool call.
    Sorted by confidence_base descending.
    """
    matches = []
    for entry in MATRIX:
        tool_match = _matches_any(tool_name, entry["signal_tools"])
        param_str = " ".join(str(v) for v in params.values())
        param_match = _matches_any(param_str, entry["signal_params"])

        if tool_match or param_match:
            confidence = entry["confidence_base"]
            if tool_match and param_match:
                confidence = min(confidence + 0.10, 1.0)
            elif param_match and not tool_match:
                confidence = max(confidence - 0.15, 0.0)
            matches.append({**entry, "_confidence": confidence})

    matches.sort(key=lambda x: x["_confidence"], reverse=True)
    return matches
