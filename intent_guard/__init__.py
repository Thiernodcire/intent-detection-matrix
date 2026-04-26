"""
intent_guard — Intent-Based Threat Detection for AI Agents

An implementation of the Intent-Based Threat Detection Matrix,
treating agent intent signals as Indicators of Compromise.

Author: Thierno Diallo
"""
from .detector import IntentDetector
from .models import (
    AgentAction,
    AgentProfile,
    ChainEvaluation,
    GateAction,
    IntentCategory,
    IntentResult,
)

__version__ = "0.1.0"
__all__ = [
    "IntentDetector",
    "AgentAction",
    "AgentProfile",
    "ChainEvaluation",
    "GateAction",
    "IntentCategory",
    "IntentResult",
]
