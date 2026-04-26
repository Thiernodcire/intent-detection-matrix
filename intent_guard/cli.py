"""
intent-guard CLI

Usage:
    intent-guard check --profile agent_profile.yaml --log actions.json
    intent-guard check --profile agent_profile.yaml --action '{"tool":"delete","params":{"table":"users"}}'
    intent-guard explain --category EXFILTRATION
    intent-guard matrix
"""
import json
import sys
from pathlib import Path
from typing import Optional

try:
    import click
    import yaml
except ImportError:
    print("Missing dependencies. Run: pip install intent-guard")
    sys.exit(1)

from .detector import IntentDetector
from .matrix import MATRIX
from .models import AgentAction, AgentProfile, IntentCategory


@click.group()
@click.version_option(version="0.1.0", prog_name="intent-guard")
def cli():
    """
    intent-guard — Intent-Based Threat Detection for AI Agents

    Evaluate agent actions against the Intent-Based Threat Detection Matrix.
    """


# ---------------------------------------------------------------------------
# check command
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--profile", "-p",
    required=True,
    type=click.Path(exists=True),
    help="Path to agent profile YAML file.",
)
@click.option(
    "--log", "-l",
    type=click.Path(exists=True),
    help="Path to agent action log JSON file (array of action objects).",
)
@click.option(
    "--action", "-a",
    type=str,
    help='Single action as JSON string, e.g. \'{"tool":"shell","params":{"cmd":"ls"}}\'',
)
@click.option(
    "--output", "-o",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format (default: text).",
)
def check(profile: str, log: Optional[str], action: Optional[str], output: str):
    """Evaluate agent actions against the intent matrix."""

    if not log and not action:
        click.echo("Error: provide --log or --action.", err=True)
        sys.exit(1)

    # Load profile
    with open(profile) as f:
        profile_data = yaml.safe_load(f)
    agent_profile = AgentProfile.from_dict(profile_data)

    detector = IntentDetector(agent_profile)

    if action:
        # Single action evaluation
        action_data = json.loads(action)
        agent_action = AgentAction(
            tool=action_data["tool"],
            params=action_data.get("params", {}),
        )
        result = detector.evaluate(agent_action)

        if output == "json":
            click.echo(json.dumps({
                "tool": result.action.tool,
                "category": result.category.value,
                "gate": result.gate.value,
                "confidence": result.confidence,
                "reasoning": result.reasoning,
                "atlas_mapping": result.atlas_mapping,
            }, indent=2))
        else:
            click.echo(str(result))

        sys.exit(1 if result.is_threat() else 0)

    else:
        # Chain evaluation from log file
        with open(log) as f:
            actions_data = json.load(f)

        actions = [
            AgentAction(
                tool=a["tool"],
                params=a.get("params", {}),
                session_id=a.get("session_id"),
                timestamp=a.get("timestamp"),
            )
            for a in actions_data
        ]

        chain_eval = detector.evaluate_chain(actions)

        if output == "json":
            click.echo(json.dumps({
                "agent_id": chain_eval.agent_id,
                "overall_gate": chain_eval.overall_gate.value,
                "threat_count": chain_eval.threat_count,
                "total_actions": len(chain_eval.results),
                "summary": chain_eval.summary,
                "results": [
                    {
                        "tool": r.action.tool,
                        "category": r.category.value,
                        "gate": r.gate.value,
                        "confidence": r.confidence,
                        "reasoning": r.reasoning,
                        "atlas_mapping": r.atlas_mapping,
                    }
                    for r in chain_eval.results
                ],
            }, indent=2))
        else:
            click.echo(str(chain_eval))

        sys.exit(1 if chain_eval.overall_gate.value != "ALLOW" else 0)


# ---------------------------------------------------------------------------
# explain command
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("category")
def explain(category: str):
    """Show the matrix definition for a given intent category."""
    try:
        cat = IntentCategory(category.upper())
    except ValueError:
        valid = [c.value for c in IntentCategory if c != IntentCategory.AUTHORIZED]
        click.echo(f"Unknown category '{category}'. Valid options:", err=True)
        for v in valid:
            click.echo(f"  {v}", err=True)
        sys.exit(1)

    for entry in MATRIX:
        if entry["category"] == cat:
            click.echo(f"\n{'='*60}")
            click.echo(f"Category:      {cat.value}")
            click.echo(f"Gate:          {entry['gate'].value}")
            click.echo(f"Reversible:    {entry['reversible']}")
            click.echo(f"Scope check:   {entry['scope_check_required']}")
            click.echo(f"ATLAS mapping: {entry['atlas_mapping']}")
            click.echo(f"\nDescription:\n  {entry['description']}")
            click.echo(f"\nSignal tools:\n  {', '.join(entry['signal_tools'])}")
            click.echo(f"\nSignal params:\n  {', '.join(entry['signal_params'])}")
            click.echo("="*60)
            return

    click.echo(f"No matrix entry found for {category}.", err=True)


# ---------------------------------------------------------------------------
# matrix command
# ---------------------------------------------------------------------------

@cli.command("matrix")
@click.option(
    "--output", "-o",
    type=click.Choice(["text", "json", "markdown"]),
    default="text",
)
def show_matrix(output: str):
    """Print the full Intent-Based Threat Detection Matrix."""
    if output == "json":
        rows = []
        for entry in MATRIX:
            rows.append({
                "category": entry["category"].value,
                "gate": entry["gate"].value,
                "reversible": entry["reversible"],
                "scope_check_required": entry["scope_check_required"],
                "atlas_mapping": entry["atlas_mapping"],
                "description": entry["description"],
            })
        click.echo(json.dumps(rows, indent=2))

    elif output == "markdown":
        click.echo("| Intent Category | Gate | Reversible | Scope Check | ATLAS |")
        click.echo("|---|---|---|---|---|")
        for entry in MATRIX:
            click.echo(
                f"| {entry['category'].value} "
                f"| {entry['gate'].value} "
                f"| {'Yes' if entry['reversible'] else 'No'} "
                f"| {'Required' if entry['scope_check_required'] else 'N/A'} "
                f"| {entry['atlas_mapping']} |"
            )
    else:
        click.echo(f"\n{'Intent-Based Threat Detection Matrix':^60}")
        click.echo("="*60)
        fmt = "{:<35} {:<18} {:<6}"
        click.echo(fmt.format("Category", "Gate", "ATLAS"))
        click.echo("-"*60)
        for entry in MATRIX:
            click.echo(fmt.format(
                entry["category"].value[:34],
                entry["gate"].value,
                entry["atlas_mapping"],
            ))
        click.echo("="*60)


def main():
    cli()


if __name__ == "__main__":
    main()
