import json
import os
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from ibf.analyzers.headers import HeaderAnalyzer
from ibf.analyzers.urls import URLAnalyzer
from ibf.analyzers.reputation import ReputationAnalyzer
from ibf.analyzers.auth import AuthAnalyzer
from ibf.analyzers.content import ContentAnalyzer
from ibf.output.report import ReportGenerator
from ibf.utils.eml_parser import parse_eml

console = Console()

WEIGHTS = {"headers": 20, "auth": 25, "urls": 25, "reputation": 20, "content": 10}


async def run_pipeline(
    eml_path: Path,
    output_html: Path,
    output_json: Path,
    vt_key: str | None,
) -> None:
    if not vt_key:
        vt_key = os.environ.get("IBF_VT_KEY")
    if not vt_key:
        console.print("[yellow]⚠ IBF_VT_KEY not set — reputation checks skipped[/yellow]")

    console.print("\n[bold]Parsing email...[/bold]")
    msg = parse_eml(eml_path)
    console.print(f"  From   : [cyan]{msg['from']}[/cyan]")
    console.print(f"  Subject: [cyan]{msg['subject']}[/cyan]")
    console.print(f"  URLs   : [cyan]{len(msg['urls'])} found[/cyan]")

    results: dict[str, dict] = {}

    console.print("\n[bold]Step 1/5[/bold] — Headers")
    results["headers"] = HeaderAnalyzer().analyze(msg)
    _print_result(results["headers"])

    console.print("\n[bold]Step 2/5[/bold] — SPF / DKIM / DMARC")
    results["auth"] = await AuthAnalyzer().analyze(msg)
    _print_result(results["auth"])

    console.print("\n[bold]Step 3/5[/bold] — URLs")
    results["urls"] = URLAnalyzer().analyze(msg)
    _print_result(results["urls"])

    console.print("\n[bold]Step 4/5[/bold] — Domain reputation")
    results["reputation"] = await ReputationAnalyzer(vt_key=vt_key).analyze(msg)
    _print_result(results["reputation"])

    console.print("\n[bold]Step 5/5[/bold] — Content")
    results["content"] = ContentAnalyzer().analyze(msg)
    _print_result(results["content"])

    score = min(sum(int(results[m].get("score", 0) * w / 100) for m, w in WEIGHTS.items()), 100)
    risk = "HIGH RISK" if score >= 70 else "MEDIUM RISK" if score >= 40 else "LOW RISK"
    color = "red" if score >= 70 else "yellow" if score >= 40 else "green"
    console.print(f"\n[bold]Risk Score: [{color}]{score}/100 — {risk}[/{color}][/bold]")

    payload = {
        "meta": {"file": str(eml_path), "generated_at": datetime.now(timezone.utc).isoformat()},
        "email": {k: msg[k] for k in ("from", "reply_to", "subject", "date", "urls")},
        "modules": results,
        "score": score,
        "risk": risk,
    }

    output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False))
    console.print(f"\n[green]✓[/green] JSON → [bold]{output_json}[/bold]")

    ReportGenerator().render(payload=payload, output_path=output_html)
    console.print(f"[green]✓[/green] Report → [bold]{output_html}[/bold]")
    console.print(f"\n[bold green]Done.[/bold green] Open [cyan]{output_html}[/cyan] in your browser.")


def _print_result(result: dict) -> None:
    s = result.get("score", 0)
    color = "red" if s >= 70 else "yellow" if s >= 40 else "green"
    findings = result.get("findings", [])
    suffix = f"  — {', '.join(findings[:2])}" if findings else ""
    console.print(f"  [{color}]{s}/100[/{color}]{suffix}")
