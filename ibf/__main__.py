import argparse
import asyncio
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from ibf.pipeline import run_pipeline

console = Console()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ibf",
        description="Email phishing risk analyzer — headers, URLs, domain reputation, SPF/DKIM/DMARC.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python -m ibf --file suspicious.eml
  python -m ibf --file suspicious.eml --output report.html --json result.json
  python -m ibf --file suspicious.eml --vt-key YOUR_VT_KEY

env vars (~/.zshrc):
  IBF_VT_KEY    VirusTotal API key (free, 4 req/min)
                https://www.virustotal.com/gui/join-us
        """,
    )
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("inbox_report.html"))
    parser.add_argument("--json", type=Path, default=Path("inbox_result.json"))
    parser.add_argument("--vt-key", type=str, default=None, dest="vt_key")
    return parser.parse_args()


def main():
    console.print(Panel.fit(
        "[bold red]InboxForensics[/bold red]\n"
        "[dim]headers · urls · spf/dkim/dmarc · virustotal · content[/dim]",
        border_style="red",
    ))

    args = parse_args()

    if not args.file.exists():
        console.print(f"[red]✗ File not found: {args.file}[/red]")
        sys.exit(1)

    asyncio.run(run_pipeline(
        eml_path=args.file,
        output_html=args.output,
        output_json=args.json,
        vt_key=args.vt_key,
    ))


if __name__ == "__main__":
    main()
