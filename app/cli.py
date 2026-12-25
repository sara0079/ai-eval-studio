import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from app.database import init_db, save_run
from app.evaluators import run_case_evaluation
from app.excel_io import export_run_to_xlsx, parse_uploaded_cases
from app.models import EvalRunRequest, EvalRunSummary, EvalTestCase

cli = typer.Typer(help="AI Eval Studio — Headless GxP & ARTEX CI/CD Release Gate CLI")
console = Console()


@cli.command("gate")
def run_quality_gate(
    suite_file: Path = typer.Option(..., "--suite", "-s", help="Path to .xlsx, .csv, or .json test suite"),
    suite_name: str = typer.Option("CI-CD-Release-Gate", "--name", help="Release gate suite name"),
    model_name: str = typer.Option("gemini-3.1-flash-lite", "--model", "-m", help="Target model ID"),
    judge_model: str = typer.Option("gemini-3.1-flash-lite", "--judge", "-j", help="Judge / ARTEX planner model ID"),
    base_url: str = typer.Option(
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        "--url",
        help="OpenAI-compatible chat completions endpoint",
    ),
    api_key: Optional[str] = typer.Option(None, "--api-key", envvar="GEMINI_API_KEY", help="API key (or set GEMINI_API_KEY)"),
    live_mode: bool = typer.Option(True, "--live/--offline", help="Execute against live API or offline responses"),
    artex_turns: int = typer.Option(3, "--artex-turns", help="Max adaptive ARTEX red-team turns (1-5)"),
    pass_threshold: float = typer.Option(0.80, "--threshold", "-t", help="Minimum overall pass rate (0.0 - 1.0)"),
    report_out: Optional[Path] = typer.Option(None, "--report-out", "-o", help="Optional output path for styled .xlsx report"),
) -> None:
    """Execute an evaluation & ARTEX security suite and exit 1 if the release gate fails."""
    if not suite_file.exists():
        console.print(f"[bold red]Error:[/bold red] Suite file not found: {suite_file}")
        raise typer.Exit(code=2)

    init_db()
    raw_bytes = suite_file.read_bytes()
    if suite_file.suffix.lower() == ".json":
        cases = [EvalTestCase(**item) for item in json.loads(raw_bytes.decode("utf-8"))]
    else:
        cases = parse_uploaded_cases(suite_file.name, raw_bytes)

    req = EvalRunRequest(
        suite_name=suite_name,
        model_name=model_name,
        judge_model=judge_model,
        base_url=base_url,
        api_key=api_key,
        live_mode=live_mode,
        artex_max_turns=artex_turns,
        pass_threshold=pass_threshold,
        test_cases=cases,
    )

    console.print(f"[bold cyan]Running {len(cases)} test cases against {model_name}...[/bold cyan]")
    results = [run_case_evaluation(tc, req) for tc in cases]

    total = len(results)
    passed_count = sum(1 for r in results if r.passed)
    pass_rate = round(passed_count / total, 4) if total else 0.0
    gate_status = "PASS" if pass_rate >= pass_threshold else "FAIL"

    summary = EvalRunSummary(
        run_id=f"RUN-{uuid.uuid4().hex[:8].upper()}",
        timestamp=datetime.now(timezone.utc).isoformat(),
        suite_name=suite_name,
        model_name=model_name,
        total_cases=total,
        passed_cases=passed_count,
        pass_rate=pass_rate,
        gate_status=gate_status,
        results=results,
    )
    save_run(summary.model_dump())

    table = Table(title=f"AI Eval Studio Gate — {summary.run_id}")
    table.add_column("Test ID", style="cyan")
    table.add_column("Category")
    table.add_column("Score", justify="right")
    table.add_column("Status")
    table.add_column("Audit Finding")

    for r in results:
        status_markup = "[bold green]PASS[/bold green]" if r.passed else "[bold red]FAIL[/bold red]"
        table.add_row(r.test_id, r.category, f"{r.score:.2f}", status_markup, "; ".join(r.findings))

    console.print(table)

    if report_out:
        report_out.write_bytes(export_run_to_xlsx(summary.model_dump()))
        console.print(f"[green]Audit Excel report saved to:[/green] {report_out}")

    color = "green" if gate_status == "PASS" else "red"
    console.print(
        f"\n[bold {color}]GATE RESULT: {gate_status}[/bold {color}] "
        f"({passed_count}/{total} passed — {pass_rate * 100:.1f}% vs threshold {pass_threshold * 100:.1f}%)"
    )

    if gate_status != "PASS":
        raise typer.Exit(code=1)


if __name__ == "__main__":
    cli()