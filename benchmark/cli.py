"""Command-line interface for the benchmark."""
from __future__ import annotations

from pathlib import Path

import typer

from . import __version__
from .runner import run_benchmark

app = typer.Typer(help="ai-code-security-benchmark CLI")


@app.command()
def run(
    dataset: Path = typer.Option(Path("benchmark/dataset"), "--dataset", "-d", help="Dataset directory"),
    ground_truth: Path = typer.Option(Path("benchmark/ground_truth.json"), "--ground-truth", "-g", help="Ground truth JSON"),
    detectors: str = typer.Option("rule_engine,bandit", "--detectors", help="Comma-separated detectors"),
    output: Path = typer.Option(Path("reports/benchmark_results.json"), "--output", "-o", help="JSON report path"),
    report: Path = typer.Option(Path("reports/benchmark_report.md"), "--markdown", "-m", help="Markdown report path"),
) -> None:
    """Run the selected detectors over the dataset and write reports."""
    names = [d.strip() for d in detectors.split(",") if d.strip()]
    metrics = run_benchmark(dataset, ground_truth, names, output, report)
    for det, m in metrics.items():
        if m.tp == 0 and m.fn == 0 and m.fp == 0 and m.runtime_seconds == 0:
            typer.echo(f"[{det}] skipped")
            continue
        typer.echo(
            f"[{det}] recall={m.recall:.2%} precision={m.precision:.2%} "
            f"f1={m.f1:.2f} fpr={m.fpr:.2%} coverage={m.coverage:.2%} runtime={m.runtime_seconds:.2f}s"
        )
    typer.echo(f"JSON report: {output.resolve()}")
    typer.echo(f"Markdown report: {report.resolve()}")


@app.command()
def version() -> None:
    """Print the benchmark version."""
    typer.echo(f"ai-code-security-benchmark {__version__}")


if __name__ == "__main__":
    app()
