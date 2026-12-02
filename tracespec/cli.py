"""Run the offline scaffold without installing third-party packages."""

import argparse
import json
from pathlib import Path

from .investigation import run
from .investigation.comparison import compare as compare_strategies
from .telemetry.events import JsonlAdapter, load_events


def write_json(path: Path, value: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("analyze", "compare"):
        child = sub.add_parser(name)
        child.add_argument("--logs", type=Path, nargs="+", required=True)
        child.add_argument("--adapter", type=Path, help="JSON config for dotted field mappings")
        child.add_argument("--output", type=Path, required=True)
        budget_options = child.add_mutually_exclusive_group()
        budget_options.add_argument("--budget", type=int, default=4,
                                    help="queries per candidate, including initial login lookup")
        if name == "compare":
            budget_options.add_argument("--sweep-budgets", type=int, nargs="+",
                                        help="compare the same strategies at each supplied budget")
        child.add_argument("--max-rows", type=int, default=100)
        child.add_argument("--exclude-id", action="append", default=[], help="mask a record before investigation")
    analyze = sub.choices["analyze"]
    analyze.add_argument("--strategy", choices=("active", "fixed", "nearest"), default="active")
    analyze.add_argument("--invalidate-id", action="append", default=[], help="invalidate evidence after investigation")
    compare = sub.choices["compare"]
    compare.add_argument("--truth", type=Path, help="optional synthetic attribution labels, never passed to the detector")
    args = parser.parse_args()
    sweep_budgets = getattr(args, "sweep_budgets", None)
    if any(budget < 0 for budget in sweep_budgets or [args.budget]) or args.max_rows < 1:
        parser.error("budget must be nonnegative and max-rows must be positive")
    try:
        config = json.loads(args.adapter.read_text(encoding="utf-8")) if args.adapter else None
        events = load_events(args.logs, JsonlAdapter(config))
        ids = {event.record_id for event in events}
        unknown = set(args.exclude_id) - ids
        if unknown:
            raise ValueError(f"unknown exclusion ids: {sorted(unknown)}")
        events = [event for event in events if event.record_id not in args.exclude_id]
        if args.command == "analyze":
            report = run(events, strategy=args.strategy, budget=args.budget,
                         max_rows=args.max_rows, invalidate_ids=args.invalidate_id)
        else:
            truth = None
            if args.truth:
                labels = json.loads(args.truth.read_text(encoding="utf-8"))
                truth = labels.get("attributions") if isinstance(labels, dict) else None
                if not isinstance(truth, dict) or any(
                    source is not None and (not isinstance(source, str) or not source.strip())
                    for source in truth.values()
                ):
                    raise ValueError("truth must provide an attributions object with string or null sources")
            if sweep_budgets:
                report = {
                    "schema_version": "tracespec-budget-sweep/0.1",
                    "max_rows_per_query": args.max_rows,
                    "comparisons": [compare_strategies(events, budget=budget, max_rows=args.max_rows, truth=truth)
                                    for budget in dict.fromkeys(sweep_budgets)],
                }
            else:
                report = compare_strategies(events, budget=args.budget, max_rows=args.max_rows, truth=truth)
        # A generated report must not overwrite any input log or adapter/labels.
        input_paths = {path.resolve() for path in args.logs}
        input_paths.update(path.resolve() for path in (args.adapter, getattr(args, "truth", None)) if path)
        if args.output.resolve() in input_paths:
            raise ValueError("output must not overwrite an input file")
        write_json(args.output, report)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(str(error))
    print(f"Saved {args.output.resolve()}")
