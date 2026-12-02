"""Compare source attribution on offline logs with optional held-out labels."""

from ..telemetry.events import Event
from .engine import run


def score_attributions(attributions: list[dict], truth: dict[str, str | None]) -> dict:
    found = {row["anchor_record_id"]: row["source"] for row in attributions}
    discovered = found.keys() & truth.keys()
    missed = truth.keys() - found.keys()
    source_labels = {anchor_id for anchor_id, source in truth.items() if source is not None}
    answered = {anchor_id for anchor_id in discovered if found[anchor_id] is not None}
    abstained = discovered - answered
    correct = sum(found[anchor_id] == truth[anchor_id] for anchor_id in answered)
    return {
        "cases": len(truth),
        "answered": len(answered),
        "correct": correct,
        "wrong": len(answered) - correct,
        "abstained": len(abstained),
        "missed_candidates": len(missed),
        "source_labels": len(source_labels),
        "missed_candidates_with_source": len(missed & source_labels),
        "abstained_with_source": len(abstained & source_labels),
        "answered_with_null_label": len(answered - source_labels),
        "unlabeled_candidates": len(found.keys() - truth.keys()),
        "source_precision": correct / len(answered) if answered else None,
        "source_recall": correct / len(source_labels) if source_labels else None,
        "note": "Fixture source attribution only. A null label expects an unresolved source.",
    }


def compare(events: list[Event], *, budget: int, max_rows: int,
            truth: dict[str, str | None] | None = None) -> dict:
    runs = {}
    for strategy in ("nearest", "fixed", "active"):
        result = run(events, strategy=strategy, budget=budget, max_rows=max_rows)
        summary = dict(result["metrics"])
        summary["attributions"] = [
            {
                "anchor_record_id": finding["anchor_record_id"],
                "status": finding["attribution_status"],
                "source": finding["attributed_source"] or finding["heuristic_source"],
                "queries_used": finding["budget"]["queries_used"],
                "reason": finding.get("reason"),
            }
            for finding in result["findings"]
        ]
        if truth is not None:
            summary["synthetic_attribution_check"] = score_attributions(summary["attributions"], truth)
        runs[strategy] = summary
    return {"schema_version": "tracespec-comparison/0.1", "budget_per_candidate": budget, "runs": runs}
