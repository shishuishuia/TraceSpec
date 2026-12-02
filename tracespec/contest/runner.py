"""DataCon container entry point. Inference reads only indexed scenario logs."""

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
from json import JSONDecodeError
import os
from pathlib import Path
import re
import sqlite3
import sys
from time import perf_counter
from types import ModuleType

from ..telemetry.signals import signals
from ..agent import AgentRuntime
from ..agent.client import AgentError
from .detectors.pipeline import detect_records
from .ranking import (
    TOP_LIMIT,
    ActionObservation,
    action_observation,
    diverse_top_three,
    duplicate_actions,
    ranked_ids,
)
from .records import normalize_record


TACTIC_ID = re.compile(r"TA[0-9]{4}")
TACTICS = {"execution": "TA0002", "persistence": "TA0003", "credential-access": "TA0006"}
IndexedRecord = tuple[str, str, int, dict]


class ScenarioInputError(ValueError):
    """An input failure with a message safe to emit in platform diagnostics."""


@dataclass(slots=True)
class IngestStats:
    indexed: int = 0
    skipped: int = 0


def starter_reader() -> ModuleType:
    """Use the original reader in the image or in the local organizer directory."""
    try:
        return import_module("submission_agent.runner")
    except ModuleNotFoundError as error:
        if error.name not in {"submission_agent", "submission_agent.runner"}:
            raise
    path = (Path(__file__).resolve().parents[2] / "material" / "\u53c2\u8d5b\u8005\u521d\u59cbDocker"
            / "submission_agent" / "runner.py")
    spec = spec_from_file_location("_datacon_starter_reader", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load DataCon indexed reader from {path}")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def indexed_records(reader: ModuleType, index_path: Path, data_dir: Path,
                    seen_ids: set[str], *, selected_ids: set[str] | None = None,
                    stats: IngestStats | None = None) -> Iterator[IndexedRecord]:
    locations = defaultdict(list)
    try:
        for physical_id, entry in reader._iter_index(index_path):
            if selected_ids is not None and physical_id not in selected_ids:
                continue
            if stats is not None:
                stats.indexed += 1
            relative = entry.get("filepath")
            ordinal = entry.get("linenumber")
            if not physical_id.strip():
                raise ScenarioInputError("stage=index error=blank_physical_id")
            if not isinstance(relative, str) or not relative.strip():
                raise ScenarioInputError("stage=index error=invalid_path")
            if type(ordinal) is not int or ordinal < 1:
                raise ScenarioInputError("stage=index error=invalid_ordinal")
            locations[relative].append((physical_id, ordinal))
    except ScenarioInputError:
        raise
    except (OSError, ValueError) as error:
        raise ScenarioInputError(f"stage=index error={type(error).__name__}") from error

    for relative, entries in locations.items():
        try:
            path = reader._resolve_data_path({"filepath": relative}, data_dir)
        except (OSError, ValueError) as error:
            raise ScenarioInputError(f"stage=source_path error={type(error).__name__}") from error
        # The organizer parser caches one original file at a time.
        cache = {}
        malformed = 0
        for physical_id, ordinal in entries:
            try:
                raw = reader._record_at(path, ordinal, cache)
            except JSONDecodeError:
                # The line is still present at its original ordinal.
                malformed += 1
                if stats is not None:
                    stats.skipped += 1
                continue
            except (OSError, UnicodeError) as error:
                raise ScenarioInputError(f"stage=source_read error={type(error).__name__}") from error
            except ValueError as error:
                raise ScenarioInputError(f"stage=source_lookup error={type(error).__name__}") from error
            if not isinstance(raw, dict):
                raw = {"raw_value": raw}
            seen_ids.add(physical_id)
            yield physical_id, relative, ordinal, raw
        if malformed == len(entries):
            raise ScenarioInputError("stage=source_read error=no_decodable_indexed_rows")


def _predict_rules(records: Iterable[IndexedRecord], seen_ids: set[str], *,
            evidence_records: Callable[[set[str]], Iterable[IndexedRecord]] | None = None) -> dict:
    tactic_hints: dict[str, set[str]] = {}
    observations: dict[str, ActionObservation] = {}

    def collect_hints(row: IndexedRecord, allowed: set[str]) -> bool:
        event = normalize_record(*row)
        if event is None:
            return False
        tactics = {TACTICS[s.tactic] for s in signals(event) if TACTICS.get(s.tactic) in allowed}
        if tactics:
            tactic_hints[event.record_id] = tactics
        return bool(tactics)

    def collect_observation(row: IndexedRecord) -> None:
        rid, filepath, _, raw = row
        observation = action_observation(filepath, raw)
        if observation is not None:
            observations[rid] = observation

    def observed_records() -> Iterator[IndexedRecord]:
        allowed = set(TACTICS.values())
        for row in records:
            collect_hints(row, allowed)
            collect_observation(row)
            yield row

    rankings = detect_records(observed_records() if evidence_records is None else records)
    matching_ids = {physical_id for candidates in rankings.values() for _, physical_id in candidates}
    if matching_ids - seen_ids:
        raise ValueError("detector selected a record outside the scenario index")
    ranked_tactics = {key: ranked_ids(value) for key, value in rankings.items() if key}
    if any(not TACTIC_ID.fullmatch(tactic) for tactic in ranked_tactics):
        raise ValueError("detector returned an invalid tactic ID")

    if evidence_records is not None:
        missing_hints = set(TACTICS.values()) - rankings.keys()
        diversity_ids = {rid for candidates in ranked_tactics.values() if len(candidates) > TOP_LIMIT
                         for rid in candidates}
        # Revisit sparse rows once for hints and for any tactic competing for slots.
        needed = matching_ids if missing_hints else diversity_ids
        if needed:
            for row in evidence_records(needed):
                added_hint = bool(missing_hints) and collect_hints(row, missing_hints)
                if added_hint or row[0] in diversity_ids:
                    collect_observation(row)

    # A TraceSpec signal supplies a tactic hint only for a detector-selected record.
    # An existing structured tactic assignment takes priority.
    for physical_id in sorted(matching_ids):
        for tactic in tactic_hints.get(physical_id, ()):
            if tactic not in rankings:
                ranked_tactics.setdefault(tactic, []).append(physical_id)
    diversity_ids = {rid for candidates in ranked_tactics.values() if len(candidates) > TOP_LIMIT
                     for rid in candidates}
    groups = duplicate_actions({rid: observations[rid] for rid in diversity_ids if rid in observations})
    ta_physical_ids = {
        tactic: diverse_top_three(candidates, groups)
        for tactic, candidates in sorted(ranked_tactics.items())
        if candidates
    }
    return {"ta_physical_ids": ta_physical_ids, "physical_id_set": sorted(matching_ids)}


def predict(records: Iterable[IndexedRecord], seen_ids: set[str], *,
            evidence_records: Callable[[set[str]], Iterable[IndexedRecord]] | None = None,
            agent: AgentRuntime | None = None, scene_name: str = "scene",
            remaining_scenes: int = 1) -> dict:
    if agent is None or not agent.has_capacity(remaining_scenes):
        return _predict_rules(records, seen_ids, evidence_records=evidence_records)
    try:
        index = agent.new_index()
    except (OSError, RuntimeError, sqlite3.Error):
        print("[tracespec-agent] fallback reason=index_unavailable", file=sys.stderr)
        return _predict_rules(records, seen_ids, evidence_records=evidence_records)
    indexing_failed = False

    def observed():
        nonlocal indexing_failed
        for row in records:
            if not indexing_failed:
                try:
                    event = normalize_record(*row)
                    if event is not None:
                        index.add(event)
                except (OSError, ValueError, TypeError, OverflowError, sqlite3.Error):
                    indexing_failed = True
            yield row

    try:
        baseline = _predict_rules(observed(), seen_ids, evidence_records=evidence_records)
        if indexing_failed:
            print("[tracespec-agent] fallback reason=index_failed", file=sys.stderr)
            return baseline
        try:
            index.finalize(baseline["physical_id_set"])
            enriched = agent.review_scene(index, baseline, scene_name, remaining_scenes)
            if (set(enriched) != {"ta_physical_ids", "physical_id_set"}
                    or set(enriched["physical_id_set"]) - seen_ids
                    or not set(baseline["physical_id_set"]) <= set(enriched["physical_id_set"])):
                raise ValueError("invalid agent enrichment")
            return enriched
        except (AgentError, ValueError, TypeError, KeyError, OSError, RuntimeError, sqlite3.Error):
            print("[tracespec-agent] fallback reason=enrichment_failed", file=sys.stderr)
            return baseline
    finally:
        try:
            index.close()
        except (OSError, sqlite3.Error):
            print("[tracespec-agent] cleanup_failed", file=sys.stderr)


def run_contest(data_root: Path, answer_root: Path, *, agent: AgentRuntime | None = None) -> int:
    reader = starter_reader()
    data_root = data_root.resolve()
    answer_root = answer_root.resolve()
    if answer_root.is_relative_to(data_root) or data_root.is_relative_to(answer_root):
        raise ScenarioInputError("stage=setup error=overlapping_data_and_answer_paths")
    if agent is not None:
        agent.check_audit_path(data_root, answer_root)
    scenarios = reader._discover_scenarios(data_root)
    if not scenarios:
        raise ScenarioInputError("stage=setup error=no_indexed_scenarios")

    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").unlink(missing_ok=True)
    started = perf_counter()
    planned = len(scenarios)
    failures = 0
    written = 0
    print(f"[tracespec] run_start planned={planned}", file=sys.stderr)
    for position, (name, index_path, data_dir) in enumerate(scenarios, 1):
        scenario_started = perf_counter()
        print(f"[tracespec] scenario_start name={name!r} position={position}/{planned}", file=sys.stderr)
        target = (answer_root / name / "predict.json").resolve()
        if not target.is_relative_to(answer_root):
            raise ScenarioInputError("stage=setup error=scenario_output_escapes_answer_path")
        seen_ids: set[str] = set()
        stats = IngestStats()
        failure = ""

        def evidence_records(ids: set[str]) -> Iterator[IndexedRecord]:
            return indexed_records(reader, index_path, data_dir, seen_ids, selected_ids=ids)

        try:
            records = indexed_records(reader, index_path, data_dir, seen_ids, stats=stats)
            prediction = predict(records, seen_ids, evidence_records=evidence_records,
                                 agent=agent, scene_name=name, remaining_scenes=planned - position + 1)
            reader.validate_prediction(prediction)
        except (OSError, ValueError, TypeError, OverflowError) as error:
            failure = str(error) if isinstance(error, ScenarioInputError) else f"stage=predict error={type(error).__name__}"
            prediction = {"ta_physical_ids": {}, "physical_id_set": []}
        try:
            reader._write_prediction(target, prediction)
            written += 1
        except (OSError, UnicodeError) as error:
            failure = f"{failure} stage=output error={type(error).__name__}".strip()
        failures += bool(failure)
        selected = len(prediction["physical_id_set"])
        status = f"status=failed {failure}" if failure else "status=ok"
        print(f"[tracespec] scenario_end name={name!r} {status} indexed={stats.indexed} "
              f"parsed={len(seen_ids)} selected={selected} skipped={stats.skipped} "
              f"elapsed_s={perf_counter() - scenario_started:.3f}", file=sys.stderr)
    print(f"[tracespec] run_end planned={planned} completed={planned - failures} failed={failures} "
          f"answers_written={written} elapsed_s={perf_counter() - started:.3f}", file=sys.stderr, flush=True)
    reader._mark_done(answer_root)
    return 1 if failures else 0


def main() -> int:
    data = os.environ.get("DATA_PATH", "").strip()
    answer = os.environ.get("ANSWER_PATH", "").strip()
    if not data or not answer:
        print("DATA_PATH and ANSWER_PATH must be set", file=sys.stderr)
        return 1
    try:
        return run_contest(Path(data), Path(answer), agent=AgentRuntime.from_env())
    except ScenarioInputError as error:
        print(f"[tracespec] {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError) as error:
        print(f"[tracespec] stage=run error={type(error).__name__}", file=sys.stderr)
        return 1


