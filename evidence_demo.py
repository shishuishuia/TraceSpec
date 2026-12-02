"""Attribute a flagged file write to a logged source using offline audit events."""

import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


WINDOW = timedelta(minutes=10)


def identifier(event, key):
    value = event.get(key)
    if not isinstance(value, str) or value.strip().casefold() in {"", "-", "unknown", "n/a", "null"}:
        return None
    return value


def load_index(path):
    groups = defaultdict(list)
    cases = []
    seen = set()
    with path.open(encoding="utf-8-sig") as lines:
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("expected an event object")
                event_id = event.get("id")
                if type(event_id) not in (int, str) or (
                    isinstance(event_id, str) and not event_id.strip()
                ):
                    raise ValueError("expected a nonempty record id")
                if event_id in seen:
                    raise ValueError(f"duplicate record id {event_id!r}")
                if not identifier(event, "kind") or not identifier(event, "host"):
                    raise ValueError("expected kind and host")
                stamp = identifier(event, "at")
                if not stamp or "T" not in stamp or not stamp.endswith("Z"):
                    raise ValueError("expected an ISO 8601 UTC timestamp ending in Z")
                event["_time"] = datetime.fromisoformat(stamp[:-1] + "+00:00")
            except ValueError as error:
                raise ValueError(f"line {number}: {error}") from error
            seen.add(event_id)
            groups[event["host"], event["kind"]].append(event)
            if event["kind"] == "file_write" and event.get("review") is True:
                cases.append(event)
    return groups, cases


def investigate(groups, case, strategy, budget):
    host = case["host"]
    logins = groups[host, "login"]
    recent = [
        login for login in logins if case["_time"] - WINDOW <= login["_time"] <= case["_time"]
    ]
    result = {
        "case_id": case["id"],
        "state": "unresolved",
        "attributed_source": None,
        "strategy": strategy,
        "basis": "no_attribution",
        "candidate_sources": sorted({row["source"] for row in recent if identifier(row, "source")}),
        "queries_used": 0,
        "record_ids": [],
        "partial_record_ids": [case["id"]],
    }

    def unresolved(reason):
        result["reason"] = reason
        return result

    def attribute(login, ids, basis, state="supported"):
        result.update(
            state=state, attributed_source=login["source"], basis=basis,
            record_ids=ids, partial_record_ids=[],
        )
        return result

    if budget == 0:
        return unresolved("budget_exhausted")
    if strategy == "nearest":
        result["queries_used"] = 1
        if not recent:
            return unresolved("no_recent_login")
        nearest_time = max(row["_time"] for row in recent)
        nearest = [row for row in recent if row["_time"] == nearest_time]
        if len(nearest) != 1 or not identifier(nearest[0], "source"):
            return unresolved("nearest_login_ambiguous_or_incomplete")
        return attribute(
            nearest[0], [nearest[0]["id"], case["id"]], "temporal_proximity_only", "heuristic"
        )

    anchor = case
    basis = "same_host_file_session"
    session = identifier(case, "session")
    if not session:
        process_key = identifier(case, "process_key")
        if not process_key:
            return unresolved("missing_process_key")
        result["queries_used"] = 1
        processes = [
            row for row in groups[host, "process"]
            if row["_time"] <= case["_time"] and identifier(row, "process_key") == process_key
        ]
        if len(processes) != 1:
            return unresolved("process_not_found" if not processes else "ambiguous_process")
        anchor = processes[0]
        basis = "same_host_process_and_session"
        result["partial_record_ids"].insert(0, anchor["id"])
        session = identifier(anchor, "session")
        if not session:
            return unresolved("missing_process_session")
        if budget < 2:
            return unresolved("budget_exhausted")
    result["queries_used"] += 1
    matches = [
        row for row in logins
        if row["_time"] <= anchor["_time"] and identifier(row, "session") == session
    ]
    if len(matches) != 1:
        return unresolved("session_not_found" if not matches else "ambiguous_session")
    login = matches[0]
    if not identifier(login, "source") or not identifier(login, "account"):
        return unresolved("incomplete_login")
    return attribute(login, [login["id"], *result["partial_record_ids"]], basis)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            "Each case starts with the same pre-indexed list of candidate sources from logins "
            "on the destination host in the preceding 10 minutes. The budget measures "
            "additional record lookups per case. Active looks up the local login session "
            "from the write when available, otherwise from a matching local process. "
            "The session can predate the candidate window. Nearest "
            "retrieves only the closest login in the window and reports a temporal guess. "
            "Attributed source means the origin recorded by the login, not malicious intent."
        ),
    )
    parser.add_argument("file", type=Path, help="UTF-8 JSONL audit events")
    parser.add_argument("--strategy", choices=("active", "nearest"), default="active")
    parser.add_argument("--budget", type=int, default=2, help="record lookups per case (default 2)")
    args = parser.parse_args()
    if args.budget < 0:
        parser.error("--budget must be nonnegative")
    try:
        groups, cases = load_index(args.file)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps([investigate(groups, case, args.strategy, args.budget) for case in cases],
                     indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
