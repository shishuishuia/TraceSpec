"""Investigate candidate provenance separately from malicious intent."""

from collections import Counter
from time import perf_counter

from ..evidence import EvidenceLedger
from ..evidence.provenance import CaseEvidence, FieldRef
from ..telemetry.events import Event, timestamp
from ..telemetry.signals import discover
from .planning import Planner, RulePlanner
from .store import Budget, BudgetExhausted, EventStore


def investigate(store: EventStore, ledger: EvidenceLedger, group: dict, case_id: str,
                strategy: str, budget_limit: int, max_rows: int, planner: Planner) -> dict:
    anchor: Event = group["anchor"]
    records: list[Event] = group["records"]
    budget = Budget(budget_limit, max_rows)
    case = CaseEvidence(case_id, anchor)
    result = {
        "id": case_id, "host": anchor.host, "boot_id": anchor.ident("boot_id"),
        "anchor_record_id": anchor.record_id,
        "candidate_record_ids": [row.record_id for row in records],
        "signals": [{"record_id": row.record_id, "rule": signal.rule,
                     "description": signal.description,
                     "candidate_technique": signal.technique, "candidate_tactic": signal.tactic}
                    for row, signal in group["signals"]],
        "behavior_assessment": "suspicious_requires_context",
        "explanations": [
            {"id": "attack", "status": "unresolved",
             "description": "A remote operator used this behavior as part of an attack.",
             "needed_evidence": ["session identity", "related execution behavior", "authorization context"]},
            {"id": "business", "status": "unresolved",
             "description": "An authorized deployment, administration or backup job produced this behavior.",
             "needed_evidence": ["session identity", "job metadata", "authorization context"]},
            {"id": "other", "status": "unresolved",
             "description": "Other origins or insufficient telemetry remain possible."},
        ],
        "source_hypotheses": [], "attribution_status": "unresolved",
        "attributed_source": None, "heuristic_source": None,
        "support_record_ids": [], "claim_ids": [], "activity_record_ids": [],
        "unverified_activity": [],
        "context_record_ids": [], "notes": [],
    }

    def finish(reason: str | None = None) -> dict:
        if reason:
            result["reason"] = reason
        result["budget"] = budget.public()
        return result

    def query(tool: str, *, before: FieldRef | None = None, process_key: FieldRef | None = None,
              session: FieldRef | None = None):
        refs = {"host": case.reference(anchor, "host"), "boot_id": case.reference(anchor, "boot_id")}
        refs.update({name: ref for name, ref in
                     (("before", before), ("process_key", process_key), ("session", session)) if ref is not None})
        return store.query(tool, host=anchor.host, boot_id=anchor.ident("boot_id"),
                           before=timestamp(before.value) if before else None,
                           process_key=process_key.value if process_key else None,
                           session=session.value if session else None,
                           budget=budget, case=case, argument_refs=refs)

    def fields(event: Event, query_id: str | None, *extra: str) -> list[FieldRef]:
        keys = ["id", "kind", "host", "boot_id", "at", *extra]
        if event.ident("account"):
            keys.append("account")
        return [case.reference(event, field, query_id) for field in keys]

    if not anchor.ident("boot_id"):
        return finish("missing_boot_scope")
    try:
        anchor_time = case.reference(anchor, "at")
        recent = query("recent_logins", before=anchor_time)
        result["context_record_ids"] = [row.record_id for row in recent.rows]
        candidates = [row for row in recent.rows
                      if row.ident("outcome") == "success" and row.ident("source")]
        sources = sorted({row.ident("source") for row in candidates})
        result["source_hypotheses"] = [
            {"source": source, "status": "candidate",
             "expected_discriminator": "local session of the anchor or its process instance"}
            for source in sources
        ]
        if recent.truncated:
            result["notes"].append("candidate_login_window_truncated")
        if strategy == "nearest":
            if recent.truncated:
                return finish("truncated_candidate_window")
            if candidates:
                latest = max(row.time for row in candidates)
                tied = [row for row in candidates if row.time == latest]
                if len(tied) == 1:
                    result["heuristic_source"] = tied[0].ident("source")
                    result["attribution_status"] = "heuristic"
                    return finish("temporal_proximity_only")
            return finish("no_unique_recent_login")

        route = planner.identity_route(anchor)
        if route not in {("login_session",), ("process_instance", "login_session")}:
            return finish("planner_proposed_unsupported_route")
        process = anchor if anchor.kind == "process" else None
        process_query_id = None
        explicit_session = anchor.ident("session")
        session = explicit_session
        process_key = case.reference(anchor, "process_key") if anchor.ident("process_key") else None
        process_problem = None
        if route[0] == "process_instance":
            if process_key:
                response = query("process_instance", before=anchor_time, process_key=process_key)
                if response.truncated:
                    process_problem = "truncated_process_lookup"
                elif len(response.rows) != 1:
                    process_problem = "process_not_found" if not response.rows else "ambiguous_process_instance"
                else:
                    process = response.rows[0]
                    process_query_id = response.query_id
            else:
                process_problem = "missing_process_instance_key"
            if process_problem:
                if not explicit_session:
                    return finish(process_problem)
                result["notes"].append(process_problem)
            else:
                process_session = process.ident("session")
                if explicit_session and process_session and process_session != explicit_session:
                    return finish("conflicting_process_session")
                if not explicit_session:
                    session = process_session
        if not session:
            return finish("missing_session")
        # Sibling candidates may belong to different instances of a reused process key.
        identity_records = [anchor] if explicit_session else records
        if any(row.ident("session") and row.ident("session") != session for row in identity_records):
            return finish("conflicting_group_sessions")
        identity_event = anchor if explicit_session else process
        identity_query_id = None if explicit_session else process_query_id
        session_ref = case.reference(identity_event, "session", identity_query_id)
        login_result = query("login_session", before=case.reference(identity_event, "at", identity_query_id),
                             session=session_ref)
        if login_result.truncated:
            return finish("truncated_session_lookup")
        matches = [row for row in login_result.rows if row.ident("outcome") == "success"]
        if len(matches) != 1:
            return finish("successful_session_not_found" if not matches else "ambiguous_login_session")
        login = matches[0]
        if not login.ident("source") or not login.ident("account"):
            return finish("incomplete_login_identity")
        if any(row.ident("account") and row.ident("account") != login.ident("account")
               for row in [*identity_records, *([process] if process else [])]):
            return finish("conflicting_accounts")

        activity = [anchor] if explicit_session else list(records)
        activity_query_id = None
        if process_key and not process_problem:
            # Enrichment is an explicit paid query, including all rows returned.
            try:
                response = query("process_activity", process_key=process_key)
                if response.truncated:
                    if not explicit_session:
                        return finish("truncated_activity_verification")
                    result["notes"].append("activity_truncated_not_aggregated")
                elif sum(row.kind == "process" for row in response.rows) > 1:
                    if not explicit_session:
                        return finish("ambiguous_process_instance")
                    result["notes"].append("ambiguous_process_instance")
                else:
                    activity_query_id = response.query_id
                    observed_process = next((row for row in response.rows if row.kind == "process"), None)
                    if observed_process:
                        if observed_process.ident("account") and observed_process.ident("account") != login.ident("account"):
                            return finish("conflicting_accounts")
                        if observed_process.ident("session") and observed_process.ident("session") != session:
                            return finish("conflicting_process_session")
                        if observed_process.ident("session") == session and observed_process.time < login.time:
                            return finish("process_precedes_its_login")
                        if observed_process.time > anchor.time:
                            return finish("process_creation_after_anchor")
                        if explicit_session:
                            if any(row.ident("session") and row.ident("session") != session for row in records):
                                return finish("conflicting_group_sessions")
                            if any(row.ident("account") and row.ident("account") != login.ident("account")
                                   for row in records):
                                return finish("conflicting_accounts")
                        process = observed_process
                        process_query_id = response.query_id
                        ends = [row.time for row in response.rows if row.kind == "process_end"]
                        end = min(ends) if ends else None
                        if end is not None and any(row.time > end for row in records):
                            return finish("anchor_after_process_end")
                        activity = [row for row in response.rows if row.kind != "process_end"
                                    and row.time >= max(process.time, login.time)
                                    and (end is None or row.time <= end)
                                    and (not row.ident("session") or row.ident("session") == session)
                                    and (not row.ident("account") or row.ident("account") == login.ident("account"))]
                    else:
                        # Without a creation record, explicit sessions can still ground individual events.
                        activity = [row for row in response.rows if row.ident("session") == session
                                    and row.time >= login.time
                                    and (not row.ident("account") or row.ident("account") == login.ident("account"))]
                        result["notes"].append("no_creation_record_process_relations_not_verified")
            except BudgetExhausted:
                if not explicit_session:
                    return finish("process_activity_verification_budget_exhausted")
                result["notes"].append("activity_enrichment_budget_exhausted")

        source = login.ident("source")
        root_fields = fields(login, login_result.query_id, "session", "outcome", "source")
        if not explicit_session:
            root_fields.extend(fields(identity_event, identity_query_id, "process_key", "session"))
        root_fields.extend(fields(anchor, None, "session" if explicit_session else "process_key"))
        evidence = list(dict.fromkeys(ref.record_id for ref in root_fields))
        relation = ledger.add(
            "logged_source_of_anchor", {"anchor": anchor.record_id, "source": source,
                                        "host": anchor.host, "boot_id": anchor.ident("boot_id"),
                                        "session": session}, [evidence],
            proof={"validator": "scoped_identity_v1", "same_host_boot": True,
                   "same_session": True, "login_precedes_anchor": True,
                   "account_consistent": True, "malicious_intent": "not_established"},
            case=case, field_bundles=[root_fields],
            verification_queries=[activity_query_id] if activity_query_id and not explicit_session else [],
        )
        result["claim_ids"].append(relation.claim_id)
        result["support_record_ids"] = evidence
        result["attribution_status"] = "supported_relation"
        result["attributed_source"] = source
        result["session"] = session
        if source not in sources:
            result["notes"].append("verified_source_outside_recent_candidate_window")
        for hypothesis in result["source_hypotheses"]:
            hypothesis["status"] = "supported_relation" if hypothesis["source"] == source else "refuted_for_anchor"

        later_result = None
        later_problem = None
        later = [row for row in activity if row.record_id != anchor.record_id and row.time > identity_event.time]
        if later:
            latest = max(later, key=lambda row: row.time)
            try:
                later_result = query("login_session", before=case.reference(latest, "at", activity_query_id),
                                     session=session_ref)
                if later_result.truncated:
                    later_problem = "truncated_session_lookup"
            except BudgetExhausted:
                later_problem = "session_verification_budget_exhausted"
        for row in activity:
            if row.record_id == anchor.record_id:
                result["activity_record_ids"].append(row.record_id)
                continue
            verification = login_result
            if row.time > identity_event.time:
                problem = later_problem
                if later_result is not None and problem is None:
                    matches = [event.record_id for event in later_result.rows
                               if event.time <= row.time and event.ident("outcome") == "success"]
                    if matches != [login.record_id]:
                        problem = "ambiguous_or_changed_login_session"
                if problem:
                    result["unverified_activity"].append({"record_id": row.record_id, "reason": problem})
                    continue
                verification = later_result
            row_fields = fields(login, verification.query_id, "session", "outcome")
            if row.ident("session") == session:
                row_fields.extend(fields(row, activity_query_id, "session"))
                predicate = "same_authenticated_session"
            elif process and row.ident("process_key") == process.ident("process_key") and process.ident("session") == session:
                row_fields.extend(fields(process, process_query_id, "process_key", "session"))
                row_fields.extend(fields(row, activity_query_id, "process_key"))
                predicate = "same_scoped_process_session"
            else:
                continue
            bundle = list(dict.fromkeys(ref.record_id for ref in row_fields))
            claim = ledger.add(predicate, {"anchor": anchor.record_id, "event": row.record_id,
                                          "host": anchor.host, "boot_id": anchor.ident("boot_id"),
                                          "session": session}, [bundle],
                               dependencies=[relation.claim_id], proof={"validator": "scoped_identity_v1"},
                               case=case, field_bundles=[row_fields])
            result["claim_ids"].append(claim.claim_id)
            result["activity_record_ids"].append(row.record_id)
        if not result["activity_record_ids"]:
            result["activity_record_ids"] = [anchor.record_id]
        return finish()
    except BudgetExhausted:
        return finish("query_budget_exhausted")


def run(events: list[Event], *, strategy: str = "active", budget: int = 4,
        max_rows: int = 100, invalidate_ids: list[str] | None = None) -> dict:
    started = perf_counter()
    planner = RulePlanner(strategy)
    ledger = EvidenceLedger((row.record_id for row in events), require_field_evidence=True)
    store = EventStore(events)
    try:
        groups = discover(events)
        investigations = [investigate(store, ledger, group, f"A{i:04d}", strategy,
                                      budget, max_rows, planner)
                          for i, group in enumerate(groups, 1)]
        for record_id in invalidate_ids or []:
            ledger.invalidate(record_id)
        timelines = []
        for finding in investigations:
            claims = [ledger.claims[claim_id] for claim_id in finding["claim_ids"]]
            if claims and claims[0].status == "withdrawn":
                finding["attribution_status"] = "withdrawn"
                finding["attributed_source"] = None
                finding["reason"] = "support_invalidated"
                finding["support_record_ids"] = []
                finding["activity_record_ids"] = []
                for hypothesis in finding["source_hypotheses"]:
                    hypothesis["status"] = "unresolved"
            if finding["attribution_status"] != "supported_relation":
                continue
            valid_ids = {finding["anchor_record_id"]}
            valid_claims = []
            for claim in claims:
                if claim.status != "supported_relation":
                    continue
                valid_claims.append(claim.claim_id)
                if claim.subjects.get("event"):
                    valid_ids.add(claim.subjects["event"])
            finding["activity_record_ids"] = sorted(valid_ids)
            timelines.append({
                "action_id": finding["id"], "logged_source": finding["attributed_source"],
                "host": finding["host"], "session": finding["session"],
                "relation_semantics": "shared scoped identity; chronology does not establish causation",
                "claim_ids": valid_claims,
                "events": [store.events[record_id].public() for record_id in sorted(
                    valid_ids, key=lambda key: (store.events[key].time, key))],
            })
        query_stats = [finding["budget"] for finding in investigations]
        review_ids = sorted({record_id for finding in investigations
                             for record_id in finding["candidate_record_ids"]
                             if record_id not in ledger.invalid_records})
        return {
            "schema_version": "tracespec-investigation/0.1", "strategy": strategy,
            "engine": "deterministic_rules", "llm_calls": 0,
            "limitations": [
                "Synthetic-schema scaffold; not the official competition submission format.",
                "Signals and ATT&CK labels are review hypotheses, not confirmed malicious intent.",
                "Active is a field-aware rule route, not learned information-gain optimization.",
                "Logged source is telemetry attribution, not a verified compromised source host.",
                "No learned ProbGuard model is loaded.",
            ],
            "input": {"records": len(events), "kinds": dict(Counter(row.kind for row in events)),
                      "generated_ids": sum(row.generated_id for row in events),
                      "preprocessing": "full input scan, normalization and SQLite index; separate from query budget"},
            "findings": investigations, "evidence": ledger.public(),
            "identity_timelines": timelines,
            "submission_preview": {"official_format": False,
                                   "review_record_ids": review_ids,
                                   "confirmed_attack_record_ids": [],
                                   "confirmed_attack_steps": []},
            "metrics": {"candidate_actions": len(groups),
                        "supported_attributions": sum(f["attribution_status"] == "supported_relation" for f in investigations),
                        "queries_used": sum(item["queries_used"] for item in query_stats),
                        "returned_rows": sum(item["returned_rows"] for item in query_stats),
                        "elapsed_seconds": round(perf_counter() - started, 6)},
        }
    finally:
        store.close()
