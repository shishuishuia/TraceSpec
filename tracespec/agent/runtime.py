"""Iterative attack/business investigation, with shared run budgets and replay."""

import json
import os
from pathlib import Path
import sys

from ..evidence.ledger import EvidenceLedger
from ..evidence.provenance import CaseEvidence
from ..telemetry.events import KEYS
from .client import AgentError, JsonModelClient, ModelConfig, RunBudget, _number
from .index import SceneIndex
from .protocol import SYSTEM_PROMPT, validate_decision
from .verifier import verify_claim


def describe_event(event, case, query_id=None):
    fields = []
    for name in sorted(KEYS):
        try:
            ref = case.describe(case.reference(event, name, query_id))
            if isinstance(ref["value"], str) and len(ref["value"].encode("utf-8")) > 3000:
                continue  # Never present a truncated scalar as an exact observed field.
            fields.append({"field": name, "value": ref["value"], "origin": ref["origin"]})
        except ValueError:
            continue
    return {"record_id": event.record_id, "query_id": query_id,
            "fields": fields, "location": {"file": event.source_file, "line": event.source_line}}


class AgentRuntime:
    def __init__(self, client, *, max_cases=4, max_steps=3, max_queries=4, max_rows=24,
                 audit_root: Path | None = None):
        self.client = client
        self.max_cases, self.max_steps = max_cases, max_steps
        self.max_queries, self.max_rows = max_queries, max_rows
        self.audit_root = audit_root
        self.reports: list[dict] = []

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        enabled = env.get("TRACESPEC_LLM_ENABLED", "auto").casefold()
        if enabled in {"0", "false", "off"}:
            return None
        try:
            config = ModelConfig.from_env(env)
            budget = RunBudget(
                max_cost=_number(env, "TRACESPEC_LLM_MAX_COST_YUAN", 2.4, .01, 3),
                max_calls=_number(env, "TRACESPEC_LLM_MAX_CALLS", 64, 1, 200, integer=True),
                max_seconds=_number(env, "TRACESPEC_LLM_MAX_SECONDS", 600, 1, 1200))
            runtime = cls(JsonModelClient(config, budget),
                          max_cases=_number(env, "TRACESPEC_LLM_CASES_PER_SCENE", 4, 1, 12, integer=True),
                          max_steps=_number(env, "TRACESPEC_LLM_STEPS_PER_CASE", 3, 1, 6, integer=True))
            audit = env.get("TRACESPEC_LLM_AUDIT_PATH", "").strip()
            if audit:
                runtime.audit_root = Path(audit).resolve()
            return runtime
        except (AgentError, ValueError, TypeError):
            print("[tracespec-agent] disabled reason=model_configuration_missing_or_invalid", file=sys.stderr)
            return None

    def check_audit_path(self, data_root, answer_root):
        if self.audit_root is None:
            return
        audit = self.audit_root.resolve()
        for protected in (data_root.resolve(), answer_root.resolve()):
            if audit.is_relative_to(protected) or protected.is_relative_to(audit):
                self.audit_root = None
                print("[tracespec-agent] audit_disabled reason=overlapping_protected_path", file=sys.stderr)
                return

    def safe_report_budget(self):
        return self.client.budget.public() if hasattr(self.client, "budget") else {"replay_calls": self.client.calls}

    def allocate_cases(self, remaining_scenes):
        budget = getattr(self.client, "budget", None)
        if budget is None:
            return self.max_cases
        # Reserve approximate call slots for later scenarios rather than spend all on the first one.
        available = (budget.max_calls - budget.calls) // max(1, remaining_scenes)
        return min(self.max_cases, max(0, available // self.max_steps))

    def has_capacity(self, remaining_scenes=1):
        budget = getattr(self.client, "budget", None)
        return self.allocate_cases(remaining_scenes) > 0 and (budget is None or (
            budget.remaining_seconds() > 0 and budget.charged_cost < budget.max_cost))

    def investigate(self, anchor, index, ledger, case_id):
        case = CaseEvidence(case_id, anchor)
        observed = {anchor.record_id: anchor}
        snapshots = {(None, anchor.record_id): describe_event(anchor, case)}
        trace, decisions, rejections, accepted = [], [], [], []
        used_queries = set()
        status = "unresolved"
        for step in range(self.max_steps):
            visible = list(snapshots.values())
            payload = {"case_id": case_id, "anchor_record_id": anchor.record_id,
                       "observations": visible,
                       "query_trace": [{key: value for key, value in item.items() if key != "argument_sources"}
                                       for item in trace],
                       "remaining_queries": self.max_queries - len(trace),
                       "remaining_steps": self.max_steps - step,
                       "previous_decision": decisions[-1] if decisions else None,
                       "telemetry_coverage": "unknown"}
            payload["context_omitted"] = False
            while len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > 28_000 and len(visible) > 1:
                removable = next((i for i, item in enumerate(visible) if item["query_id"] is not None), None)
                if removable is None:
                    break
                del visible[removable]
                payload["context_omitted"] = True
            messages = [{"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}]
            try:
                decision = validate_decision(self.client.complete(messages))
                decisions.append(decision)
                query = decision["next_query"]
                if query is not None:
                    if len(trace) >= self.max_queries or step + 1 >= self.max_steps:
                        raise AgentError("case_query_budget_exhausted")
                    key = (query["tool"], query["anchor_record_id"])
                    if key in used_queries:
                        raise AgentError("duplicate_query")
                    if query["anchor_record_id"] not in observed:
                        raise AgentError("query_anchor_not_observed")
                    query_anchor = observed[query["anchor_record_id"]]
                    rows, truncated = index.query(query["tool"], query_anchor, max_rows=self.max_rows)
                    query_id = f"{case_id}:Q{len(trace) + 1}"
                    case.observe(query_id, rows)
                    provenance = []
                    source_query = next(qid for qid, rid in snapshots if rid == query_anchor.record_id)
                    for field in ("host", "at", "boot_id", "process_key", "session", "path"):
                        try:
                            provenance.append(case.describe(case.reference(query_anchor, field, source_query)))
                        except ValueError:
                            continue
                    trace.append({"query_id": query_id, **query, "argument_sources": provenance,
                                  "record_ids": [e.record_id for e in rows], "returned_rows": len(rows),
                                  "truncated": truncated, "reason": decision["query_reason"]})
                    used_queries.add(key)
                    for event in rows:
                        observed[event.record_id] = event
                        snapshots[query_id, event.record_id] = describe_event(event, case, query_id)
                    # Context is bounded independently of the disk index; omit oldest queried snapshots.
                    while len(snapshots) > 40:
                        old = next(key for key in snapshots if key != (None, anchor.record_id))
                        del snapshots[old]
                    continue
                h = {item["kind"]: item for item in decision["hypotheses"]}
                if decision["assessment"] == "attack" and (h["attack"]["status"] != "supported"
                                                             or h["business"]["status"] != "refuted"):
                    raise AgentError("business_explanation_unresolved")
                status = decision["assessment"]
                for proposal in decision["claims"]:
                    try:
                        if anchor.record_id not in proposal["record_ids"]:
                            raise AgentError("claim_not_connected_to_case_anchor")
                        shown_fields = {(item["query_id"], item["record_id"], field["field"])
                                        for item in visible for field in item["fields"]}
                        if any((item["query_id"], item["record_id"], item["field"]) not in shown_fields
                               for item in proposal["fields"]):
                            raise AgentError("claim_field_not_visible_to_model")
                        ledger.record_ids.update(observed)
                        claim, tactic = verify_claim(proposal, case, observed, index, ledger, trace)
                        promote = status == "attack" and tactic is not None
                        claim.proof["model_assessment"] = status
                        claim.proof["attack_explanation"] = h["attack"]["explanation"]
                        claim.proof["business_explanation"] = h["business"]["explanation"]
                        accepted.append({"claim_id": claim.claim_id, "predicate": proposal["predicate"],
                                         "record_ids": proposal["record_ids"], "tactic": tactic,
                                         "tactic_record_ids": [rid for rid in proposal["record_ids"]
                                                               if observed[rid].kind == "process"],
                                         "promoted": promote})
                    except (AgentError, ValueError, TypeError, KeyError) as error:
                        rejections.append(str(error) if isinstance(error, AgentError) else "invalid_claim")
                break
            except (AgentError, ValueError, TypeError, KeyError) as error:
                rejections.append(str(error) if isinstance(error, AgentError) else "invalid_decision")
                status = "fallback"
                break
        else:
            status = "step_budget_exhausted"
        return {"case_id": case_id, "anchor_record_id": anchor.record_id, "status": status,
                "decisions": decisions, "queries": trace, "accepted": accepted, "rejections": rejections}

    def review_scene(self, index, baseline, scene_name, remaining_scenes=1):
        ledger = EvidenceLedger(baseline["physical_id_set"], require_field_evidence=True)
        # Record-level provenance for rule decisions; internal detector joins are not replaced by these claims.
        for number, rid in enumerate(baseline["physical_id_set"], 1):
            event = index.event(rid) if index.db.execute("SELECT 1 FROM events WHERE id=?", (rid,)).fetchone() else None
            if event is None:
                continue
            case = CaseEvidence(f"R{number:04d}", event)
            refs = [case.reference(event, field) for field in ("id", "host", "at", "kind")]
            ledger.add("rule_selected_observation", {"record_id": rid}, [[rid]], case=case,
                       field_bundles=[refs], proof={"source": "baseline_rule_detection",
                       "support_scope": "selected record provenance; internal detector joins not exported"})
        cases = []
        for number, anchor in enumerate(index.candidates(self.allocate_cases(remaining_scenes)), 1):
            cases.append(self.investigate(anchor, index, ledger, f"L{number:04d}"))
        physical = set(baseline["physical_id_set"])
        tactics = {ta: list(rids) for ta, rids in baseline["ta_physical_ids"].items()}
        for case in cases:
            for accepted in case["accepted"]:
                if not accepted["promoted"]:
                    continue
                physical.update(accepted["record_ids"])
                candidates = tactics.setdefault(accepted["tactic"], [])
                for rid in accepted["tactic_record_ids"]:
                    if rid not in candidates and len(candidates) < 3:
                        candidates.append(rid)
        report = {"schema_version": "tracespec-llm-audit/1", "scene": scene_name,
                  "baseline_physical_count": len(baseline["physical_id_set"]),
                  "added_physical_ids": sorted(physical - set(baseline["physical_id_set"])),
                  "cases": cases, "evidence": ledger.public(),
                  "model_budget": self.safe_report_budget(),
                  "limitations": ["Intent is model-assessed; field and template verification is mechanical.",
                                  "Candidate/template coverage is bounded; not all possible attacks are supported.",
                                  "Rule-record claims do not export all internal detector join evidence."]}
        self.reports.append(report)
        if self.audit_root is not None:
            try:
                self.audit_root.mkdir(parents=True, exist_ok=True)
                # Use ordinal filenames; a scene name may contain path separators or sensitive metadata.
                (self.audit_root / f"scene_{len(self.reports):03d}.json").write_text(
                    json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            except OSError:
                print("[tracespec-agent] audit_write_failed", file=sys.stderr)
        print(f"[tracespec-agent] reviewed_cases={len(cases)} additions={len(report['added_physical_ids'])} "
              f"rejected={sum(len(c['rejections']) for c in cases)}", file=sys.stderr)
        return {"ta_physical_ids": tactics, "physical_id_set": sorted(physical)}

    def new_index(self):
        return SceneIndex()
