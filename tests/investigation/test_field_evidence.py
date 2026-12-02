"""The audit trail must reproduce each authenticated-source claim at its own cutoff."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from tracespec.evidence import EvidenceLedger
from tracespec.evidence.provenance import CaseEvidence, FieldRef
from tracespec.investigation import run
from tracespec.investigation.store import Budget, EventStore
from tracespec.telemetry.events import load_events, timestamp


FIXTURE = Path(__file__).resolve().parents[2] / "data" / "synthetic_logs.jsonl"


def case(report, anchor):
    finding = next(f for f in report["findings"] if f["anchor_record_id"] == anchor)
    claims = [c for c in report["evidence"]["claims"] if c["id"] in finding["claim_ids"]]
    return finding, claims


def field_refs(claim):
    return [ref for bundle in claim["field_evidence"] for ref in bundle]


class FieldEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_events([FIXTURE])

    def assert_field_origin(self, ref, case_id, query_id, record_id, field, value):
        event = next(e for e in self.events if e.record_id == record_id)
        self.assertEqual((ref["record_id"], ref["field"], ref["value"]), (record_id, field, value))
        self.assertEqual((ref["case_id"], ref["query_id"]), (case_id, query_id))
        self.assertEqual((ref["origin"], ref["raw_path"]), ("raw", field))
        self.assertEqual((ref["file"], ref["line"], ref["raw_sha256"]),
                         (event.source_file, event.source_line, event.raw_sha256))

    def test_inherited_session_and_logged_source_have_exact_field_origins(self):
        finding, claims = case(run(self.events), "F01")
        trace = finding["budget"]["trace"]
        recent = next(q for q in trace if q["tool"] == "recent_logins")
        process = next(q for q in trace if q["tool"] == "process_instance")
        login = next(q for q in trace if q["tool"] == "login_session")
        self.assertEqual(process["record_ids"], ["P01"])
        self.assertEqual(login["record_ids"], ["L01"])
        self.assertEqual(len({q["query_id"] for q in trace}), len(trace))
        for q in trace:
            self.assertRegex(q["query_id"], rf"^{finding['id']}:Q\d+$")

        root = next(c for c in claims if c["predicate"] == "logged_source_of_anchor")
        self.assertEqual(root["case_id"], finding["id"])
        self.assertIn(login["query_id"], root["verification_query_ids"])
        self.assertIn("L01", recent["record_ids"])
        source_refs = [ref for ref in field_refs(root)
                       if ref["record_id"] == "L01" and ref["field"] == "source"]
        self.assertTrue(source_refs)
        self.assert_field_origin(login["argument_sources"]["session"], finding["id"],
                                 process["query_id"], "P01", "session", "S10")
        for ref in source_refs:
            self.assert_field_origin(ref, finding["id"], login["query_id"], "L01", "source", "WS17")

        self.assertIn("L02", recent["record_ids"])
        self.assertIn("L02", finding["context_record_ids"])
        for claim in claims:
            self.assertNotIn("L02", {r["record_id"] for r in field_refs(claim)})
            self.assertNotIn("L02", {rid for bundle in claim["support_bundles"] for rid in bundle})
            self.assertNotIn(recent["query_id"], claim["verification_query_ids"])

    def test_ambiguous_process_only_keeps_direct_fields(self):
        finding, claims = case(run(self.events), "P06B")
        self.assertEqual(finding["attributed_source"], "WS17")
        self.assertIn("ambiguous_process_instance", finding["notes"])
        self.assertEqual(finding["activity_record_ids"], ["P06B"])
        self.assertEqual(len(claims), 1)
        root = claims[0]
        self.assertEqual(root["predicate"], "logged_source_of_anchor")
        self.assertEqual({r["record_id"] for r in field_refs(root)}, {"L61", "P06B"})
        self.assertEqual(len(root["support_bundles"]), 1)
        self.assertEqual(set(root["support_bundles"][0]), {"L61", "P06B"})

    def test_claim_cannot_use_unseen_records_or_forged_fields(self):
        events = {e.record_id: e for e in self.events}
        ledger = EvidenceLedger(events, require_field_evidence=True)
        observed = CaseEvidence("A0001", events["F01"])
        observed.observe("A0001:Q1", [events["L01"]])
        source = observed.reference(events["L01"], "source", "A0001:Q1")
        rejected = [
            FieldRef("A0001", "L02", "source", "BACKUP01", "A0001:Q1"),
            replace(source, field="process_key"),
            replace(source, value="BACKUP01"),
            replace(source, query_id="A0001:Q2"),
            replace(source, case_id="A0002"),
        ]
        for ref in rejected:
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                ledger.add("relation", {}, [[ref.record_id]], case=observed, field_bundles=[[ref]])
        self.assertEqual(ledger.claims, {})

    def test_query_rejects_argument_that_differs_from_observed_field(self):
        anchor = next(e for e in self.events if e.record_id == "F02")
        case_evidence = CaseEvidence("A0001", anchor)
        refs = {name: case_evidence.reference(anchor, field) for name, field in
                (("host", "host"), ("boot_id", "boot_id"), ("before", "at"), ("session", "session"))}
        budget = Budget(1)
        store = EventStore(self.events)
        try:
            with self.assertRaisesRegex(ValueError, "query argument session does not match"):
                store.query("login_session", host=anchor.host, boot_id=anchor.ident("boot_id"),
                            before=anchor.time, session="S21", budget=budget,
                            case=case_evidence, argument_refs=refs)
            self.assertEqual(budget.used, 0)
        finally:
            store.close()

    def test_later_explicit_activity_gets_its_own_session_verification(self):
        finding, claims = case(run(self.events, budget=8), "F02")
        self.assertEqual(finding["attributed_source"], "BACKUP01")
        child = next(c for c in claims if c["subjects"].get("event") == "N02")
        self.assertEqual(child["status"], "supported_relation")
        later_queries = [q for q in finding["budget"]["trace"] if q["tool"] == "login_session"
                         and q["arguments"]["session"] == "S20"
                         and timestamp(q["arguments"]["before"]) >= timestamp("2026-10-01T09:11:10Z")]
        self.assertTrue(any(q["query_id"] in child["verification_query_ids"]
                            and q["record_ids"] == ["L04"] for q in later_queries))

        limited, _ = case(run(self.events, budget=3), "F02")
        self.assertEqual(limited["attributed_source"], "BACKUP01")
        self.assertNotIn("N02", limited["activity_record_ids"])

    def test_new_success_between_anchor_and_activity_preserves_only_earlier_attribution(self):
        earlier = next(e for e in self.events if e.record_id == "L04")
        network = next(e for e in self.events if e.record_id == "N02")
        before_reuse = {**network.raw, "id": "N02A", "at": "2026-10-01T09:11:02Z"}
        second_login = {**earlier.raw, "id": "L04B", "at": "2026-10-01T09:11:05Z", "source": "OTHER"}
        with tempfile.TemporaryDirectory() as directory:
            extra = Path(directory) / "new_login.jsonl"
            extra.write_text(json.dumps(before_reuse) + "\n" + json.dumps(second_login) + "\n", encoding="utf-8")
            finding, claims = case(run(load_events([FIXTURE, extra]), budget=8), "F02")
        self.assertEqual(finding["attribution_status"], "supported_relation")
        self.assertEqual(finding["attributed_source"], "BACKUP01")
        self.assertIn("N02A", finding["activity_record_ids"])
        self.assertNotIn("N02", finding["activity_record_ids"])
        self.assertFalse(any(c["subjects"].get("event") == "N02" and c["status"] == "supported_relation"
                             for c in claims))
