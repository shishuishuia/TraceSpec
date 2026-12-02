"""Validate diversity against duplicate observations and ambiguous identities."""

from datetime import datetime, timezone
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from tracespec.contest import predict
from tracespec.contest.ranking import action_observation, diverse_top_three, duplicate_actions


HOST = "workstation.example"
IMAGE = "C:/Apps/Example.exe"
PARENT = "C:/Windows/explorer.exe"
COMMAND = '"C:/Apps/Example.exe" --check'
GUID = "{96f915ac-0c58-43b8-a55c-acb24b4bcc77}"
OTHER_GUID = "{82438b34-b2c1-46f3-a187-b0825cda1f69}"
MODULE = "C:/Apps/Example.dll"


def ecar(rid, at, *, host=HOST, session="7", command=COMMAND, instance="endpoint-process", boot="boot-a",
         obj="PROCESS", action="CREATE", target=""):
    raw = {"object": obj, "action": action, "hostname": host, "timestamp_ms": at * 1000, "boot_id": boot,
           "objectID": instance, "actorID": instance, "pid": 17, "ppid": 15,
           "properties": {"image_path": IMAGE, "parent_image_path": PARENT, "command_line": command,
                          "logon_id": session, "file_path": target}}
    return rid, "data/ecar-events/ecar.json", 1, raw


def xml(rid, at, *, provider="sysmon", host=HOST, session="7", command=COMMAND, instance=GUID,
        action="process", target=MODULE):
    security = provider == "security"
    name = "Microsoft-Windows-Security-Auditing" if security else "Microsoft-Windows-Sysmon"
    event_id = "4688" if security else {"process": "1", "load": "7", "write": "11"}[action]
    node = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(node, "System")
    ET.SubElement(system, "Provider", Name=name)
    ET.SubElement(system, "Computer").text = host
    ET.SubElement(system, "EventID").text = event_id
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(at, timezone.utc).isoformat())
    fields = ({"NewProcessId": "0x11", "NewProcessName": IMAGE, "ParentProcessName": PARENT,
               "ProcessId": "0xf", "CommandLine": command, "TargetLogonId": session, "SubjectLogonId": "7"}
              if security else {"ProcessId": "17", "Image": IMAGE, "ParentImage": PARENT,
                                "ParentProcessId": "15", "CommandLine": command, "LogonId": session,
                                "ProcessGuid": instance, "ImageLoaded": target, "TargetFilename": target})
    event_data = ET.SubElement(node, "EventData")
    for key, value in fields.items():
        ET.SubElement(event_data, "Data", Name=key).text = value
    return rid, f"data/windows-events/windows_event_{provider}.xml", 1, {"raw_text": ET.tostring(node, encoding="unicode")}


def groups(*rows):
    return duplicate_actions({rid: action for rid, filepath, _, raw in rows
                              if (action := action_observation(filepath, raw)) is not None})


class DiversityTests(unittest.TestCase):
    def test_preserves_anchor_prefers_other_actions_and_fills_spare_slots(self):
        a = ecar("first", 100)
        b = xml("copy-one", 100.1)
        c = xml("copy-two", 100.3, provider="security")
        d = ecar("another", 200)
        e = xml("last", 300)
        signatures = groups(a, b, c, d, e)
        self.assertEqual(set(signatures), {"first", "copy-one", "copy-two"})
        candidates = ["first", "copy-one", "copy-two", "another", "last"]
        self.assertEqual(diverse_top_three(candidates, signatures), ["first", "another", "last"])
        self.assertEqual(diverse_top_three(candidates[:-1], signatures), ["first", "another", "copy-one"])

    def test_weak_or_conflicting_identity_and_pid_reuse_are_not_grouped(self):
        base = ecar("endpoint", 100)
        cases = (
            (xml("security-creator-only", 100.1, provider="security", session=None),),
            (xml("other-session", 100.1, session="8"),),
            (xml("no-command", 100.1, command=None),),
            (xml("other-command", 100.1, command=COMMAND + " --second"),),
            (xml("other-host", 100.1, host="other.example"),),
            (xml("unknown-host", 100.1, host=None),),
            (xml("later-occurrence", 200),),
            (xml("collector", 100.1), xml("same-pid-reused", 100.2, instance=OTHER_GUID)),
            (xml("bridge", 100.8), xml("outside-bound", 101.6, provider="security")),
        )
        for rows in cases:
            with self.subTest(rows=[row[0] for row in rows]):
                self.assertEqual(groups(base, *rows), {})

    def test_repeated_artifacts_require_shared_process_guid_and_exact_typed_target(self):
        base = ecar("module", 100, obj="MODULE", action="LOAD", target=MODULE, instance=GUID)
        self.assertEqual(set(groups(base, xml("copy", 100.1, action="load"))), {"module", "copy"})
        self.assertEqual(groups(base, xml("other-guid", 100.1, action="load", instance=OTHER_GUID)), {})
        self.assertEqual(groups(base, xml("other-file", 100.1, action="load", target="C:/Apps/Another.dll")), {})
        self.assertEqual(groups(base, xml("late", 100.5, action="load")), {})
        self.assertEqual(groups(base, xml("different-action", 100.1, action="write")), {})

    def test_prediction_reuses_one_selected_reread_and_keeps_all_physical_ids(self):
        rows = [ecar("first", 100), xml("copy-one", 100.1), xml("copy-two", 100.2, provider="security"),
                ecar("another", 200), xml("last", 300), ecar("unrelated", 400)]
        ids = {rid for rid, *_ in rows[:-1]}
        rankings = {"TA0002": list(zip((.99, .98, .97, .86, .82), (row[0] for row in rows[:-1])))}
        provider = Mock(side_effect=lambda needed: (row for row in rows if row[0] in needed))

        def detect(stream):
            self.assertEqual(list(stream), rows[::-1])
            return rankings

        with patch("tracespec.contest.runner.detect_records", side_effect=detect):
            sparse = predict(reversed(rows), ids, evidence_records=provider)
            streaming = predict(reversed(rows), ids)
        self.assertEqual(sparse, streaming)
        self.assertEqual(sparse, {"ta_physical_ids": {"TA0002": ["first", "another", "last"]},
                                  "physical_id_set": sorted(ids)})
        provider.assert_called_once_with(ids)

    def test_prediction_does_not_request_reread_when_all_tactics_fit(self):
        provider = Mock()
        rankings = {tactic: [(1.0, "only")] for tactic in ("TA0002", "TA0003", "TA0006")}
        with patch("tracespec.contest.runner.detect_records", return_value=rankings):
            result = predict([], {"only"}, evidence_records=provider)
        self.assertEqual(result["ta_physical_ids"], {tactic: ["only"] for tactic in rankings})
        provider.assert_not_called()
