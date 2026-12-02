"""Test independent Sysmon corroboration and process identity controls."""

from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET

from tracespec.contest.detectors.process_activity import WindowsProcessActivity


SOURCE = "C:/Users/analyst/Downloads/Example Viewer.exe"
TARGET = "C:/Program Files/Example App/Viewer.exe"
CREDENTIAL_TARGET = "C:/Windows/System32/lsass.exe"
DEBUGGER = "C:/Program Files/Windows Kits/Debuggers/x64/cdb.exe"
SOURCE_GUID = "{c93bdb9d-265e-44c1-93e7-ba23f056d9ca}"
TARGET_GUID = "{67483c98-f273-4058-8ef5-d9c0aec8163d}"
OTHER_GUID = "{be237829-c7d8-42ed-98f3-fe7783b89f70}"
FOLDER = "data/collector"
SYSMON = "windows_event_sysmon.xml"
DUMP_PATH = "C:/Users/analyst/AppData/Local/Temp/lsass-2026.dmp"


def event(rid, event_id, at, fields, *, host="workstation.example", provider="Microsoft-Windows-Sysmon"):
    root = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "EventID").text = str(event_id)
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(at, timezone.utc).isoformat())
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(root, "EventData")
    for name, value in fields.items():
        ET.SubElement(data, "Data", Name=name).text = value
    return rid, FOLDER, SYSMON, {"raw_text": ET.tostring(root, encoding="unicode")}


def edge(event_id, *, source=SOURCE, target=TARGET, rights="0x1010"):
    return event("edge", event_id, 100, {
        "SourceProcessGUID": SOURCE_GUID, "SourceProcessId": "12", "SourceImage": source,
        "TargetProcessGUID": TARGET_GUID, "TargetProcessId": "28", "TargetImage": target,
        "GrantedAccess": rights,
    })


def artifact(*, at=110, actor=SOURCE, pid="12", guid=SOURCE_GUID, path=DUMP_PATH, **system):
    return event("artifact", 11, at, {
        "ProcessGuid": guid, "ProcessId": pid, "Image": actor, "TargetFilename": path,
    }, **system)


def library(*, at=110, pid="28", guid=TARGET_GUID, signed="false", **system):
    return event("library", 7, at, {
        "ProcessGuid": guid, "ProcessId": pid, "Image": TARGET, "Signed": signed,
        "ImageLoaded": "C:/Users/Public/Example Extension.dll",
    }, **system)


def matches(*rows):
    detector = WindowsProcessActivity()
    for row in reversed(rows):
        detector.observe(*row)
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class ProcessActivityTests(unittest.TestCase):
    def test_credential_process_requires_access_and_same_actor_dump(self):
        access = edge(10, target=CREDENTIAL_TARGET)
        self.assertEqual(matches(access), set())
        self.assertEqual(matches(artifact()), set())
        self.assertEqual(matches(access, artifact()), {("TA0006", "edge"), ("", "artifact")})

    def test_credential_process_controls_for_query_only_debug_and_unlinked_artifacts(self):
        access = edge(10, target=CREDENTIAL_TARGET)
        self.assertEqual(matches(edge(10, target=CREDENTIAL_TARGET, rights="0x1000"), artifact()), set())
        self.assertEqual(matches(edge(10, target=CREDENTIAL_TARGET, source=DEBUGGER), artifact(actor=DEBUGGER)), set())
        self.assertEqual(matches(edge(10, target="C:/Users/Public/lsass.exe"), artifact()), set())
        for fields in ({"guid": OTHER_GUID}, {"pid": "13"}, {"actor": TARGET}, {"at": 99}, {"at": 221},
                       {"host": "other.example"}, {"provider": "OtherProvider"},
                       {"path": "C:/Users/Public/unrelated.dmp"}):
            with self.subTest(fields=fields):
                self.assertEqual(matches(access, artifact(**fields)), set())

    def test_thread_event_needs_exact_target_activity_and_risky_source(self):
        thread = edge(8)
        self.assertEqual(matches(thread), set())
        self.assertEqual(matches(thread, library()), {("TA0005", "edge"), ("", "library")})
        self.assertEqual(matches(edge(10), library()), set())
        self.assertEqual(matches(edge(8, source=DEBUGGER), library()), set())
        for fields in ({"guid": OTHER_GUID}, {"pid": "29"}, {"at": 99}, {"at": 221},
                       {"signed": "true"}, {"host": "other.example"}):
            with self.subTest(fields=fields):
                self.assertEqual(matches(thread, library(**fields)), set())

        target_write = artifact(actor=TARGET, pid="28", guid=TARGET_GUID, path="C:/Users/Public/Example.ps1")
        self.assertEqual(matches(thread, target_write), {("TA0005", "edge"), ("", "artifact")})
        ordinary_write = artifact(actor=TARGET, pid="28", guid=TARGET_GUID, path="C:/Users/Public/Report.txt")
        self.assertEqual(matches(thread, ordinary_write), set())

    def test_thread_can_use_a_staged_child_with_exact_parent_context(self):
        child_fields = {"ProcessGuid": OTHER_GUID, "ProcessId": "32", "Image": "C:/Users/Public/Example Task.exe",
                        "ParentProcessGuid": TARGET_GUID, "ParentProcessId": "28", "ParentImage": TARGET}
        child = event("child", 1, 110, child_fields)
        self.assertEqual(matches(edge(8), child), {("TA0005", "edge"), ("", "child")})
        mismatch = event("child", 1, 110, child_fields | {"ParentProcessGuid": SOURCE_GUID})
        self.assertEqual(matches(edge(8), mismatch), set())

    def test_known_exits_veto_inconsistent_actor_activity(self):
        source_exit = event("exit", 5, 105, {"ProcessGuid": SOURCE_GUID, "ProcessId": "12", "Image": SOURCE})
        target_exit = event("exit", 5, 105, {"ProcessGuid": TARGET_GUID, "ProcessId": "28", "Image": TARGET})
        self.assertEqual(matches(edge(10, target=CREDENTIAL_TARGET), artifact(), source_exit), set())
        self.assertEqual(matches(edge(8), library(), target_exit), set())
