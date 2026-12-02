"""Regressions for exact actor and artifact evidence in utility masquerading."""

from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET

from tracespec.contest.detectors.masquerade import WindowsMasquerade
from tracespec.contest.detectors.persistence import SYSMON


HOST = "endpoint.example.test"
GUID = "{96f915ac-0c58-43b8-a55c-acb24b4bcc77}"
CHILD_GUID = "{6658e029-fb4d-43d8-b2d5-c87834b3706e}"
OTHER_GUID = "{839cd1bb-dc54-4fb9-bdd6-65bb79efa86a}"
SHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
OFFICE = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
UPDATER = r"C:\Program Files\Company\Updater.exe"
EXPLORER = r"C:\Windows\explorer.exe"
STAGED = r"C:\Users\analyst\Downloads\Example Viewer.exe"


def observe(detector, rid, code, at, fields, *, host=HOST, directory="data/proc-export"):
    root = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-Sysmon")
    ET.SubElement(system, "EventID").text = code
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(at, timezone.utc).isoformat())
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(root, "EventData")
    for name, value in fields.items():
        ET.SubElement(data, "Data", Name=name).text = value
    detector.observe(rid, directory, SYSMON, {"raw_text": ET.tostring(root, encoding="unicode")})


def write(detector, *, path=STAGED, guid=GUID, host=HOST, parent=SHELL, at=115, rid="write"):
    observe(detector, rid, "11", at,
            {"ProcessGuid": guid, "ProcessId": "3100", "Image": parent, "TargetFilename": path},
            host=host, directory="data/file-export")


def chain(detector, *, parent=SHELL, upstream=OFFICE, image=STAGED, original="Rundll32.EXE",
          company="Microsoft Corporation"):
    observe(detector, "parent", "1", 100, {
        "ProcessGuid": GUID.upper(), "ProcessId": "3100", "Image": parent, "ParentImage": upstream,
    })
    observe(detector, "launch", "1", 120, {
        "ProcessGuid": CHILD_GUID, "ProcessId": "3101", "Image": image,
        "OriginalFileName": original, "Company": company, "ParentImage": parent,
        "ParentProcessGuid": GUID.lower(), "ParentProcessId": "3100",
    })


def ids(detector):
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class WindowsMasqueradeTests(unittest.TestCase):
    def test_metadata_difference_needs_exact_write_and_parent_lineage(self):
        detector = WindowsMasquerade()
        chain(detector)
        self.assertEqual(ids(detector), set())
        write(detector, path=STAGED.upper().replace("\\", "/"))
        self.assertEqual(ids(detector), {("TA0005", "launch"), ("", "parent"), ("", "write")})

    def test_ordinary_vendor_metadata_and_updater_context_do_not_promote(self):
        cases = (
            {"original": "VendorHelper.exe", "company": "Example Company"},
            {"company": "Example Company"},
            {"image": r"C:\Users\analyst\Downloads\rundll32.exe"},
            {"image": r"C:\Program Files\Company\Example Viewer.exe"},
            {"parent": UPDATER},
            {"upstream": EXPLORER},
        )
        for options in cases:
            with self.subTest(options=options):
                detector = WindowsMasquerade()
                chain(detector, **options)
                write(detector, path=options.get("image", STAGED), parent=options.get("parent", SHELL))
                self.assertEqual(ids(detector), set())

    def test_competing_writers_and_exited_actor_do_not_prove_creation(self):
        for options in ({"guid": OTHER_GUID}, {"host": "other.example.test"},
                        {"path": STAGED.replace("analyst", "another")}, {"at": 125}):
            with self.subTest(options=options):
                detector = WindowsMasquerade()
                chain(detector)
                write(detector, **options)
                self.assertEqual(ids(detector), set())
        detector = WindowsMasquerade()
        chain(detector)
        write(detector)
        self.assertIn(("TA0005", "launch"), ids(detector))
        write(detector, guid=OTHER_GUID, rid="other-write", at=116)
        self.assertEqual(ids(detector), set())

        detector = WindowsMasquerade()
        chain(detector)
        write(detector)
        observe(detector, "parent-end", "5", 117, {"ProcessGuid": GUID, "Image": SHELL})
        self.assertEqual(ids(detector), set())
