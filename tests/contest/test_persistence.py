"""Verify persistence inference on Security, Sysmon and eCAR observations."""

from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET

from tracespec.contest import predict
from tracespec.contest.detectors.persistence import SECURITY, SYSMON, WindowsPersistence


USER_EXE = "C:/Users/analyst/Downloads/Example Viewer.exe"
ROUTINE_EXE = "C:/Program Files/Example/Client.exe"
TASK_HOST = "C:/Windows/System32/taskeng.exe"
SERVICE_HOST = "C:/Windows/System32/services.exe"


def security_event(event_id, at, fields, namespace="http://schemas.microsoft.com/win/2004/08/events/event",
                   provider="Microsoft-Windows-Security-Auditing", host=None):
    root = ET.Element("Event", xmlns=namespace)
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "EventID").text = event_id
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(at, timezone.utc).isoformat())
    if host is not None:
        ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(root, "EventData")
    for name, value in fields.items():
        ET.SubElement(data, "Data", Name=name).text = value
    return {"raw_text": ET.tostring(root, encoding="unicode")}


def task_event(at, path, *, enabled=True, host=None):
    task = ET.Element("Task", xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task")
    ET.SubElement(ET.SubElement(task, "Settings"), "Enabled").text = str(enabled).lower()
    action = ET.SubElement(ET.SubElement(task, "Actions"), "Exec")
    ET.SubElement(action, "Command").text = path
    return security_event(
        "4698", at, {"TaskName": "\\Example", "TaskContent": ET.tostring(task, encoding="unicode")}, host=host,
    )


def sysmon_start(at, image, parent, *, host=None):
    return security_event(
        "1", at, {"Image": image, "ParentImage": parent}, provider="Microsoft-Windows-Sysmon", host=host,
    )


def ecar_start(at, image, parent, *, host=None):
    return {
        "object": "PROCESS",
        "action": "CREATE",
        "timestamp_ms": at * 1000,
        "hostname": host,
        "properties": {"image_path": image, "parent_image_path": parent},
    }


class WindowsPersistenceTests(unittest.TestCase):
    def test_registration_evidence_reaches_contest_output(self):
        host = "endpoint.example.test"
        rows = [
            ("start", "data/endpoint-export/ecar.json", 1, ecar_start(140, USER_EXE, TASK_HOST, host=host)),
            ("register", f"data/security-export/{SECURITY}", 1, task_event(100, USER_EXE, host=host)),
            ("different-host", "data/endpoint-export/ecar.json", 2,
             ecar_start(110, USER_EXE, TASK_HOST, host="unrelated.example.test")),
        ]
        self.assertEqual(
            predict(rows, {row[0] for row in rows}),
            {"ta_physical_ids": {"TA0003": ["register"]}, "physical_id_set": ["register", "start"]},
        )

    def test_task_requires_following_start_of_the_same_executable(self):
        detector = WindowsPersistence()
        detector.observe("start", "data/host", SYSMON,
                         sysmon_start(140, USER_EXE.upper().replace("/", "\\"), TASK_HOST))
        detector.observe("registration", "data/host", SECURITY, task_event(100, USER_EXE))
        self.assertEqual(set(detector.matches()), {("TA0003", .97, "registration"), ("", .93, "start")})

    def test_service_requires_exact_local_parent_and_supports_quoted_path(self):
        detector = WindowsPersistence()
        detector.observe_registration("registration", "data/host", SECURITY, security_event(
            "4697", 100, {"ServiceName": "Example Viewer", "ServiceFileName": f'"{USER_EXE}" --example'},
        ))
        detector.observe("lookalike", "data/host", "ecar.json",
                         ecar_start(110, USER_EXE, "C:/Users/Public/services.exe"))
        detector.observe_process("start", "data/host", 140, USER_EXE, SERVICE_HOST)
        self.assertEqual(set(detector.matches()), {("TA0003", .97, "registration"), ("", .93, "start")})

    def test_unrelated_and_routine_tasks_are_not_promoted(self):
        detector = WindowsPersistence()
        detector.observe("staged", "data/host", SECURITY, task_event(100, USER_EXE))
        detector.observe("early", "data/host", "ecar.json", ecar_start(99, USER_EXE, TASK_HOST))
        detector.observe("late", "data/host", "ecar.json", ecar_start(401, USER_EXE, TASK_HOST))
        detector.observe("other-host", "data/other", "ecar.json", ecar_start(120, USER_EXE, TASK_HOST))
        detector.observe("wrong-role", "data/host", SYSMON, sysmon_start(120, USER_EXE, SERVICE_HOST))
        detector.observe("same-basename", "data/host", SYSMON,
                         sysmon_start(120, USER_EXE.replace("/analyst/", "/visitor/"), TASK_HOST))
        detector.observe("routine", "data/host", SECURITY, task_event(130, ROUTINE_EXE))
        detector.observe("routine-start", "data/host", SYSMON, sysmon_start(140, ROUTINE_EXE, TASK_HOST))
        detector.observe("disabled", "data/disabled", SECURITY, task_event(100, USER_EXE, enabled=False))
        detector.observe("disabled-start", "data/disabled", SYSMON, sysmon_start(140, USER_EXE, TASK_HOST))
        self.assertEqual(list(detector.matches()), [])

    def test_explicit_hosts_scope_registrations_independently_of_export_directory(self):
        detector = WindowsPersistence()
        host = "endpoint-a.example.test"
        detector.observe("registration", "data/shared", SECURITY, task_event(100, USER_EXE, host=host))
        detector.observe("other-host", "data/shared", SYSMON,
                         sysmon_start(110, USER_EXE, TASK_HOST, host="endpoint-b.example.test"))
        self.assertEqual(list(detector.matches()), [])
        detector.observe("same-host", "data/exports", "ecar.json",
                         ecar_start(120, USER_EXE, TASK_HOST, host=host.upper()))
        self.assertEqual(set(detector.matches()), {("TA0003", .97, "registration"), ("", .93, "same-host")})
