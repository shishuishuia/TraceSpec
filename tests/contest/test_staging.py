"""Exercise staged executable evidence through independent endpoint observations."""

import unittest

from tracespec.contest import predict
from tracespec.contest.detectors.pipeline import Telemetry
from tracespec.contest.detectors.staging import WindowsStaging


HOST = ("host", "workstation.test")
OTHER = ("host", "other.test")
ECAR = "ecar.json"
SYSMON = "windows_event_sysmon.xml"
APP = "C:/Users/analyst/Downloads/Example Viewer.exe"
SHELL = "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
UPDATER = "C:/Program Files/Example Updater/updater.exe"


def endpoint(detector, rid, kind, at, image, *, parent="", target="", pid="20", instance="app",
             parent_instance="", parent_pid="", scope=HOST, boot="boot-one", filename=ECAR):
    event = Telemetry(kind, at, image, parent, target, "", pid, parent_pid=parent_pid, instance=instance,
                      boot=boot, parent_instance=parent_instance)
    detector.observe_endpoint(rid, scope, filename, event)


def write_and_launch(detector, *, parent=SHELL, write_scope=HOST):
    endpoint(detector, "write", "write", 110, parent, target=APP, instance="writer", pid="30", scope=write_scope)
    endpoint(detector, "launch", "process", 140, APP, parent=parent)


def connection(detector, *, at=165, actor="app", boot="boot-one", dst="1.1.1.1", outcome="success"):
    detector.observe_network("flow", "data/exports", ECAR, {
        "object": "FLOW",
        "action": "CONNECT",
        "timestamp_ms": at * 1000,
        "hostname": "WORKSTATION.test",
        "actorID": actor,
        "boot_id": boot,
        "properties": {"image_path": APP, "direction": "outbound", "dst_ip": dst, "outcome": outcome},
    })


def match_ids(detector):
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class WindowsStagingTests(unittest.TestCase):
    def test_staging_reaches_the_contest_prediction(self):
        raw = {"hostname": "workstation.test", "boot_id": "boot-one"}
        records = [
            ("write", "data/file-export/ecar.json", 1, raw | {
                "object": "FILE", "action": "CREATE", "timestamp_ms": 110_000, "pid": 30, "actorID": "writer",
                "properties": {"image_path": SHELL, "file_path": APP},
            }),
            ("launch", "data/process-export/ecar.json", 1, raw | {
                "object": "PROCESS", "action": "CREATE", "timestamp_ms": 140_000, "objectID": "app", "pid": 20,
                "properties": {"image_path": APP, "parent_image_path": SHELL},
            }),
            ("flow", "data/network-export/ecar.json", 1, raw | {
                "object": "FLOW", "action": "CONNECT", "timestamp_ms": 165_000, "actorID": "app",
                "properties": {"image_path": APP, "direction": "outbound", "dst_ip": "1.1.1.1"},
            }),
        ]
        self.assertEqual(
            predict(reversed(records), {row[0] for row in records}),
            {"ta_physical_ids": {"TA0002": ["launch"]}, "physical_id_set": ["flow", "launch", "write"]},
        )

    def test_launch_needs_independent_followup_bound_to_the_actual_process(self):
        detector = WindowsStaging()
        write_and_launch(detector)
        self.assertEqual(match_ids(detector), set())

        endpoint(detector, "unrelated", "process", 150, SHELL, parent=APP, pid="22", instance="unrelated",
                 parent_instance="same-pid-other-process", parent_pid="20")
        self.assertEqual(match_ids(detector), set())
        endpoint(detector, "child", "process", 160, SHELL, parent=APP, pid="24", instance="child",
                 parent_instance="app", parent_pid="20")
        self.assertEqual(match_ids(detector), {("TA0002", "launch"), ("", "write"), ("", "child")})

    def test_outbound_observation_checks_actor_destination_outcome_and_boot(self):
        for controls in (
            {"actor": "other-process"},
            {"boot": "boot-two"},
            {"dst": "192.168.1.30"},
            {"dst": "239.1.2.3"},
            {"outcome": "failure"},
            {"at": 321},
        ):
            with self.subTest(controls=controls):
                detector = WindowsStaging()
                write_and_launch(detector)
                connection(detector, **controls)
                self.assertEqual(match_ids(detector), set())

        detector = WindowsStaging()
        write_and_launch(detector)
        connection(detector)
        self.assertEqual(match_ids(detector), {("TA0002", "launch"), ("", "write"), ("", "flow")})

    def test_sysmon_connection_can_correlate_with_exact_process_guid(self):
        guid = "96f915ac-0c58-43b8-a55c-acb24b4bcc77"
        detector = WindowsStaging()
        endpoint(detector, "write", "write", 110, SHELL, target=APP, instance="writer", pid="30")
        endpoint(detector, "launch", "process", 140, APP, parent=SHELL, instance=guid, filename=SYSMON)
        event = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Sysmon"/>
            <EventID>3</EventID><TimeCreated SystemTime="1970-01-01T00:02:45Z"/>
            <Computer>WORKSTATION.test</Computer>
          </System>
          <EventData>
            <Data Name="ProcessGuid">{{{guid.upper()}}}</Data><Data Name="ProcessId">20</Data>
            <Data Name="Image">{APP}</Data><Data Name="DestinationIp">1.1.1.1</Data>
            <Data Name="Initiated">true</Data>
          </EventData>
        </Event>"""
        detector.observe_network("flow", "data/network-export", SYSMON, {"raw_text": event})
        self.assertEqual(match_ids(detector), {("TA0002", "launch"), ("", "write"), ("", "flow")})

    def test_routine_updater_is_not_promoted_for_vendor_traffic(self):
        detector = WindowsStaging()
        write_and_launch(detector, parent=UPDATER)
        connection(detector)
        self.assertEqual(match_ids(detector), set())

    def test_scope_and_lifecycle_discard_conflicting_observations(self):
        detector = WindowsStaging()
        write_and_launch(detector, write_scope=OTHER)
        connection(detector)
        self.assertEqual(match_ids(detector), set())

        detector = WindowsStaging()
        write_and_launch(detector)
        connection(detector)
        endpoint(detector, "other-boot-exit", "end", 150, APP, boot="boot-two")
        self.assertEqual(match_ids(detector), {("TA0002", "launch"), ("", "write"), ("", "flow")})
        endpoint(detector, "same-instance-exit", "end", 150, APP)
        self.assertEqual(match_ids(detector), set())

    def test_competing_write_with_reused_pid_stays_unresolved(self):
        detector = WindowsStaging()
        write_and_launch(detector)
        endpoint(detector, "competing-write", "write", 111, SHELL, target=APP, instance="writer-two", pid="30")
        connection(detector)
        self.assertEqual(match_ids(detector), set())
