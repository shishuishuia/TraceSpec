"""Exercise defensive correlations through the contest detector."""

from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET

from tracespec.contest.detectors.pipeline import detect_records


def event(rid, seconds, object_type, action, image, pid, instance, *,
          host="workstation", boot="boot-one", parent="", ppid=None, target="", command="", actor="",
          computer=None, signed=None):
    raw = {
        "timestamp_ms": seconds * 1000,
        "object": object_type,
        "action": action,
        "pid": pid,
        "ppid": ppid,
        "objectID": instance,
        "actorID": actor or (instance if object_type != "PROCESS" else ""),
        "boot_id": boot,
        "properties": {
            "image_path": image,
            "parent_image_path": parent,
            "file_path": target,
            "command_line": command,
            "signed": signed,
            "signature_status": "Valid" if signed is True else "",
        },
    }
    if computer is not None:
        raw["hostname"] = computer
    return rid, f"data/{host}/ecar.json", 1, raw


def sysmon_file_create(rid, seconds, image, pid, target):
    root = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-Sysmon")
    ET.SubElement(system, "EventID").text = "11"
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(seconds, timezone.utc).isoformat())
    data = ET.SubElement(root, "EventData")
    fields = {
        "ProcessGuid": "{96f915ac-0c58-43b8-a55c-acb24b4bcc77}",
        "ProcessId": str(pid),
        "Image": image,
        "TargetFilename": target,
    }
    for key, value in fields.items():
        ET.SubElement(data, "Data", Name=key).text = value
    return rid, "data/workstation/windows_event_sysmon.xml", 1, {"raw_text": ET.tostring(root, encoding="unicode")}


def security_audit(rid, seconds, event_id, *, host="workstation.test", session="0x14", changes=""):
    root = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-Security-Auditing")
    ET.SubElement(system, "EventID").text = event_id
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(seconds, timezone.utc).isoformat())
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(root, "EventData")
    ET.SubElement(data, "Data", Name="SubjectLogonId").text = session
    ET.SubElement(data, "Data", Name="AuditPolicyChanges").text = changes
    return rid, "data/security-export/windows_event_security.xml", 1, {"raw_text": ET.tostring(root, encoding="unicode")}


class EndpointCorrelationTests(unittest.TestCase):
    def test_observed_audit_clear_maps_to_defense_impairment(self):
        result = detect_records([security_audit("cleared", 100, "1102")])
        self.assertEqual(result, {"TA0112": [(.99, "cleared")]})

    def test_audit_policy_reduction_needs_matching_session_and_temporal_evidence(self):
        image = "C:/Windows/System32/auditpol.exe"
        action = event("action", 100, "PROCESS", "CREATE", image, 20, "audit-instance",
                       command="auditpol.exe /set /failure:disable", computer="workstation.test")
        action[3]["properties"]["logon_id"] = "0x14"
        witness = security_audit("audit-reduction", 103, "4719", changes="%%8450")
        result = detect_records([witness, action])
        self.assertEqual(result, {"TA0112": [(.99, "audit-reduction"), (.96, "action")]})
        for control in (
            security_audit("other-host", 103, "4719", host="other.test", changes="Failure removed"),
            security_audit("other-session", 103, "4719", session="0x15", changes="Failure removed"),
            security_audit("too-late", 160, "4719", changes="Failure removed"),
            security_audit("added", 103, "4719", changes="Success added"),
        ):
            with self.subTest(control=control[0]):
                self.assertEqual(detect_records([action, control]), {})
        self.assertEqual(detect_records([witness]), {})

    def test_new_module_name_requires_host_evidence_and_corroborated_write(self):
        app = "C:/Program Files/Example/app.exe"
        writer = "C:/Windows/System32/cmd.exe"
        path = "C:/Program Files/Example/diagnostic-provider.dll"
        native = "C:/Windows/System32/diagnostic-provider.dll"
        host = "EXAMPLE.corp.test."
        rows = [
            event("native", 80, "MODULE", "LOAD", writer, 8, "native", target=native,
                  host="export-one", computer=host, signed=True),
            event("writer", 100, "PROCESS", "CREATE", writer, 10, "writer-one",
                  host="export-one", computer=host),
            event("write", 105, "FILE", "CREATE", writer, 10, "writer-one", target="//?/" + path,
                  host="export-one", computer=host),
            event("loader", 120, "PROCESS", "CREATE", app, 20, "loader-one",
                  host="export-two", computer=host),
            event("load", 125, "MODULE", "LOAD", app, 20, "loader-one", target=path,
                  host="export-two", computer=host),
        ]
        ranking = detect_records(reversed(rows))
        self.assertEqual({rid for values in ranking.values() for _, rid in values},
                         {"writer", "write", "loader", "load"})
        for missing in ("native", "writer", "write", "loader"):
            with self.subTest(missing=missing):
                self.assertEqual(detect_records(row for row in rows if row[0] != missing), {})
        rows[2][3]["hostname"] = "other.corp.test"
        self.assertEqual(detect_records(rows), {})
        rows[2][3]["hostname"] = host
        rows[4][3]["properties"].update(signed=True, signature_status="Valid")
        self.assertEqual(detect_records(rows), {})

    def test_dll_seed_uses_process_identity_and_limits_neighbor_events(self):
        app = "C:/Program Files/Example/app.exe"
        writer = "C:/Windows/System32/cmd.exe"
        library = "C:/Program Files/Example/version.dll"
        runtime = "C:/Windows/System32/kernelbase.dll"
        rows = [
            event("writer", 100, "PROCESS", "CREATE", writer, 10, "writer-one"),
            event("write", 110, "FILE", "CREATE", writer, 10, "writer-one", target=library),
            event("loader", 115, "PROCESS", "CREATE", app, 20, "loader-one"),
            event("load", 170, "MODULE", "LOAD", app, 20, "loader-one", target=library),
            event("near-module", 188, "MODULE", "LOAD", app, 20, "loader-one", target=runtime),
            event("writer-exit", 194, "PROCESS", "TERMINATE", writer, 10, "writer-one"),
            event("another-host", 196, "PROCESS", "TERMINATE", writer, 10, "writer-one", host="other"),
            event("another-boot", 198, "PROCESS", "TERMINATE", writer, 10, "writer-one", boot="boot-two"),
            event("reused-pid", 210, "PROCESS", "CREATE", writer, 10, "writer-two"),
            event("unrelated-exit", 220, "PROCESS", "TERMINATE", writer, 10, "writer-two"),
            event("late-module", 700, "MODULE", "LOAD", app, 20, "loader-one", target=runtime),
        ]
        ranking = detect_records(reversed(rows))
        self.assertEqual(ranking, detect_records(rows))
        self.assertEqual(
            {rid for candidates in ranking.values() for _, rid in candidates},
            {"writer", "write", "loader", "load", "near-module", "writer-exit"},
        )
        self.assertIn((.93, "loader"), ranking["TA0002"])

    def test_dll_writes_distinguish_a_second_writer_from_collector_duplicates(self):
        writer = "C:/Program Files/Example Installer/worker.exe"
        for folder, independent_ids in (
            ("C:/Program Files/Example", set()),
            ("C:/Users/analyst/Downloads/Example", {"loader", "load"}),
        ):
            with self.subTest(folder=folder):
                app = f"{folder}/app.exe"
                library = f"{folder}/version.dll"
                rows = [
                    event("writer", 100, "PROCESS", "CREATE", writer, 10, "writer-one"),
                    event("write", 110, "FILE", "CREATE", writer, 10, "writer-one", target=library),
                    sysmon_file_create("duplicate", 111, writer, 10, library),
                    event("loader", 120, "PROCESS", "CREATE", app, 20, "loader-one"),
                    event("load", 140, "MODULE", "LOAD", app, 20, "loader-one", target=library),
                ]
                ranking = detect_records(rows)
                self.assertEqual({rid for group in ranking.values() for _, rid in group},
                                 {"writer", "write", "duplicate", "loader", "load"})
                for pid in (10, 30):
                    with self.subTest(second_pid=pid):
                        competing = [
                            *rows,
                            event("second-writer", 105, "PROCESS", "CREATE", writer, pid, "writer-two"),
                            event("second-write", 112, "FILE", "WRITE", writer, pid, "writer-two", target=library),
                        ]
                        ranking = detect_records(competing)
                        self.assertEqual(ranking, detect_records(reversed(competing)))
                        self.assertEqual({rid for group in ranking.values() for _, rid in group}, independent_ids)

    def test_dll_load_requires_a_process_that_had_not_already_exited(self):
        app = "C:/Program Files/Example/app.exe"
        writer = "C:/Program Files/Example Installer/worker.exe"
        library = "C:/Program Files/Example/version.dll"
        rows = [
            event("writer", 100, "PROCESS", "CREATE", writer, 10, "writer-one"),
            event("write", 110, "FILE", "CREATE", writer, 10, "writer-one", target=library),
            event("loader", 120, "PROCESS", "CREATE", app, 20, "loader-one"),
            event("load", 140, "MODULE", "LOAD", app, 20, "loader-one", target=library),
        ]
        original = detect_records(rows)
        self.assertEqual({rid for group in original.values() for _, rid in group},
                         {"writer", "write", "loader", "load"})
        for instance, boot in (("loader-one", "boot-two"), ("other-instance", "boot-one")):
            with self.subTest(instance=instance, boot=boot):
                exit_row = event("exit", 130, "PROCESS", "TERMINATE", app, 20, instance, boot=boot)
                self.assertEqual(detect_records([exit_row, *rows]), original)
        exit_row = event("exit", 130, "PROCESS", "TERMINATE", app, 20, "loader-one")
        self.assertEqual(detect_records([exit_row, *rows]), {})
        skewed_exit = event("exit", 139, "PROCESS", "TERMINATE", app, 20, "loader-one")
        ranking = detect_records([skewed_exit, *rows])
        self.assertEqual({rid for _, rid in ranking["TA0005"]}, {rid for _, rid in original["TA0005"]})

    def test_script_reference_disambiguates_parent_and_destination(self):
        shell = "C:/Windows/System32/cmd.exe"
        source = "C:/Users/anon/Downloads/launcher.exe"
        target = "C:/Workspace/Jobs/report.cmd"
        rows = [
            event("shell", 100, "PROCESS", "CREATE", shell, 10, "shell-one", parent=source,
                  command="cmd /c C:/Users/anon/Downloads/setup.cmd"),
            event("write", 110, "FILE", "CREATE", shell, 10, "shell-one", target=target),
            event("other-path", 115, "PROCESS", "CREATE", shell, 19, "shell-two", parent=shell, ppid=10,
                  actor="shell-one", command="cmd /c C:/Another/Jobs/report.cmd"),
            event("different-parent", 120, "PROCESS", "CREATE", shell, 20, "shell-three", parent=shell,
                  ppid=10, actor="other-parent", command=f"cmd /c {target}"),
            event("execution", 130, "PROCESS", "CREATE", shell, 21, "shell-four", parent=shell, ppid=10,
                  actor="shell-one", command=f"cmd /c {target}"),
        ]
        result = detect_records(rows)
        self.assertEqual({rid for _, rid in result["TA0002"]}, {"shell", "write", "execution"})
