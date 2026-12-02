import unittest
from datetime import datetime, timezone

from tracespec.contest.detectors.linux_controls import LinuxControls


HOST = "node.example.test"
IMAGE = "/var/tmp/unit-observer-fixture"
UNIT = "observer-fixture.service"
LINK = f"/etc/systemd/system/multi-user.target.wants/{UNIT}"
DEFINITION = f"/etc/systemd/system/{UNIT}"


def ecar(detector, rid, object_type, action, at, properties, *, actor="process-id", boot="boot-a", host=HOST):
    detector.observe(rid, "data/endpoint-export", "ecar.json", {
        "object": object_type, "action": action, "timestamp_ms": at * 1000, "hostname": host, "boot_id": boot,
        "objectID": actor, "actorID": actor, "properties": properties,
    })


def manager(detector, *, unit=UNIT, at=40, host=HOST, pid="1"):
    stamp = datetime.fromtimestamp(at, tz=timezone.utc).isoformat()
    detector.observe("activation", "data/syslog-export", "syslog.log", {
        "raw_text": f"<30>1 {stamp} {host} systemd {pid} - - Started {unit} - Observer Fixture."
    })


def hits(detector):
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class LinuxControlsTest(unittest.TestCase):
    def evidence(self, *, image=IMAGE, parent="/usr/bin/bash", path=LINK, action="CREATE",
                 definition=True, link_metadata=False, writer_boot="boot-a", actor="process-id"):
        detector = LinuxControls()
        ecar(detector, "birth", "PROCESS", "CREATE", 10, {"image_path": image, "parent_image_path": parent})
        if definition:
            ecar(detector, "unit-definition", "FILE", "WRITE", 20, {"image_path": image, "file_path": DEFINITION})
        ecar(detector, "registration", "FILE", action, 30, {
            "image_path": image, "file_path": path,
            **({"symlink_target": f"../{UNIT}"} if link_metadata else {}),
        }, boot=writer_boot, actor=actor)
        return detector

    def test_startup_registration_and_matching_manager_activation(self):
        detector = self.evidence()
        manager(detector)
        self.assertEqual(hits(detector), {
            ("TA0003", "registration"), ("TA0003", "unit-definition"), ("TA0003", "activation"), ("", "birth"),
        })
        verified_link = self.evidence(definition=False, link_metadata=True)
        manager(verified_link)
        self.assertEqual(hits(verified_link), {
            ("TA0003", "registration"), ("TA0003", "activation"), ("", "birth"),
        })

    def test_routine_package_changes_and_unverified_links_are_not_flagged(self):
        cases = (
            {"image": "/usr/bin/rpm"},
            {"parent": "/usr/bin/dpkg"},
            {"action": "READ"},
            {"path": DEFINITION},
            {"definition": False},
            {"writer_boot": "boot-b"},
            {"actor": "unseen-writer"},
        )
        for controls in cases:
            with self.subTest(controls=controls):
                detector = self.evidence(**controls)
                manager(detector)
                self.assertFalse(hits(detector))

    def test_activation_requires_same_host_unit_and_system_manager_within_window(self):
        cases = ({"unit": "other.service"}, {"at": 29}, {"at": 250}, {"host": "other.example.test"}, {"pid": "98"})
        for controls in cases:
            with self.subTest(controls=controls):
                detector = self.evidence()
                manager(detector, **controls)
                self.assertFalse(hits(detector))

    def test_reused_or_terminated_writer_cannot_own_the_registration(self):
        terminated = self.evidence()
        ecar(terminated, "exit", "PROCESS", "TERMINATE", 25, {})
        manager(terminated)
        self.assertFalse(hits(terminated))

        competing = self.evidence()
        ecar(competing, "registration-other", "FILE", "CREATE", 33, {
            "image_path": IMAGE, "file_path": LINK, "symlink_target": f"../{UNIT}",
        }, boot="boot-b")
        manager(competing)
        self.assertFalse(hits(competing))

        removed = self.evidence()
        ecar(removed, "unlink", "FILE", "DELETE", 35, {"file_path": LINK})
        manager(removed)
        self.assertFalse(hits(removed))
