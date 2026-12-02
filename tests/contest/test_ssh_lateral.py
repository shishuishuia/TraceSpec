"""Verify SSH attribution through the Linux detector's independent evidence gate."""

import unittest

from tracespec.contest.detectors.linux import LinuxEvidence
from tracespec.contest.detectors.ssh_lateral import SshLateral


SOURCE = "source.example.test"
TARGET = "target.example.test"
PORT = 55201


def flow(detector, rid, host, direction, at, *, sport=PORT, dst="10.1.2.4", protocol="tcp"):
    detector.observe(rid, "data/collector", "ecar.json", {
        "object": "FLOW", "action": "CONNECT", "hostname": host, "timestamp_ms": at * 1000,
        "properties": {"direction": direction, "protocol": protocol, "src_ip": "10.1.2.3",
                       "src_port": sport, "dst_ip": dst, "dst_port": 22},
    })


def session(ssh, *, independent_activity=True):
    linux = LinuxEvidence()
    attrs = {"session_id": "45", "logon_id": "109"}

    def ecar(rid, obj, action, at, props, actor=""):
        linux.observe(rid, "data/process-export", "ecar.json", {
            "object": obj, "action": action, "timestamp_ms": at * 1000,
            "objectID": rid, "actorID": actor, "hostname": TARGET, "boot_id": "boot-one",
            "principal": "user.test", "properties": props,
        })

    raw = {"raw_text": f"<86>1 1970-01-01T00:00:30Z {TARGET} sshd-session 451 - - "
                       f"Accepted publickey for user.test from 10.1.2.3 port {PORT} ssh2"}
    for detector in (ssh, linux):
        detector.observe("accept", "data/auth-export", "syslog.log", raw)
    ecar("login", "USER_SESSION", "LOGIN", 30, {
        **attrs, "session_type": "ssh", "outcome": "success", "src_ip": "10.1.2.3", "src_port": PORT,
    })
    ecar("sshd", "PROCESS", "CREATE", 31, {**attrs, "image_path": "/usr/sbin/sshd"})
    ecar("shell", "PROCESS", "CREATE", 35, {
        **attrs, "image_path": "/bin/bash", "parent_image_path": "/usr/sbin/sshd",
    }, actor="sshd")
    if independent_activity:
        stage = "/tmp/telemetry-fixture"
        ecar("written", "FILE", "CREATE", 56, {"image_path": "/bin/bash", "file_path": stage}, actor="shell")
        ecar("executed", "PROCESS", "CREATE", 57, {
            **attrs, "image_path": stage, "parent_image_path": "/bin/bash",
        }, actor="shell")
    return {rid for _, _, rid in linux.matches()}


class SshLateralTests(unittest.TestCase):
    def test_exact_transport_activates_when_linux_verifies_same_session_activity(self):
        ssh = SshLateral()
        flow(ssh, "out", SOURCE, "outbound", 27)
        flow(ssh, "in", TARGET, "inbound", 28)
        self.assertEqual(list(ssh.matches(session(ssh, independent_activity=False))), [])

        ssh = SshLateral()
        flow(ssh, "out", SOURCE, "outbound", 27)
        flow(ssh, "in", TARGET, "inbound", 28)
        selected = session(ssh)
        self.assertIn("accept", selected)
        self.assertEqual({(tactic, rid) for tactic, _, rid in ssh.matches(selected)},
                         {("TA0008", "accept"), ("", "out"), ("", "in")})

    def test_missing_mismatched_and_ambiguous_connections_abstain(self):
        for host, options in ((TARGET, {}), (TARGET.split(".", 1)[0], {}), (SOURCE, {"sport": PORT + 1}),
                              (SOURCE, {"dst": "10.1.2.5"}), (SOURCE, {"protocol": "udp"})):
            with self.subTest(host=host, options=options):
                ssh = SshLateral()
                flow(ssh, "in", TARGET, "inbound", 28)
                selected = session(ssh)
                self.assertEqual(list(ssh.matches(selected)), [])
                flow(ssh, "out", host, "outbound", 27, **options)
                self.assertEqual(list(ssh.matches(selected)), [])

        ssh = SshLateral()
        flow(ssh, "in", TARGET, "inbound", 28)
        flow(ssh, "out", SOURCE, "outbound", 27)
        flow(ssh, "ambiguous", "another.example.test", "outbound", 28)
        self.assertEqual(list(ssh.matches(session(ssh))), [])
