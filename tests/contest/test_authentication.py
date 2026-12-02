"""Exercise password-spray correlation and controls in independent fixtures."""

from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET

from tracespec.contest import predict


def ssh(rid, at, account, accepted=False, *, host="node.lan", peer="192.0.2.15"):
    stamp = datetime.fromtimestamp(at, timezone.utc).isoformat()
    outcome = "Accepted" if accepted else "Failed"
    text = f"<38>1 {stamp} {host} sshd 300 - - {outcome} password for {account} from {peer} port 41800 ssh2"
    return rid, "data/central/syslog.log", 1, {"raw_text": text}


def windows(rid, at, account, accepted=False, *, channel="10", status="0xc000006a"):
    event = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-Security-Auditing")
    ET.SubElement(system, "EventID").text = "4624" if accepted else "4625"
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(at, timezone.utc).isoformat())
    ET.SubElement(system, "Computer").text = "workstation.lan"
    data = ET.SubElement(event, "EventData")
    fields = {"LogonType": channel, "TargetUserName": account, "TargetDomainName": "LAB",
              "IpAddress": "::ffff:192.0.2.15" if accepted else "192.0.2.15", "SubStatus": status}
    for key, value in fields.items():
        ET.SubElement(data, "Data", Name=key).text = value
    return rid, "data/central/windows_event_security.xml", 1, {"raw_text": ET.tostring(event, encoding="unicode")}


class AuthenticationEvidenceTests(unittest.TestCase):
    def analyze(self, rows):
        return predict(reversed(rows), {row[0] for row in rows})

    def test_ssh_requires_multiple_distinct_accounts_and_matching_success(self):
        failed = [ssh(f"deny-{i}", 100 + i, account)
                  for i, account in enumerate(("alex", "berry", "charlie", "drew"))]
        controls = [
            ssh("other-host", 110, "alex", True, host="other.lan"),
            ssh("other-peer", 110, "alex", True, peer="192.0.2.16"),
            ssh("too-late", 400, "alex", True),
            ssh("other-account", 110, "someone-else", True),
        ]
        self.assertEqual(self.analyze(failed + controls)["physical_id_set"], [])
        result = self.analyze(failed + controls + [ssh("accepted", 110, "alex", True)])
        self.assertEqual(result["physical_id_set"], ["accepted", "deny-0", "deny-1", "deny-2", "deny-3"])
        self.assertEqual(result["ta_physical_ids"]["TA0006"][0], "deny-0")
        retries = [ssh(f"retry-{i}", 100 + i, "alex") for i in range(12)]
        self.assertEqual(self.analyze(retries + [ssh("accepted", 120, "alex", True)])["physical_id_set"], [])

    def test_windows_distinguishes_password_result_and_logon_channel(self):
        failed = [windows(f"fail-{i}", 200 + i, name)
                  for i, name in enumerate(("alex", "berry", "charlie"))]
        non_password = windows("policy-error", 204, "drew", status="0xc000006f")
        good = windows("sign-in", 210, "ALEX", True)
        self.assertEqual(self.analyze(failed + [non_password, good])["physical_id_set"], [])
        fourth = windows("fail-3", 204, "drew")
        different_channel = windows("separate-sign-in", 208, "alex", True, channel="3")
        result = self.analyze(failed + [fourth, non_password, good, different_channel])
        self.assertEqual(result["physical_id_set"], ["fail-0", "fail-1", "fail-2", "fail-3", "sign-in"])
