import unittest
from datetime import datetime, timezone
from html import escape

from tracespec.contest.detectors.dns_process import DnsProcessEvidence


GUID = "{00112233-4455-6677-8899-aabbccddeeff}"
OTHER_GUID = "{10112233-4455-6677-8899-aabbccddeeff}"
HOST = "endpoint.example.test"
IMAGE = "C:\\Users\\reader\\AppData\\Local\\Temp\\viewer.exe"
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
EXPLORER = "C:\\Windows\\explorer.exe"
PUBLIC_IP = "8.8.4.4"


def event(detector, rid, event_id, at, fields, *, host=HOST, guid=GUID, pid="101", image=IMAGE,
          provider="Microsoft-Windows-Sysmon", directory="data/export"):
    instant = datetime.fromtimestamp(at, tz=timezone.utc)
    fields = {"UtcTime": instant.strftime("%Y-%m-%d %H:%M:%S.%f"), "Image": image,
              "ProcessGuid": guid, "ProcessId": pid, **fields}
    data = "".join(f'<Data Name="{name}">{escape(value)}</Data>' for name, value in fields.items())
    detector.observe(rid, directory, "windows_event_sysmon.xml", {
        "raw_text": f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                    f'<System><Provider Name="{provider}"/><EventID>{event_id}</EventID>'
                    f'<TimeCreated SystemTime="{instant.isoformat()}"/><Computer>{host}</Computer></System>'
                    f"<EventData>{data}</EventData></Event>",
    })


def hits(detector):
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class DnsProcessTests(unittest.TestCase):
    def route(self, *, parent=OFFICE, status="0", answer=PUBLIC_IP, destination=PUBLIC_IP, connect_at=26,
              connect_guid=GUID, connect_host=HOST, connect_pid="101", image=IMAGE, initiated="true",
              provider="Microsoft-Windows-Sysmon", port="443"):
        detector = DnsProcessEvidence()
        event(detector, "birth", 1, 16, {"ParentImage": parent}, image=image)
        event(detector, "query", 22, 20,
              {"QueryName": "service.example.test.", "QueryStatus": status,
               "QueryResults": f"type: 5 fixture.example.test;::ffff:{answer};"},
              image=image, provider=provider, directory="data/dns")
        event(detector, "connection", 3, connect_at,
              {"Initiated": initiated, "Protocol": "tcp", "DestinationIp": destination, "DestinationPort": port},
              image=image, guid=connect_guid, host=connect_host, pid=connect_pid, directory="data/flows")
        return detector

    def test_successful_query_matches_resolved_address_and_same_process_after_risky_birth(self):
        self.assertEqual(hits(self.route()), {("", "birth"), ("", "query"), ("TA0011", "connection")})
        downloaded = "C:\\Users\\reader\\Downloads\\viewer.exe"
        self.assertEqual(hits(self.route(image=downloaded)),
                         {("", "birth"), ("", "query"), ("TA0011", "connection")})

    def test_ordinary_resolution_or_unlinked_answer_is_not_command_channel_evidence(self):
        cases = (
            {"parent": EXPLORER}, {"image": "C:\\Program Files\\Viewer\\viewer.exe"}, {"status": "9003"},
            {"connect_at": 19}, {"connect_at": 80}, {"connect_guid": OTHER_GUID},
            {"connect_host": "different.example.test"}, {"connect_pid": "202"},
            {"destination": "1.1.1.1"}, {"initiated": "false"}, {"port": "53"}, {"provider": "Custom-Windows-Log"},
        )
        for controls in cases:
            with self.subTest(controls=controls):
                self.assertFalse(hits(self.route(**controls)))

    def test_process_end_or_domain_ambiguity_prevents_matching(self):
        ended = self.route()
        event(ended, "stop", 5, 24, {})
        self.assertFalse(hits(ended))
        ambiguous = self.route()
        event(ambiguous, "another-query", 22, 24,
              {"QueryName": "other.example.test", "QueryStatus": "0", "QueryResults": f"{PUBLIC_IP};"})
        self.assertFalse(hits(ambiguous))
        reused = self.route()
        event(reused, "other-birth", 1, 11, {"ParentImage": OFFICE})
        self.assertFalse(hits(reused))

    def test_repeated_unusual_queries_require_three_observed_connections(self):
        detector = DnsProcessEvidence()
        event(detector, "birth", 1, 10, {"ParentImage": EXPLORER})
        for index, address in enumerate(("8.8.8.8", "1.1.1.1", "9.9.9.9")):
            at = 20 + index * 7
            event(detector, f"dns-{index}", 22, at, {"QueryName": f"serviceobservationmarker{index}.example.test",
                  "QueryStatus": "0", "QueryResults": f"{address};"})
            if index == 2:
                self.assertFalse(hits(detector))
            event(detector, f"flow-{index}", 3, at + 1,
                  {"Initiated": "true", "Protocol": "tcp", "DestinationIp": address, "DestinationPort": "443"})
        self.assertEqual(hits(detector), {("", "birth")} | {("", f"dns-{index}") for index in range(3)}
                         | {("TA0011", f"flow-{index}") for index in range(3)})
