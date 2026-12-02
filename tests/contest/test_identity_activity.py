"""Verify Windows identity and WMI correlations through raw evidence fixtures."""

from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET

from tracespec.contest.detectors.identity_activity import IdentityActivity
from tracespec.contest.detectors.persistence import SECURITY, SYSMON
from tracespec.contest.detectors.wmi_subscription import WmiSubscription


SOURCE = "endpoint-one.example.test"
TARGET = "endpoint-two.example.test"
USER = "S-1-5-21-100-200-300-1101"
OTHER_USER = "S-1-5-21-100-200-300-1102"
LOCAL_ADMINS = "S-1-5-32-544"
DOMAIN_ADMINS = "S-1-5-21-100-200-300-512"
STAGE = r"C:\Users\analyst\Downloads\Example Viewer.exe"
SHELL = r"C:\Windows\System32\cmd.exe"
WMI_HOST = r"C:\Windows\System32\wbem\WmiPrvSE.exe"


def xml_record(detector, rid, filename, event_id, at, fields, host=TARGET):
    root = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(root, "System")
    provider = "Microsoft-Windows-Sysmon" if filename == SYSMON else "Microsoft-Windows-Security-Auditing"
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "EventID").text = event_id
    ET.SubElement(system, "TimeCreated", SystemTime=datetime.fromtimestamp(at, timezone.utc).isoformat())
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(root, "EventData")
    for name, value in fields.items():
        ET.SubElement(data, "Data", Name=name).text = value
    detector.observe(rid, "data/shared-export", filename, {"raw_text": ET.tostring(root, encoding="unicode")})


def login(detector, *, sid=USER, session="0x105", logon_type="10", sport="32451"):
    xml_record(detector, "login", SECURITY, "4624", 120, {
        "TargetUserName": "analyst",
        "TargetUserSid": sid,
        "TargetLogonId": session,
        "LogonType": logon_type,
        "IpAddress": "::ffff:10.0.2.9",
        "IpPort": sport,
    })


def activity(detector, *, sid=USER, session="0x105", image=STAGE, at=150, parent=SHELL):
    xml_record(detector, "activity", SECURITY, "4688", at, {
        "NewProcessName": image,
        "ParentProcessName": parent,
        "TargetLogonId": session,
        "TargetUserSid": sid,
        "SubjectLogonId": "0x3e7",
    })


def inbound(detector):
    xml_record(detector, "inbound", SYSMON, "3", 117, {
        "Protocol": "tcp", "Initiated": "false",
        "SourceIp": "10.0.2.9", "SourcePort": "32451",
        "DestinationIp": "10.0.2.10", "DestinationPort": "3389",
    })


def outbound(detector, *, host=SOURCE, target="10.0.2.10", flow_id="outbound"):
    detector.observe(flow_id, "data/source-export", "ecar.json", {
        "object": "FLOW", "action": "CONNECT", "hostname": host, "timestamp_ms": 116_000,
        "properties": {"direction": "outbound", "protocol": "tcp", "src_ip": "10.0.2.9",
                       "src_port": 32451, "dst_ip": target, "dst_port": 3389},
    })


def group_change(detector, *, code="4732", rid="add", group=LOCAL_ADMINS, host=TARGET, at=91):
    xml_record(detector, rid, SECURITY, code, at, {"TargetSid": group, "MemberSid": USER}, host=host)


def wmi_registration(detector, *, destination=STAGE, consumer="DiagnosticViewer"):
    xml_record(detector, "filter", SYSMON, "19", 100, {
        "Operation": "Created", "EventNamespace": "root\\cimv2",
        "Name": "DiagnosticFilter", "Query": "observed query",
    })
    xml_record(detector, "consumer", SYSMON, "20", 110, {
        "Operation": "Created", "Name": "DiagnosticViewer",
        "Type": "CommandLineEventConsumer", "Destination": destination,
    })
    wmi_binding(detector, "binding", 120, consumer=consumer)


def wmi_binding(detector, rid, at, *, operation="Created", consumer="DiagnosticViewer"):
    xml_record(detector, rid, SYSMON, "21", at, {
        "Operation": operation,
        "Filter": r'"__EventFilter.Name=\"DiagnosticFilter\""',
        "Consumer": f'root\\subscription:CommandLineEventConsumer.Name="{consumer}"',
    })


def ids(detector):
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class RemoteSessionTests(unittest.TestCase):
    def test_lateral_session_uses_observed_distinct_source_and_exact_target_session(self):
        detector = IdentityActivity()
        activity(detector)
        login(detector)
        inbound(detector)
        self.assertEqual(ids(detector), set())
        outbound(detector)
        self.assertEqual(ids(detector), {("TA0008", "login"), ("", "outbound"),
                                         ("", "inbound"), ("", "activity")})

    def test_routine_and_conflicting_sessions_or_transport_do_not_supply_evidence(self):
        for logon, process, connection in (
            ({"logon_type": "2"}, {}, {}),
            ({"sport": "32452"}, {}, {}),
            ({}, {"session": "0x106"}, {}),
            ({}, {"sid": OTHER_USER}, {}),
            ({}, {"image": r"C:\Program Files\Company\Viewer.exe"}, {}),
            ({}, {}, {"host": TARGET}),
            ({}, {}, {"host": TARGET.split(".", 1)[0]}),
            ({}, {}, {"target": "10.0.2.111"}),
        ):
            with self.subTest(logon=logon, process=process, connection=connection):
                detector = IdentityActivity()
                login(detector, **logon)
                activity(detector, **process)
                inbound(detector)
                outbound(detector, **connection)
                self.assertEqual(ids(detector), set())

    def test_multiple_possible_source_hosts_and_observed_logout_block_join(self):
        detector = IdentityActivity()
        login(detector)
        activity(detector)
        inbound(detector)
        outbound(detector)
        self.assertIn(("TA0008", "login"), ids(detector))
        outbound(detector, host="another.example.test", flow_id="other-source")
        self.assertEqual(ids(detector), set())

        detector = IdentityActivity()
        login(detector)
        activity(detector)
        inbound(detector)
        outbound(detector)
        xml_record(detector, "logout", SECURITY, "4634", 130, {"TargetLogonId": "0x105"})
        self.assertEqual(ids(detector), set())


class GroupChangeTests(unittest.TestCase):
    def test_local_group_change_tracks_exact_sid_on_the_same_host(self):
        detector = IdentityActivity()
        group_change(detector)
        login(detector, logon_type="2")
        activity(detector)
        xml_record(detector, "privilege", SECURITY, "4672", 122,
                   {"SubjectUserSid": USER, "SubjectLogonId": "0x105"})
        self.assertEqual(ids(detector), {("TA0003", "add"), ("", "login"), ("", "activity"), ("", "privilege")})

    def test_domain_group_can_link_member_identity_across_hosts(self):
        detector = IdentityActivity()
        group_change(detector, code="4728", group=DOMAIN_ADMINS, host=SOURCE)
        login(detector, logon_type="2")
        activity(detector)
        self.assertEqual(ids(detector), {("TA0003", "add"), ("", "login"), ("", "activity")})

    def test_normal_provisioning_other_identity_and_revocation_stay_unresolved(self):
        for group, logon, process, revoke in (
            ({"host": SOURCE}, {}, {}, False),
            ({"group": "S-1-5-32-545"}, {}, {}, False),
            ({}, {"sid": OTHER_USER}, {"sid": OTHER_USER}, False),
            ({}, {}, {"image": r"C:\Program Files\Company\Viewer.exe"}, False),
            ({}, {}, {}, True),
        ):
            with self.subTest(group=group, logon=logon, process=process, revoke=revoke):
                detector = IdentityActivity()
                group_change(detector, **group)
                login(detector, logon_type="2", **logon)
                activity(detector, **process)
                if revoke:
                    group_change(detector, code="4733", rid="remove", at=135)
                self.assertEqual(ids(detector), set())


class WmiSubscriptionTests(unittest.TestCase):
    def test_matching_registration_and_provider_host_launch(self):
        detector = WmiSubscription()
        wmi_registration(detector, destination=f'"{STAGE}"')
        self.assertEqual(ids(detector), set())
        activity(detector, parent=WMI_HOST)
        self.assertEqual(ids(detector), {("TA0003", "binding"), ("", "filter"),
                                         ("", "consumer"), ("", "activity")})

    def test_unbound_routine_and_deleted_subscriptions_are_not_promoted(self):
        for destination, name, parent, remove in (
            (STAGE, "OtherConsumer", WMI_HOST, False),
            (STAGE, "DiagnosticViewer", SHELL, False),
            (STAGE, "DiagnosticViewer", WMI_HOST, True),
            (r"C:\Program Files\Company\Viewer.exe", "DiagnosticViewer", WMI_HOST, False),
        ):
            with self.subTest(destination=destination, name=name, parent=parent, remove=remove):
                detector = WmiSubscription()
                wmi_registration(detector, destination=destination, consumer=name)
                activity(detector, image=destination, parent=parent)
                if remove:
                    wmi_binding(detector, "delete", 140, operation="Deleted")
                self.assertEqual(ids(detector), set())
