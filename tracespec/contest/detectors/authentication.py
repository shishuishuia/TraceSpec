"""Correlate multi-account password failures with an observed successful login."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
import re
from xml.etree import ElementTree as ET

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .windows_xml import event_tree


SECURITY_ID = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*(462[45])\s*</")
SSHD_PASSWORD = re.compile(
    r"^<\d+>\d+ (?P<at>\S+) (?P<host>\S+) sshd \S+ - - "
    r"(?P<outcome>Accepted|Failed) password for (?:invalid user )?(?P<account>\S+) "
    r"from (?P<peer>\S+) port \d+(?:\s|$)"
)
REMOTE_LOGONS = {"3", "10"}
WRONG_PASSWORD = "0xc000006a"
WINDOW_SECONDS = 600
SUCCESS_DELAY = 120
MIN_ACCOUNTS = 4
MAX_EVIDENCE_ACCOUNTS = 6


@dataclass(frozen=True, slots=True)
class Login:
    rid: str
    at: float
    account: str
    success: bool


def remote_address(value):
    try:
        peer = ip_address(value)
    except ValueError:
        return None
    if isinstance(peer, IPv6Address) and peer.ipv4_mapped:
        peer = peer.ipv4_mapped
    if peer.is_loopback or peer.is_unspecified or peer.is_multicast or peer.is_link_local:
        return None
    return peer


def windows_login(text):
    event_id = SECURITY_ID.search(text)
    if not event_id or "<!DOCTYPE" in text:
        return None
    root = event_tree(text)
    system = root.find("./{*}System")
    if system is None or (system.findtext("./{*}EventID") or "").strip() != event_id[1]:
        return None
    provider = system.find("./{*}Provider")
    emitted = system.find("./{*}TimeCreated")
    if provider is None or emitted is None or provider.get("Name", "").casefold() != "microsoft-windows-security-auditing":
        return None
    fields = {node.get("Name"): node.text or "" for node in root.findall("./{*}EventData/{*}Data")}
    logon_type = fields.get("LogonType")
    account = fields.get("TargetUserName", "").strip().casefold()
    if logon_type not in REMOTE_LOGONS or not account or account == "-" or account.endswith("$"):
        return None
    success = event_id[1] == "4624"
    codes = {fields.get("Status", "").casefold(), fields.get("SubStatus", "").casefold()}
    if not success and WRONG_PASSWORD not in codes:
        return None
    domain = fields.get("TargetDomainName", "").strip().casefold()
    account = f"{domain}/{account}" if domain and domain != "-" else account
    return (system.findtext("./{*}Computer"), fields.get("IpAddress"), logon_type,
            emitted.get("SystemTime"), account, success)


class AuthenticationEvidence:
    def __init__(self):
        self.failures = defaultdict(list)
        self.successes = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename not in {"windows_event_security.xml", "syslog.log"}:
            return
        text = raw.get("raw_text")
        if not isinstance(text, str):
            return
        try:
            if filename == "windows_event_security.xml":
                parsed = windows_login(text)
                if parsed is None:
                    return
                host, address, channel, stamp, account, success = parsed
            else:
                match = SSHD_PASSWORD.match(text)
                if match is None:
                    return
                host, address, stamp, account = (match[name] for name in ("host", "peer", "at", "account"))
                channel, success = "ssh", match["outcome"] == "Accepted"
            peer = remote_address(address)
            if peer is None:
                return
            row = Login(rid, timestamp(stamp).timestamp(), account, success)
        except (ValueError, OverflowError, OSError, ET.ParseError):
            return
        collection = self.successes if row.success else self.failures
        collection[endpoint_scope(directory, host), peer, channel].append(row)

    def matches(self):
        for key, failures in self.failures.items():
            failures.sort(key=lambda row: (row.at, row.rid))
            times = [row.at for row in failures]
            for success in self.successes.get(key, ()):
                first = bisect_left(times, success.at - WINDOW_SECONDS)
                last = bisect_left(times, success.at)
                recent = {}
                for row in failures[first:last]:
                    recent[row.account] = row
                if len(recent) < MIN_ACCOUNTS or success.account not in recent:
                    continue
                same_account = recent.pop(success.account)
                if success.at - same_account.at > SUCCESS_DELAY:
                    continue
                yield "TA0006", .96, same_account.rid
                yield "", .91, success.rid
                witnesses = sorted(recent.values(), key=lambda row: (-row.at, row.rid))
                for row in witnesses[:MAX_EVIDENCE_ACCOUNTS - 1]:
                    yield "TA0006", .91, row.rid
