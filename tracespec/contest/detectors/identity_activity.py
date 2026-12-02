"""Correlate remote Windows sessions and privileged identities with endpoint activity."""

from collections import defaultdict
from dataclasses import dataclass
from math import isfinite
import re
from xml.etree import ElementTree as ET

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .windows_xml import event_tree
from .authentication import remote_address
from .persistence import SECURITY, STAGING_PATH, SYSMON, executable_path


EVENT_ID = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*(\d+)\s*</")
SECURITY_PROVIDER = "microsoft-windows-security-auditing"
SYSMON_PROVIDER = "microsoft-windows-sysmon"
RDP_PORT = "3389"
DESTINATION_PORT = re.compile(r'<(?:\w+:)?Data\b[^>]*\bName=["\x27](?:DestinationPort|DestPort)["\x27][^>]*>\s*3389\s*</')
RDP_WINDOW = 120
POST_LOGON_WINDOW = 300
GROUP_WINDOW = 1800
SKEW_SECONDS = 5
ACCOUNT_SID = re.compile(r"s-1-(?:\d+-)+\d+")
ADMIN_GROUP = re.compile(r"(?:s-1-5-32-544|s-1-5-21-(?:\d+-){3}(?:512|519))")
ADD_EVENTS = {"4728", "4732", "4756"}
REMOVE_EVENTS = {"4729", "4733", "4757"}
ORIGIN_IMAGES = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                 "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "w3wp.exe", "wmiprvse.exe"}


@dataclass(frozen=True, slots=True)
class EvidenceRow:
    rid: str
    at: float
    scope: tuple[str, str]


@dataclass(frozen=True, slots=True)
class Login:
    row: EvidenceRow
    sid: str
    peer: str
    sport: str
    remote: bool


@dataclass(frozen=True, slots=True)
class Membership:
    row: EvidenceRow
    sid: str
    group: str


def parse_windows_event(rid, directory, filename, raw, supported):
    """Check envelope, provider, format, recorded host and event ID."""
    if filename not in supported:
        return None
    text = raw.get("raw_text")
    match = EVENT_ID.search(text) if isinstance(text, str) else None
    if not match or match[1] not in supported[filename] or "<!DOCTYPE" in text:
        return None
    if match[1] in {"3", "5156"} and not DESTINATION_PORT.search(text):
        return None
    try:
        root = event_tree(text)
        if root.tag.rsplit("}", 1)[-1] != "Event":
            return None
        system = root.find("./{*}System")
        if system is None or (system.findtext("./{*}EventID") or "").strip() != match[1]:
            return None
        provider = system.find("./{*}Provider")
        expected = SECURITY_PROVIDER if filename == SECURITY else SYSMON_PROVIDER
        time = system.find("./{*}TimeCreated")
        if provider is None or provider.get("Name", "").casefold() != expected or time is None:
            return None
        at = timestamp(time.get("SystemTime")).timestamp()
    except (ET.ParseError, ValueError, OverflowError, OSError):
        return None
    scope = endpoint_scope(directory, system.findtext("./{*}Computer"))
    if not scope[1]:
        return None
    fields = {field.get("Name"): field.text or "" for field in root.findall("./{*}EventData/{*}Data")}
    return match[1], EvidenceRow(rid, at, scope), fields


def ecar_time_ms(raw):
    stamp = raw.get("timestamp_ms")
    if type(stamp) not in (int, float):
        return None
    try:
        at = stamp / 1000
    except OverflowError:
        return None
    return at if isfinite(at) else None


def _sid(value):
    value = (value or "").strip().casefold()
    return value if ACCOUNT_SID.fullmatch(value) and value not in {"s-1-0-0", "s-1-5-18"} else ""


def _positive(value, maximum=None):
    if type(value) not in (int, str):
        return ""
    text = str(value).strip().casefold()
    try:
        number = int(text, 16 if text.startswith("0x") else 10)
    except ValueError:
        return ""
    return str(number) if number > 0 and (maximum is None or number <= maximum) else ""


def _peer(value):
    address = remote_address(value) if isinstance(value, str) else None
    return str(address) if address is not None else ""


def _normal_path(value):
    return value.strip().strip('"').replace("\\", "/").casefold() if isinstance(value, str) else ""


def _distinct_hosts(left, right):
    if left == right:
        return False
    # An unresolved short name may still be an alias of the other endpoint.
    short, full = sorted((left[1], right[1]), key=len)
    return "." in short or full.split(".", 1)[0] != short


class IdentityActivity:
    """Require observed transport and session identity before attributing lateral activity."""

    _EVENTS = {SECURITY: {"4624", "4634", "4672", "4688", "5156"} | ADD_EVENTS | REMOVE_EVENTS,
               SYSMON: {"1", "3"}}

    def __init__(self, abnormal_process=None):
        self.abnormal_process = abnormal_process
        self.logins = defaultdict(list)
        self.sessions = defaultdict(list)
        self.logouts = defaultdict(list)
        self.activity = defaultdict(list)
        self.privileges = defaultdict(list)
        self.outgoing = defaultdict(list)
        self.incoming = defaultdict(list)
        self.additions = []
        self.removals = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            self._ecar_observe(rid, directory, raw)
            return
        parsed = parse_windows_event(rid, directory, filename, raw, self._EVENTS)
        if parsed is None:
            return
        code, row, fields = parsed
        if code == "4624":
            self._login(row, fields)
        elif code == "4634":
            session = _positive(fields.get("TargetLogonId"))
            if session:
                self.logouts[row.scope, session].append(row.at)
        elif code == "4672":
            session = _positive(fields.get("SubjectLogonId"))
            sid = _sid(fields.get("SubjectUserSid"))
            if session and sid:
                self.privileges[row.scope, session, sid].append(row)
        elif code in ADD_EVENTS | REMOVE_EVENTS:
            member, group = _sid(fields.get("MemberSid")), _sid(fields.get("TargetSid"))
            if member and ADMIN_GROUP.fullmatch(group):
                if code in ADD_EVENTS:
                    self.additions.append(Membership(row, member, group))
                else:
                    self.removals[member, group].append(row)
        elif code == "1":
            self._process(row, fields.get("LogonId"), "", fields.get("Image"),
                          fields.get("ParentImage"), fields.get("CommandLine"))
        elif code == "4688":
            target = _sid(fields.get("TargetUserSid"))
            session = fields.get("TargetLogonId") if target else fields.get("SubjectLogonId")
            self._process(row, session, target or _sid(fields.get("SubjectUserSid")),
                          fields.get("NewProcessName"), fields.get("ParentProcessName"), fields.get("CommandLine"))
        elif code == "3":
            direction = {"true": "outbound", "false": "inbound"}.get(fields.get("Initiated", "").casefold())
            self._flow(row, direction, fields.get("Protocol"), fields.get("SourceIp"), fields.get("SourcePort"),
                       fields.get("DestinationIp"), fields.get("DestinationPort"))
        elif code == "5156":
            direction = fields.get("Direction", "").strip().casefold()
            if direction in {"%%14592", "%%14593"}:
                direction = "inbound" if direction == "%%14592" else "outbound"
            self._flow(row, direction, fields.get("Protocol"), fields.get("SourceAddress"),
                       fields.get("SourcePort"), fields.get("DestAddress"), fields.get("DestPort"))

    def _ecar_observe(self, rid, directory, raw):
        kind = (raw.get("object"), raw.get("action"))
        if kind not in (("PROCESS", "CREATE"), ("FLOW", "CONNECT")):
            return
        props = raw.get("properties")
        if not isinstance(props, dict):
            return
        if kind == ("FLOW", "CONNECT") and str(props.get("dst_port")) != RDP_PORT:
            return
        at = ecar_time_ms(raw)
        scope = endpoint_scope(directory, raw.get("hostname"))
        if at is None or not scope[1]:
            return
        row = EvidenceRow(rid, at, scope)
        if kind == ("PROCESS", "CREATE"):
            self._process(row, props.get("logon_id"), "", props.get("image_path"),
                          props.get("parent_image_path"), props.get("command_line"))
        elif str(props.get("outcome") or "").casefold() in {"", "success", "allowed"}:
            self._flow(row, props.get("direction"), props.get("protocol"), props.get("src_ip"),
                       props.get("src_port"), props.get("dst_ip"), props.get("dst_port"))

    def _login(self, row, fields):
        kind = fields.get("LogonType")
        account = fields.get("TargetUserName", "").strip()
        session = _positive(fields.get("TargetLogonId"))
        sid = _sid(fields.get("TargetUserSid"))
        if not session:
            return
        self.sessions[row.scope, session].append(row.at)
        if not account or account == "-" or account.endswith("$") or kind not in {"2", "3", "10", "11"}:
            return
        peer = _peer(fields.get("IpAddress"))
        remote = row.scope[0] == "host" and kind == "10" and bool(peer)
        if sid or remote:
            self.logins[row.scope, session].append(
                Login(row, sid, peer, _positive(fields.get("IpPort"), 65535), remote),
            )

    def _process(self, row, session, sid, image, parent, command):
        session = _positive(session)
        image, parent = _normal_path(image), _normal_path(parent)
        if not session or not image:
            return
        elevated_origin = parent.rsplit("/", 1)[-1] in ORIGIN_IMAGES
        if STAGING_PATH.match(executable_path(image)) and elevated_origin:
            self.activity[row.scope, session].append((row, sid))
        elif self.abnormal_process and self.abnormal_process(str(command or ""), image, parent):
            self.activity[row.scope, session].append((row, sid))

    def _flow(self, row, direction, protocol, source, sport, target, dport):
        direction = str(direction).strip().casefold()
        if (row.scope[0] != "host" or str(protocol).casefold() not in {"tcp", "6"}
                or str(dport) != RDP_PORT or direction not in {"inbound", "outbound"}):
            return
        source, target, sport = _peer(source), _peer(target), _positive(sport, 65535)
        if not (source and target and sport) or source == target:
            return
        peers = source, sport, target
        if direction == "outbound":
            self.outgoing[peers].append(row)
        else:
            self.incoming[row.scope, source].append((row, peers))

    def _post_login(self, key, login):
        at = login.row.at
        bounds = [time for time in self.logouts.get(key, ()) if time >= at]
        bounds.extend(time for time in self.sessions[key] if time > at)
        lim = min(bounds, default=float("inf"))
        if self.sessions[key].count(at) != 1:
            return None
        return min((row for row, sid in self.activity.get(key, ())
                    if 0 <= row.at - at <= POST_LOGON_WINDOW and row.at < lim
                    and (not sid or not login.sid or sid == login.sid)),
                   key=lambda row: (row.at, row.rid), default=None)

    def _transport(self, login):
        received = login.row
        matches = defaultdict(list)
        for inbound, peers in self.incoming.get((received.scope, login.peer), ()):
            if not -SKEW_SECONDS <= received.at - inbound.at <= RDP_WINDOW:
                continue
            if login.sport and peers[1] != login.sport:
                continue
            for source in self.outgoing.get(peers, ()):
                if _distinct_hosts(source.scope, inbound.scope) and abs(source.at - inbound.at) <= SKEW_SECONDS:
                    matches[source.scope, peers].append((source, inbound))
        if len(matches) == 1:
            return min(next(iter(matches.values())),
                       key=lambda pair: (abs(pair[1].at - received.at), pair[0].rid, pair[1].rid))
        return None

    def matches(self):
        used_members = defaultdict(list)
        wanted = {row.sid for row in self.additions}
        for key, logins in self.logins.items():
            for login in logins:
                if not login.remote and login.sid not in wanted:
                    continue
                use = self._post_login(key, login)
                if use is None:
                    continue
                if login.sid in wanted:
                    used_members[login.sid].append((login, key[1], use))
                if login.remote:
                    transport = self._transport(login)
                    if transport:
                        yield "TA0008", .97, login.row.rid
                        for witness in (*transport, use):
                            yield "", .9, witness.rid
        for change in self.additions:
            local = change.group == "s-1-5-32-544"
            uses = [(login, session, process) for login, session, process in used_members.get(change.sid, ())
                    if 0 <= login.row.at - change.row.at <= GROUP_WINDOW
                    and (not local or login.row.scope == change.row.scope)]
            for login, session, process in sorted(uses, key=lambda use: (use[0].row.at, use[0].row.rid)):
                removals = self.removals.get((change.sid, change.group), ())
                if any(change.row.at <= row.at <= process.at and (not local or row.scope == change.row.scope)
                       for row in removals):
                    continue
                yield "TA0003", .95, change.row.rid
                yield "", .91, login.row.rid
                yield "", .9, process.rid
                for privilege in self.privileges.get((login.row.scope, session, change.sid), ()):
                    if login.row.at - SKEW_SECONDS <= privilege.at <= process.at:
                        yield "", .88, privilege.rid
                break
