"""Behavioral evidence from official eCAR, Windows, shell and HTTP records."""

from base64 import b64decode
from binascii import Error as Base64Error
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from math import isfinite
import re
from urllib.parse import unquote
from xml.etree import ElementTree

from ..scope import endpoint_scope
from .authentication import AuthenticationEvidence
from .data_transfer import DataTransferEvidence
from .dns_process import DnsProcessEvidence
from .identity_activity import IdentityActivity
from .linux import LinuxEvidence
from .linux_controls import LinuxControls
from .masquerade import WindowsMasquerade
from .network_activity import NetworkActivityEvidence
from .persistence import SECURITY, SYSMON, WindowsPersistence
from .process_activity import WindowsProcessActivity
from .ssh_lateral import SshLateral
from .staging import WindowsStaging
from .web_activity import WebActivity
from .windows_xml import event_tree
from .wmi_subscription import WmiSubscription


def path_key(value):
    path = str(value or "").strip(' \t"').replace("\\", "/").casefold()
    if path.startswith("//?/unc/"):
        return "//" + path[8:]
    return path[4:] if path.startswith(("//?/", "/??/")) else path


def basename(path):
    return path.rsplit("/", 1)[-1]


def user_drop(path):
    return any(part in path for part in ("/downloads/", "/appdata/local/temp/", "/users/public/",
                                          "/windows/temp/", "/tmp/", "/dev/shm/", "/var/tmp/"))


SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
          "bash", "sh", "dash", "python", "python3"}
WEB_PARENTS = {"w3wp.exe", "httpd", "apache2", "nginx", "php-fpm"}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SYSTEM_DLLS = {"version.dll", "windowscodecs.dll", "winhttp.dll", "wininet.dll", "dbghelp.dll",
               "cryptbase.dll", "dwmapi.dll", "wtsapi32.dll", "secur32.dll", "netapi32.dll"}
SCRIPT_SUFFIXES = (".bat", ".cmd", ".js", ".ps1", ".vbs", ".wsf")
COLLECTOR_SKEW_SECONDS = 2
INTERACTIVE_LOGONS = {"2", "10", "11", "12"}
SERVICE_SESSIONS = {"996", "997", "999"}
WINDOWS_PATH = re.compile(r"^(?:[a-z]:/|//)")
SYSTEM_LIBRARY_PATH = re.compile(r"^[a-z]:/windows/(?:system32|syswow64|winsxs)/")
ENCODED = re.compile(r"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{8,32768})(?:['\"\s]|$)")
AUDIT_REMOVAL = re.compile(r"%%(?:8448|8450)(?!\d)|\b(?:success|failure) removed\b", re.IGNORECASE)
AUDIT_POLICY_WINDOW = 45
RESOURCE_COPY_WINDOW = 180
COPY_PATH = r'(?:"[a-z]:/[^"\x00-\x1f:%!^&|<>+*?]+"|[a-z]:/[^"\s:%!^&|<>+*?]+)'
COPY_COMMAND = re.compile(
    r'(?P<quote>"?)(?P<shell>[a-z]:/windows/system32/cmd\.exe|cmd(?:\.exe)?)(?P=quote)'
    r'[ \t]+(?:/[ds][ \t]+)*/c[ \t]+copy[ \t]+(?:/[by][ \t]+)*'
    rf'(?P<source>{COPY_PATH})[ \t]+(?P<target>{COPY_PATH})'
)


def audit_policy_change(command, image):
    if basename(image) not in {"auditpol.exe", "auditpol"}:
        return False
    command = command.casefold()
    return bool(re.search(r"(?:^|\s)/clear(?:\s|$)", command)
                or (re.search(r"(?:^|\s)/set(?:\s|$)", command)
                    and re.search(r"(?:^|\s)/(?:success|failure):disable(?:\s|$)", command)))


def command_signal(command, image="", parent=""):
    """Use executable/argument pairs. Encoded administrative queries occur in normal logs."""
    cmd = command.casefold().replace("\\", "/")
    executable = basename(image)
    if executable in {"powershell.exe", "pwsh.exe", "powershell", "pwsh"}:
        encoded = ENCODED.search(command)
        if encoded:
            try:
                cmd += " " + b64decode(encoded[1], validate=True).decode("utf-16-le").casefold().replace("\\", "/")
            except (UnicodeError, Base64Error):
                pass
    if (re.search(r"\b(?:sekurlsa::|lsadump::|invoke-mimikatz\b|secretsdump(?:\.py)?\s)", cmd)
            or re.search(r"\breg(?:\.exe)?\s+save\s+[\"']?(?:hklm|hkey_local_machine)/(?:sam|security)\b", cmd)
            or ("lsass" in cmd and (("comsvcs" in cmd and "minidump" in cmd)
                                   or ("procdump" in cmd and "-ma" in cmd)))):
        return "TA0006", .98
    if (re.search(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s+[\w-]", cmd)
            or re.search(r"\bset-mppreference\b.*-disablerealtimemonitoring\s+(?:\$?true|1)\b", cmd)
            or re.search(r"\bauditpol(?:\.exe)?\s+/clear\b", cmd)):
        return "TA0112", .99
    if re.search(r"\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete)\b", cmd):
        return "TA0040", .98
    if (re.search(r"\bschtasks(?:\.exe)?\b.*?/create\b", cmd)
            and any(word in cmd for word in ("/appdata/local/temp/", "/downloads/", " -enc ", "http://", "https://"))):
        return "TA0003", .96
    if re.search(r"\bwmic(?:\.exe)?\b.*?/node:.*?\bprocess\s+call\s+create\b", cmd):
        return "TA0008", .96
    if ((re.search(r"\b(?:curl|wget)\b.*?https?://.*?\|\s*(?:/bin/)?(?:ba)?sh\b", cmd))
            or (any(word in cmd for word in ("downloadstring", "invoke-webrequest", "downloadfile"))
                and re.search(r"\b(?:iex|invoke-expression)\b", cmd))):
        return "TA0002", .97
    if executable in SHELLS and basename(parent) in WEB_PARENTS | OFFICE_PARENTS:
        if re.search(r"(?:\s(?:/c|-c|-enc|-encodedcommand)\b|\.(?:ps1|vbs|cmd|bat)\b)", cmd):
            return "TA0002", .94
    if executable in SHELLS and user_drop(parent) and user_drop(cmd):
        if re.search(r"\.(?:cmd|ps1|bat|vbs|js)(?:\W|$)", cmd):
            return "TA0002", .95
    return None


@dataclass(slots=True)
class Telemetry:
    kind: str
    when: float | None
    image: str
    parent: str
    target: str
    command: str
    pid: str
    parent_pid: str = ""
    instance: str = ""
    session: str = ""
    boot: str = ""
    parent_instance: str = ""
    host: str = ""
    signature: bool | None = None
    exit_success: bool = False


def clock_value(value, milliseconds=False):
    try:
        if milliseconds:
            stamp = float(value) / 1000
            return stamp if isfinite(stamp) else None
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return (stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, TypeError, OSError, OverflowError):
        return None


def pid_key(value):
    try:
        number = int(str(value), 16 if str(value).lower().startswith("0x") else 10)
        return str(number) if number > 0 else ""
    except (ValueError, TypeError):
        return ""


def guid_key(value):
    key = str(value or "").strip("{} ").casefold()
    return key if key and set(key) - {"0", "-"} else ""


def signature_status(signed, status):
    value = str(signed).casefold().strip()
    state = str(status).casefold().strip()
    if value == "false" or state in {"invalid", "revoked", "baddigest"}:
        return False
    if value == "true" and state == "valid":
        return True
    return None


ECAR_KINDS = {
    ("PROCESS", "CREATE"): "process", ("MODULE", "LOAD"): "load", ("FILE", "CREATE"): "write",
    ("FILE", "WRITE"): "write", ("REGISTRY", "MODIFY"): "registry", ("PROCESS", "TERMINATE"): "end",
    ("FILE", "READ"): "read", ("USER_SESSION", "LOGIN"): "login",
}
XML_KINDS = {"1": "process", "4688": "process", "7": "load", "11": "write",
             "13": "registry", "1102": "audit_clear", "5": "end", "4689": "end", "4624": "login",
             "4719": "audit_reduced"}
XML_ID = re.compile(r"<(?:\w+:)?EventID\b[^>]*>\s*(\d+)\s*</")


def endpoint_event(filename, raw):
    if filename == "ecar.json":
        object_type, action = raw.get("object"), raw.get("action")
        if not isinstance(object_type, str) or not isinstance(action, str):
            return None
        kind = ECAR_KINDS.get((object_type, action))
        props = raw.get("properties")
        if not kind or not isinstance(props, dict):
            return None
        if kind == "login" and (props.get("outcome") != "success"
                                or str(props.get("logon_type")) not in INTERACTIVE_LOGONS):
            return None
        target = props.get("registry_key") if kind == "registry" else props.get("file_path")
        detail = props.get("registry_value") if kind == "registry" else props.get("command_line")
        instance = raw.get("objectID") if kind in {"process", "end"} else raw.get("actorID")
        return Telemetry(kind, clock_value(raw.get("timestamp_ms"), True), path_key(props.get("image_path")),
                         path_key(props.get("parent_image_path")), path_key(target),
                         str(detail or ""), pid_key(raw.get("pid")), pid_key(raw.get("ppid")),
                         str(instance or ""), pid_key(props.get("logon_id")), str(raw.get("boot_id") or ""),
                         str(raw.get("actorID") or "") if kind == "process" else "",
                         host=raw.get("hostname"), signature=signature_status(
                             props.get("signed"), props.get("signature_status")) if kind == "load" else None)
    text = raw.get("raw_text")
    if not isinstance(text, str) or "<!DOCTYPE" in text:
        return None
    match = XML_ID.search(text)
    if not match or match[1] not in XML_KINDS:
        return None
    try:
        root = event_tree(text)
    except ElementTree.ParseError:
        return None
    if root.findtext("./{*}System/{*}EventID", "").strip() != match[1]:
        return None
    provider = root.find("./{*}System/{*}Provider")
    security = match[1] in {"4624", "4688", "4689", "1102", "4719"}
    expected = "microsoft-windows-security-auditing" if security else "microsoft-windows-sysmon"
    if provider is None or provider.get("Name", "").casefold() != expected:
        return None
    values = {node.get("Name"): node.text or "" for node in root.findall("./{*}EventData/{*}Data")}
    if match[1] == "4624" and values.get("LogonType") not in INTERACTIVE_LOGONS:
        return None
    if match[1] == "4719" and not AUDIT_REMOVAL.search(values.get("AuditPolicyChanges", "")):
        return None
    time = root.find("./{*}System/{*}TimeCreated")
    return Telemetry(XML_KINDS[match[1]], clock_value(time.get("SystemTime")) if time is not None else None,
                     path_key(values.get("Image") or values.get("NewProcessName") or values.get("ProcessName")),
                     path_key(values.get("ParentImage") or values.get("ParentProcessName")),
                     path_key(values.get("ImageLoaded") or values.get("TargetFilename") or values.get("TargetObject")),
                     values.get("Details") or values.get("CommandLine", ""),
                     pid_key(values.get("NewProcessId" if match[1] == "4688" else "ProcessId")),
                     pid_key(values.get("ProcessId" if match[1] == "4688" else "ParentProcessId")),
                     guid_key(values.get("ProcessGuid")),
                     pid_key(values.get("LogonId") or values.get("TargetLogonId") or values.get("SubjectLogonId")),
                     parent_instance=guid_key(values.get("ParentProcessGuid")),
                     host=root.findtext("./{*}System/{*}Computer"),
                     signature=signature_status(values.get("Signed"), values.get("SignatureStatus"))
                     if match[1] == "7" else None,
                     exit_success=match[1] == "4689" and bool(re.fullmatch(
                         r"(?:0x)?0+", values.get("Status", "").strip().casefold())))


@dataclass(slots=True)
class EndpointObservation:
    rid: str
    source: str
    event: Telemetry


def copy_paths(event: Telemetry) -> tuple[str, str] | None:
    """Read the two literal paths of a standalone cmd copy from telemetry."""
    if not event.image.endswith(":/windows/system32/cmd.exe"):
        return None
    match = COPY_COMMAND.fullmatch(event.command.replace("\\", "/").casefold().strip(" \t"))
    if match is None:
        return None
    shell = match["shell"]
    if ":" in shell and shell != event.image:
        return None
    source, target = (match[name].strip('"') for name in ("source", "target"))
    if any(not part or part.endswith((".", " ")) for path in (source, target) for part in path[3:].split("/")):
        return None
    return source, target


def copy_context(scope, event, source):
    return scope, event.parent_instance, event.parent_pid, event.parent, event.session, source.rpartition("/")[0]


def corroborated_copy(launch, paths, births, exits):
    """Require both Windows collectors to agree on the copy process and its exit."""
    event = launch.event
    sysmon_exits = [row for row in exits if row.source == SYSMON and row.event.instance == event.instance]
    if len(sysmon_exits) != 1:
        return ()
    ended = sysmon_exits[0]
    if not 0 <= ended.event.when - event.when <= RESOURCE_COPY_WINDOW:
        return ()
    windows_births = [row for row in births if event.when - COLLECTOR_SKEW_SECONDS <= row.event.when
                      <= ended.event.when + COLLECTOR_SKEW_SECONDS]
    if len(windows_births) != 2:
        return ()
    peers = [row for row in windows_births if row.source == SECURITY]
    if len(peers) != 1:
        return ()
    peer = peers[0]
    if (abs(peer.event.when - event.when) > COLLECTOR_SKEW_SECONDS
            or peer.event.image != event.image or peer.event.parent != event.parent or peer.event.parent_pid != event.parent_pid
            or peer.event.session != event.session or copy_paths(peer.event) != paths):
        return ()
    security_exits = [row for row in exits if row.source == SECURITY and peer.event.when <= row.event.when
                      and abs(row.event.when - ended.event.when) <= COLLECTOR_SKEW_SECONDS]
    if len(security_exits) != 1 or not security_exits[0].event.exit_success:
        return ()
    security_end = security_exits[0]
    if security_end.event.session != event.session:
        return ()
    return launch, peer, ended, security_end


def process_starts(anchor, candidates, max_age):
    """Find the nearest process birth and its duplicates in other collectors."""
    event = anchor.event

    def compatible(candidate):
        other = candidate.event
        if other.boot and event.boot and other.boot != event.boot:
            return False
        if other.session and event.session and other.session != event.session:
            return False
        return (candidate.source != anchor.source or not other.instance
                or not event.instance or other.instance == event.instance)

    recent = [candidate for candidate in candidates
              if compatible(candidate) and -COLLECTOR_SKEW_SECONDS <= event.when - candidate.event.when <= max_age]
    if not recent:
        return []
    exact = [candidate for candidate in recent if candidate.source == anchor.source
             and event.instance and candidate.event.instance == event.instance]
    closest = max(exact or recent, key=lambda candidate: (candidate.event.when, candidate.rid))
    return [candidate for candidate in recent if candidate.rid == closest.rid or
            (candidate.source != closest.source
             and abs(closest.event.when - candidate.event.when) <= COLLECTOR_SKEW_SECONDS)]


def unique_writer(rows):
    """A collector time window can corroborate an actor, or contain competing ones."""
    if len(rows) <= 1:
        return rows
    first = rows[0].event
    actors = {(row.event.image, row.event.pid) for row in rows}
    if len(actors) != 1 or not first.image or not first.pid:
        return []
    boots = {row.event.boot for row in rows if row.event.boot}
    sessions = {row.event.session for row in rows if row.event.session}
    if len(boots) > 1 or len(sessions) > 1:
        return []
    instances = defaultdict(set)
    for row in rows:
        if row.event.instance:
            instances[row.source].add(row.event.instance)
    return rows if all(len(keys) == 1 for keys in instances.values()) else []


def http_signal(uri, status):
    if not isinstance(uri, str):
        return False
    decoded = unquote(unquote(uri[:8192])).casefold().replace("\\", "/")
    try:
        success = 200 <= int(status) < 300
    except (ValueError, TypeError, OverflowError):
        return False
    return success and (("../" in decoded and any(part in decoded for part in ("/etc/passwd", "/etc/shadow", "/win.ini")))
                        or (re.search(r"\.(?:php|aspx?|jsp)\?", decoded)
                            and re.search(r"[?&](?:cmd|exec|command)=(?:whoami\b|id\b|(?:/bin/)?(?:ba)?sh[ +]|cmd(?:\.exe)?[ +])", decoded)))


def detect_records(records: Iterable[tuple[str, str, int, dict]]) -> dict[str, list[tuple[float, str]]]:
    """Return evidence ranked within tactic. Scores order rule specificity, without calibration."""
    hits = defaultdict(dict)
    starts = defaultdict(list)
    ends = defaultdict(list)
    writes = defaultdict(list)
    scripts = defaultdict(list)
    children = defaultdict(list)
    logons = defaultdict(list)
    audit_actions = defaultdict(list)
    policy_effects = []
    process_artifacts = defaultdict(list)
    system_modules = set()
    loads = []
    resource_copies = defaultdict(list)
    shell_seeds = []
    network_connections = defaultdict(list)
    suspicious_http = set()
    linux = LinuxEvidence()
    persistence = WindowsPersistence()
    staging = WindowsStaging()
    authentication = AuthenticationEvidence()
    web = WebActivity()
    network = NetworkActivityEvidence()
    ssh_lateral = SshLateral()
    raw_detectors = (
        authentication, web, network, DataTransferEvidence(network.traffic),
        DnsProcessEvidence(), IdentityActivity(command_signal), LinuxControls(),
        WindowsMasquerade(), WindowsProcessActivity(), WmiSubscription(),
    )
    observers = (linux, ssh_lateral, *raw_detectors)

    def record(tactic, score, rid):
        hits[tactic][rid] = max(score, hits[tactic].get(rid, 0))

    for rid, filepath, _, raw in records:
        directory, _, filename = path_key(filepath).rpartition("/")
        for detector in observers:
            detector.observe(rid, directory, filename, raw)
        persistence.observe_registration(rid, directory, filename, raw)
        staging.observe_network(rid, directory, filename, raw)
        if filename in {"ecar.json", SYSMON, SECURITY}:
            event = endpoint_event(filename, raw)
            if event is None:
                continue
            if event.kind == "process":
                persistence.observe_process(rid, directory, event.when, event.image, event.parent, host=event.host)
            scope = endpoint_scope(directory, event.host)
            web.observe_endpoint(rid, directory, scope, filename, event, raw)
            directory = scope
            staging.observe_endpoint(rid, directory, filename, event)
            if event.kind == "audit_clear":
                record("TA0112", .99, rid)
            elif event.kind == "audit_reduced":
                if event.when is not None and event.session:
                    policy_effects.append((directory, rid, event))
            elif event.kind == "login":
                if event.when is not None and event.session and event.session not in SERVICE_SESSIONS:
                    logons[directory, event.session].append(EndpointObservation(rid, filename, event))
            elif event.kind == "process":
                signal = command_signal(event.command, event.image, event.parent)
                if signal:
                    record(*signal, rid)
                if event.when is not None and event.image and event.pid:
                    observed = EndpointObservation(rid, filename, event)
                    key = (directory, event.image, event.pid)
                    starts[key].append(observed)
                    if (filename == SYSMON and directory[0] == "host" and event.instance and event.parent_instance
                            and event.parent_pid and event.parent and event.session):
                        paths = copy_paths(event)
                        resource_root = event.image[:3] + "windows/systemresources/"
                        if paths and paths[1].startswith(resource_root) and paths[1].endswith(".pri"):
                            resource_copies[copy_context(directory, event, paths[0])].append((observed, paths))
                    if event.session and audit_policy_change(event.command, event.image):
                        audit_actions[directory, event.session].append(observed)
                    if event.parent and event.parent_pid and basename(event.image) in SHELLS:
                        children[directory, event.parent, event.parent_pid].append(observed)
                    if signal and signal[0] == "TA0002" and basename(event.image) in SHELLS:
                        shell_seeds.append((key, observed))
            elif event.kind == "end":
                if event.when is not None and event.image and event.pid:
                    ends[directory, event.image, event.pid].append(EndpointObservation(rid, filename, event))
            elif event.kind == "write":
                if event.when is not None:
                    if WINDOWS_PATH.match(event.target) or basename(event.target) in SYSTEM_DLLS:
                        writes[directory, event.target].append(EndpointObservation(rid, filename, event))
                    if (event.target.endswith(SCRIPT_SUFFIXES) and WINDOWS_PATH.match(event.target)
                            and event.image and event.pid):
                        scripts[directory, event.image, event.pid].append(EndpointObservation(rid, filename, event))
                if (event.target.endswith((".aspx", ".jsp", ".php")) and basename(event.image) in WEB_PARENTS
                        and any(p in event.target for p in ("/wwwroot/", "/webapps/", "/var/www/"))):
                    record("TA0003", .95, rid)
            elif event.kind in {"load", "read"} and event.when is not None and event.target and event.image:
                observed = EndpointObservation(rid, filename, event)
                if WINDOWS_PATH.match(event.target) and event.pid:
                    process_artifacts[directory, event.image, event.pid].append(observed)
                if event.kind == "load" and event.target.endswith(".dll"):
                    if SYSTEM_LIBRARY_PATH.match(event.target):
                        system_modules.add((directory, basename(event.target)))
                    elif (WINDOWS_PATH.match(event.target)
                          and event.image.rpartition("/")[0] == event.target.rpartition("/")[0]):
                        loads.append((directory, observed))
            elif event.kind == "registry":
                if (re.search(r"/currentversion/run(?:once)?/[^/]+$", event.target)
                        and user_drop(path_key(event.command))):
                    record("TA0003", .96, rid)
        elif filename.endswith(".bash_history"):
            signal = command_signal(str(raw.get("raw_text") or ""))
            if signal:
                record(*signal, rid)
        elif filename == "http.json" and http_signal(raw.get("uri"), raw.get("status_code")):
            record("TA0001", .94, rid)
            if isinstance(raw.get("uid"), str) and raw["uid"]:
                suspicious_http.add((directory, raw["uid"]))
        elif filename == "conn.json" and isinstance(raw.get("uid"), str) and raw["uid"]:
            network_connections[directory, raw["uid"]].append(rid)
        elif filename == "web_access.log":
            request = re.search(r'"(?:GET|POST|PUT|HEAD|PATCH) (\S+) HTTP/[^"]+"\s+(\d{3})', str(raw.get("raw_text") or ""))
            if request and http_signal(request[1], request[2]):
                record("TA0001", .94, rid)

    for scope, rid, event in policy_effects:
        nearby = [row for row in audit_actions.get((scope, event.session), ())
                  if -COLLECTOR_SKEW_SECONDS <= event.when - row.event.when <= AUDIT_POLICY_WINDOW]
        times = [row.event.when for row in nearby]
        if times and max(times) - min(times) <= COLLECTOR_SKEW_SECONDS and unique_writer(nearby):
            record("TA0112", .99, rid)
            for row in nearby:
                record("TA0112", .96, row.rid)

    # A different image can reuse the same PID. Check all Windows births for
    # candidate PIDs, even though the lifecycle evidence must match the image.
    copy_births_by_pid = {(context[0], launch.event.pid): []
                          for context, copies in resource_copies.items() for launch, _ in copies}
    if copy_births_by_pid:
        for (scope, _, pid), observations in starts.items():
            births = copy_births_by_pid.get((scope, pid))
            if births is not None:
                births.extend(row for row in observations if row.source in {SYSMON, SECURITY})

    marked_starts = defaultdict(set)

    def after_exit(key, observation):
        event = observation.event
        if not event.instance:
            return False
        return any(row.source == observation.source and row.event.instance == event.instance
                   and (not row.event.boot or not event.boot or row.event.boot == event.boot)
                   and (not row.event.session or not event.session or row.event.session == event.session)
                   and event.when - row.event.when > COLLECTOR_SKEW_SECONDS
                   for row in ends.get(key, ()))

    def mark_birth(key, anchor, tactic, score):
        if after_exit(key, anchor):
            return set()
        known = process_starts(anchor, starts.get(key, ()), max_age=1800)
        for row in known:
            marked_starts[key].add(row.rid)
            record(tactic, score, row.rid)
        return {row.rid for row in known}

    def prior_writes(directory, artifact):
        candidates = [row for row in writes.get((directory, artifact.event.target), ())
                      if 0 <= artifact.event.when - row.event.when <= 1800
                      and (not artifact.event.boot or not row.event.boot or artifact.event.boot == row.event.boot)]
        if not candidates:
            return []
        last = max(row.event.when for row in candidates)
        latest = [row for row in candidates if last - row.event.when <= COLLECTOR_SKEW_SECONDS]
        if any(after_exit((directory, row.event.image, row.event.pid), row) for row in latest):
            return []
        return unique_writer(latest)

    for directory, load in loads:
        at = load.event.when
        target = load.event.target
        recent_writes = prior_writes(directory, load)
        loader_key = (directory, load.event.image, load.event.pid)
        if after_exit(loader_key, load):
            continue
        downloaded = user_drop(target)
        known_name = basename(target) in SYSTEM_DLLS
        if known_name:
            if not recent_writes and not downloaded:
                continue
        else:
            system_name = (directory, basename(target)) in system_modules
            signatures = {row.event.signature for row in process_artifacts.get(loader_key, ())
                          if row.event.kind == "load" and row.event.target == target
                          and abs(at - row.event.when) <= COLLECTOR_SKEW_SECONDS
                          and (not load.event.boot or not row.event.boot or load.event.boot == row.event.boot)}
            if True in signatures or not (system_name or (downloaded and False in signatures)):
                continue
            recent_writes = [
                row for row in recent_writes
                if basename(row.event.image) in SHELLS and row.event.image != load.event.image
                and process_starts(row, starts.get((directory, row.event.image, row.event.pid), ()), max_age=1800)
            ]
            if not recent_writes or not process_starts(load, starts.get(loader_key, ()), max_age=1800):
                continue
        record("TA0005", .98 if known_name else .91, load.rid)
        births = mark_birth(loader_key, load, "TA0002", .93)
        for row in recent_writes:
            record("TA0005", .97 if known_name else .90, row.rid)
            writer_key = (directory, row.event.image, row.event.pid)
            writer_births = mark_birth(writer_key, row, "TA0005", .94 if known_name else .89)
            # Use an observed write and subsequent module load to corroborate a
            # sibling copy command. The recovered records describe its process,
            # without treating the destination file as an observed write.
            if resource_copies and row.source == SYSMON and row.event.instance:
                for writer in starts[writer_key]:
                    if (writer.rid not in writer_births or writer.source != SYSMON
                            or writer.event.instance != row.event.instance or writer.event.when > row.event.when):
                        continue
                    paths = copy_paths(writer.event)
                    if paths is None or paths[1] != row.event.target:
                        continue
                    context = copy_context(directory, writer.event, paths[0])
                    for launch, operands in resource_copies.get(context, ()):
                        if (not 0 < launch.event.when - row.event.when <= RESOURCE_COPY_WINDOW
                                or launch.event.when > at):
                            continue
                        key = directory, launch.event.image, launch.event.pid
                        births_at_pid = copy_births_by_pid[directory, launch.event.pid]
                        for evidence in corroborated_copy(launch, operands, births_at_pid, ends.get(key, ())):
                            record("", .88, evidence.rid)

        if downloaded and births:
            born = [row.event for row in starts[loader_key] if row.rid in births]
            for session in {event.session for event in born if event.session}:
                first = min(event.when for event in born)
                for row in logons.get((directory, session), ()):
                    if 0 <= first - row.event.when <= 90:
                        record("TA0002", .89, row.rid)

        for artifact in process_artifacts.get(loader_key, ()):
            if abs(at - artifact.event.when) > 180 or artifact.rid == load.rid:
                continue
            if after_exit(loader_key, artifact):
                continue
            if not births.intersection(row.rid for row in process_starts(
                    artifact, starts[loader_key], max_age=1800)):
                continue
            related_writes = prior_writes(directory, artifact) if artifact.event.kind == "read" else []
            if artifact.event.kind == "load" or related_writes:
                record("", .86, artifact.rid)
            for row in related_writes:
                record("", .87, row.rid)
                mark_birth((directory, row.event.image, row.event.pid), row, "TA0005", .92)

    for key, shell in shell_seeds:
        births = mark_birth(key, shell, "TA0002", .93)
        linked_scripts = []
        for script in scripts.get(key, ()):
            if not 0 <= script.event.when - shell.event.when <= 900:
                continue
            if after_exit(key, script):
                continue
            writers = process_starts(script, starts[key], max_age=900)
            if not births.intersection(row.rid for row in writers):
                continue
            linked_scripts.append(script)
        confirmed_children = []
        for script in linked_scripts:
            path = re.escape(script.event.target)
            name = re.escape(basename(script.event.target))
            reference = re.compile(rf"(?<![\w./-])(?:{path}|(?:\./)?{name})(?![\w./-])")
            for child in children.get(key, ()):
                if not 0 <= child.event.when - script.event.when <= 300:
                    continue
                current_parent = [row for row in starts[key] if row.event.when <= child.event.when]
                if not current_parent or max(current_parent, key=lambda row: row.event.when).rid not in births:
                    continue
                expected_parent = child.event.parent_instance
                if expected_parent and any(row.source == child.source and row.event.instance
                                           for row in current_parent):
                    if not any(row.source == child.source and row.event.instance == expected_parent
                               and row.rid in births for row in current_parent):
                        continue
                if reference.search(path_key(child.event.command)):
                    record("TA0002", .92, script.rid)
                    mark_birth((key[0], child.event.image, child.event.pid), child, "TA0002", .92)
                    confirmed_children.append(child.event.when)
        for script in linked_scripts:
            if any(0 <= at - script.event.when <= 300 for at in confirmed_children):
                record("", .86, script.rid)

    for key, births in marked_starts.items():
        for row in ends.get(key, ()):
            linked = process_starts(row, starts[key], max_age=86400)
            latest = max((start for start in starts[key] if start.event.when <= row.event.when),
                         key=lambda start: start.event.when, default=None)
            if latest is not None and latest.rid in births and births.intersection(start.rid for start in linked):
                record("", .90, row.rid)
    for key in suspicious_http:
        for rid in network_connections[key]:
            record("", .85, rid)
    linux_ids = set()
    for tactic, score, rid in linux.matches():
        record(tactic, score, rid)
        linux_ids.add(rid)
    for tactic, score, rid in ssh_lateral.matches(linux_ids):
        record(tactic, score, rid)
    for detector in (*raw_detectors, persistence, staging):
        for tactic, score, rid in detector.matches():
            record(tactic, score, rid)
    return {tactic: sorted(((score, rid) for rid, score in rows.items()), key=lambda item: (-item[0], item[1]))
            for tactic, rows in hits.items()}
