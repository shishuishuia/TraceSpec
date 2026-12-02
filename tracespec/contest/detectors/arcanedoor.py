"""Rank process witnesses for two historical ArcaneDoor technique hypotheses.

Cisco Talos (2024-04-24), ArcaneDoor, sections "Line Dancer" and "Likely
Actor-Controlled Infrastructure". Excludes Talos's multi-tenant list.
ATT&CK C0046 supplies the campaign period; T1556 and T1014 supply the
tactics. A component invocation is not a direct observation of modification.
"""

from collections import defaultdict
from datetime import datetime, timezone


ACTOR_ADDRESSES = frozenset("""
192.36.57.181 185.167.60.85 185.227.111.17 176.31.18.153 172.105.90.154
185.244.210.120 45.86.163.224 172.105.94.93 213.156.138.77 89.44.198.189
45.77.52.253 103.114.200.230 212.193.2.48 51.15.145.37 89.44.198.196
131.196.252.148 213.156.138.78 121.227.168.69 213.156.138.68 194.4.49.6
185.244.210.65 216.238.75.155
""".split())
FIRST_MONTH = datetime(2023, 7, 1, tzinfo=timezone.utc).timestamp()
AFTER_LAST_MONTH = datetime(2024, 5, 1, tzinfo=timezone.utc).timestamp()
WINDOW_SECONDS = 3600
INSTALLED_DIRS = {"/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/bin", "/sbin"}


def component_role(image, command):
    directory, _, name = image.rpartition("/")
    if name not in {"lina", "show", "crash_dump"} or directory not in INSTALLED_DIRS:
        return ""
    words = command.split()
    if not words or words[0] not in {image, name}:
        return ""
    if name == "show":
        return "configuration" if words[1:] == ["configuration"] else ""
    return name if len(words) == 1 else ""


class ArcaneDoorContext:
    def __init__(self):
        self.contacts = defaultdict(set)
        self.sessions_by_contact = defaultdict(list)

    def record_contact(self, scope, address, at):
        if scope[0][0] == "hostname" and FIRST_MONTH <= at < AFTER_LAST_MONTH and str(address) in ACTOR_ADDRESSES:
            self.contacts[scope].add(at)

    def consider_session(self, scope, parent, processes, active_process):
        if scope not in self.contacts:
            return
        roles = defaultdict(list)
        for process in processes:
            if process.role and active_process(scope, parent, process.row.at, process.parent_image):
                roles[process.role].append(process.row)
        if not {"configuration", "lina", "crash_dump"} <= roles.keys():
            return
        times = [row.at for rows in roles.values() for row in rows]
        earliest, latest = min(times), max(times)
        for at in self.contacts[scope]:
            if (latest - WINDOW_SECONDS <= at <= earliest + WINDOW_SECONDS
                    and active_process(scope, parent, at)):
                self.sessions_by_contact[scope, at].append(roles)

    def matches(self):
        for sessions in self.sessions_by_contact.values():
            if len(sessions) != 1:
                continue
            # Preserve all plausible instances. Direct behavioral detections rank higher.
            roles = sessions[0]
            for row in roles["lina"]:
                for tactic in ("TA0003", "TA0006", "TA0112"):
                    yield tactic, .75, row.rid
            for row in roles["crash_dump"]:
                yield "TA0005", .75, row.rid
