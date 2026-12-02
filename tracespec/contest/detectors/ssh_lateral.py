"""Attribute verified SSH activity to two observed endpoint connections."""

from collections import defaultdict

from ...telemetry.events import timestamp
from ..scope import endpoint_scope
from .identity_activity import EvidenceRow, _distinct_hosts, _peer, _positive, ecar_time_ms
from .linux import SSH_ACCEPT, SYSLOG


SSH_PORT = "22"
LOGIN_SECONDS = 120
COLLECTOR_SKEW_SECONDS = 5


class SshLateral:
    """Require an authenticated destination, exact transport and a distinct source host."""

    def __init__(self):
        self.accepts = []
        self.inbound = defaultdict(list)
        self.outbound = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            self._flow(rid, directory, raw)
        elif filename == "syslog.log":
            self._accept(rid, directory, raw.get("raw_text"))

    def _flow(self, rid, directory, raw):
        if (raw.get("object"), raw.get("action")) != ("FLOW", "CONNECT"):
            return
        props = raw.get("properties")
        if not isinstance(props, dict) or str(props.get("dst_port")) != SSH_PORT:
            return
        direction = str(props.get("direction")).casefold()
        if (direction not in {"inbound", "outbound"} or str(props.get("protocol")).casefold() != "tcp"
                or str(props.get("outcome") or "").casefold() not in {"", "success", "allowed"}):
            return
        scope = endpoint_scope(directory, raw.get("hostname"))
        at = ecar_time_ms(raw)
        src, dst = _peer(props.get("src_ip")), _peer(props.get("dst_ip"))
        sport = _positive(props.get("src_port"), 65535)
        if scope[0] != "host" or scope[1] == "-" or at is None or not (src and dst and sport) or src == dst:
            return
        peers = src, sport, dst
        observed = EvidenceRow(rid, at, scope)
        if direction == "outbound":
            self.outbound[peers].append(observed)
        else:
            self.inbound[scope, src, sport].append((observed, peers))

    def _accept(self, rid, directory, text):
        envelope = SYSLOG.match(text) if isinstance(text, str) else None
        if not envelope:
            return
        stamp, hostname, app, message = envelope.groups()
        accepted = SSH_ACCEPT.match(message) if app.startswith("sshd") else None
        if not accepted:
            return
        scope = endpoint_scope(directory, hostname)
        peer, port = _peer(accepted[2]), _positive(accepted[3], 65535)
        if scope[0] != "host" or scope[1] == "-" or not (peer and port):
            return
        try:
            at = timestamp(stamp).timestamp()
        except (ValueError, OSError, OverflowError):
            return
        self.accepts.append((EvidenceRow(rid, at, scope), peer, port))

    def matches(self, linux_selected_ids):
        # Only LinuxEvidence's SSH execution/credential chains can contribute
        # an sshd acceptance ID. Other detectors' output cannot open this gate.
        for login, peer, port in self.accepts:
            if login.rid not in linux_selected_ids:
                continue
            connections = defaultdict(list)
            for inbound, peers in self.inbound.get((login.scope, peer, port), ()):
                if not -COLLECTOR_SKEW_SECONDS <= login.at - inbound.at <= LOGIN_SECONDS:
                    continue
                for outbound in self.outbound.get(peers, ()):
                    if (_distinct_hosts(outbound.scope, inbound.scope)
                            and abs(inbound.at - outbound.at) <= COLLECTOR_SKEW_SECONDS):
                        connections[outbound.scope, peers].append((outbound, inbound))
            if len(connections) != 1:
                continue
            outbound, inbound = min(
                next(iter(connections.values())),
                key=lambda pair: (abs(login.at - pair[1].at), pair[0].rid, pair[1].rid),
            )
            yield "TA0008", .96, login.rid
            yield "", .9, outbound.rid
            yield "", .9, inbound.rid
