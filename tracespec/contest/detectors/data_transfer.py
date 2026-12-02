"""Follow a collected artifact through local writes and an observed outbound file."""

from collections import defaultdict
from dataclasses import dataclass
import re

from .network_activity import (
    MATCH_SKEW,
    ProcessTraffic,
    endpoint_record,
    observed_seconds,
    path_identity,
    source_text,
    temporary_path,
)


ARCHIVES = (".7z", ".gz", ".rar", ".tar", ".tgz", ".xz", ".zip")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def file_digest(raw):
    hashes = raw.get("hashes")
    digest = raw.get("sha256") or (hashes.get("sha256") if isinstance(hashes, dict) else None)
    normalized = source_text(digest).casefold()
    return normalized if SHA256.fullmatch(normalized) else ""


@dataclass(frozen=True, slots=True)
class FileObservation:
    rid: str
    at: float
    path: str
    digest: str
    image: str


@dataclass(frozen=True, slots=True)
class Transfer:
    rid: str
    at: float
    digest: str
    senders: tuple
    recipients: tuple
    filename: str


def recorded_hosts(value):
    return tuple(item for item in value if isinstance(item, str)) if isinstance(value, (list, tuple)) else ()


def captured_filename(raw):
    """Use a network filename only if the file transfer was observed completely."""
    total, seen, missing = (raw.get(field) for field in ("total_bytes", "seen_bytes", "missing_bytes"))
    if (type(total) is not int or total <= 0 or type(seen) is not int or seen != total
            or type(missing) is not int or missing != 0 or raw.get("overflow_bytes", 0) != 0):
        return ""
    return source_text(raw.get("filename")).replace("\\", "/").rsplit("/", 1)[-1]


class DataTransferEvidence:
    """Require endpoint file identity to distinguish an upload from unrelated egress."""

    def __init__(self, traffic: ProcessTraffic | None = None):
        self.traffic = ProcessTraffic() if traffic is None else traffic
        self.owns_traffic = traffic is None
        self.reads = defaultdict(list)
        self.archives = defaultdict(list)
        self.archive_reads = defaultdict(list)
        self.transfers = defaultdict(list)

    def observe(self, rid, directory, filename, raw):
        if filename == "ecar.json":
            if self.owns_traffic:
                self.traffic.observe_endpoint(rid, directory, raw)
            self._file_observation(rid, directory, raw)
        elif filename == "conn.json" and self.owns_traffic:
            self.traffic.observe_connection(rid, directory, raw, external_only=True)
        elif filename == "files.json":
            self._network_file(rid, directory, raw)

    def _file_observation(self, rid, directory, raw):
        action = raw.get("action")
        if raw.get("object") != "FILE" or action not in ("READ", "CREATE", "WRITE"):
            return
        parsed = endpoint_record(directory, raw)
        actor = source_text(raw.get("actorID"))
        if parsed is None or not actor:
            return
        at, scope, props = parsed
        path = path_identity(props.get("file_path"))
        image = path_identity(props.get("image_path"))
        if not path or not temporary_path(image):
            return
        archive_path = temporary_path(path) and path.casefold().endswith(ARCHIVES)
        if action == "READ":
            if archive_path:
                self.archive_reads[(scope, actor), path].append(FileObservation(rid, at, path, "", image))
            elif not temporary_path(path):
                self.reads[scope, actor].append(FileObservation(rid, at, path, "", image))
        elif archive_path:
            self.archives[scope, actor].append(FileObservation(rid, at, path, file_digest(props), image))

    def _network_file(self, rid, directory, raw):
        # File hashes and TX/RX lists are optional, but an SSL certificate is never a candidate archive.
        source = source_text(raw.get("source")).casefold()
        if raw.get("is_orig") is not True or not source or source in {"ssl", "tls"}:
            return
        digest = file_digest(raw)
        filename = captured_filename(raw)
        at = observed_seconds(raw.get("ts"))
        uid = source_text(raw.get("uid"))
        conn_uids = raw.get("conn_uids")
        uids = set(source_text(item) for item in conn_uids) if isinstance(conn_uids, list) else set()
        uids.add(uid)
        if (digest or filename) and at is not None and source_text(raw.get("fuid")):
            senders, recipients = recorded_hosts(raw.get("tx_hosts")), recorded_hosts(raw.get("rx_hosts"))
            transfer = Transfer(rid, at, digest, senders, recipients, filename)
            for candidate_uid in uids - {""}:
                self.transfers[directory, candidate_uid].append(transfer)

    def _artifact_witness(self, archive, flow, transfer):
        if archive.digest and transfer.digest:
            return (True, None) if archive.digest == transfer.digest else None
        if transfer.filename != archive.path.rsplit("/", 1)[-1]:
            return None
        # The same live network actor must also have read the specific local archive.
        read = max((row for row in self.archive_reads.get((flow.key, archive.path), ())
                    if max(archive.at, flow.at - 120) <= row.at <= transfer.at
                    and row.image == flow.path),
                   key=lambda row: (row.at, row.rid), default=None)
        return (False, read) if read and self.traffic.live_process(flow.key, read.at) else None

    def matches(self):
        staged = defaultdict(list)
        for key, archives in self.archives.items():
            for archive in archives:
                process = self.traffic.live_process(key, archive.at)
                if not process or process.path != archive.image:
                    continue
                recent = {}
                for read in sorted(self.reads.get(key, ()), key=lambda row: (row.at, row.rid)):
                    if (read.image == process.path and process.at <= read.at <= archive.at
                            and archive.at - read.at <= 300):
                        recent[read.path] = read.rid
                if len(recent) < 5 or len({path.rpartition("/")[0] for path in recent}) < 2:
                    continue
                staged[key].append(archive)
                yield "TA0009", .89, archive.rid
                yield "", .86, process.rid
                for rid in list(recent.values())[-5:]:
                    yield "", .85, rid

        for key, transfers in self.transfers.items():
            connection = self.traffic.connections.get(key)
            if (not connection or connection.state != "SF"
                    or connection.origin_local is not True or connection.destination_local is not False):
                continue
            matched = self.traffic.match_connection(connection)
            if matched is None or matched[0].outcome not in {"", "success"}:
                continue
            flow, _ = matched
            for transfer in transfers:
                sender, _, recipient, _, _ = connection.peers
                if (not -MATCH_SKEW <= transfer.at - connection.at <= 120
                        or (transfer.senders and sender not in transfer.senders)
                        or (transfer.recipients and recipient not in transfer.recipients)):
                    continue
                candidates = []
                for archive in staged.get(flow.key, ()):
                    if 0 <= flow.at - archive.at <= 300:
                        witness = self._artifact_witness(archive, flow, transfer)
                        if witness:
                            candidates.append((archive, witness))
                if len({archive.path for archive, _ in candidates}) != 1:
                    continue
                archive, (hash_match, read) = max(candidates, key=lambda item: (item[1][0], item[0].at, item[0].rid))
                yield "TA0010", .97 if hash_match else .93, transfer.rid
                yield "TA0010", .94 if hash_match else .91, connection.rid
                yield "", .93, flow.rid
                yield "", .91, archive.rid
                if read:
                    yield "", .9, read.rid
