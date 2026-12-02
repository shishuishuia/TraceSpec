"""Validate observed fields and narrowly defined behavioral evidence templates.

Mechanical evidence checks do not prove malicious intent. Attack promotions
also require the model's explicit semantic assessment and a refuted business
explanation; the audit preserves both for independent evaluation.
"""

from base64 import b64decode
import re

from ..evidence.provenance import FieldRef
from ..telemetry.signals import signals
from .client import AgentError
from .index import path_key, references_path, uuid_instance


TACTICS = {"encoded_execution": "TA0002", "credential_dump": "TA0006", "script_execution": "TA0002"}
ENCODED = re.compile(r"(?:^|\s)-(?:enc|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{8,16000})(?:['\"\s]|$)", re.I)


def suspicious_encoded(event):
    if "encoded_powershell" not in {s.rule for s in signals(event)}:
        return False
    match = ENCODED.search(event.ident("command") or "")
    if not match:
        return False
    try:
        raw = b64decode(match[1], validate=True)
        text = raw.decode("utf-16-le" if b"\x00" in raw else "utf-8").casefold()
    except (ValueError, UnicodeError):
        return False
    return any(token in text for token in ("downloadstring", "invoke-expression", "invoke-webrequest",
                                          "downloadfile", "invoke-mimikatz", "net.webclient"))


def verify_claim(proposal, case, observed, index, ledger, query_trace):
    ids = proposal["record_ids"]
    if set(ids) - observed.keys():
        raise AgentError("claim_references_unseen_record")
    events = [observed[rid] for rid in ids]
    refs, covered = [], {}
    for item in proposal["fields"]:
        ref = FieldRef(case.case_id, item["record_id"], item["field"], item["value"], item["query_id"])
        try:
            case.require(ref)
            description = case.describe(ref)
        except ValueError:
            raise AgentError("claim_field_not_observed") from None
        if description["origin"] != "raw" or ref.record_id not in ids:
            raise AgentError("claim_field_not_raw_evidence")
        refs.append(ref)
        covered.setdefault(ref.record_id, set()).add(ref.field)
    if set(covered) != set(ids):
        raise AgentError("claim_missing_record_fields")

    def require(event, *fields):
        if not set(fields) <= covered[event.record_id]:
            raise AgentError("claim_missing_identity_fields")

    for event in events:
        require(event, "host", "at", "kind")
        for optional_identity in ("boot_id", "session", "account"):
            if event.ident(optional_identity):
                require(event, optional_identity)
    if len({event.host for event in events}) != 1:
        raise AgentError("claim_cross_host_without_transport")
    if len({event.ident("boot_id") for event in events if event.ident("boot_id")}) > 1:
        raise AgentError("claim_conflicting_boot_scope")
    referenced_queries = {ref.query_id for ref in refs if ref.query_id is not None}
    if any(q["truncated"] for q in query_trace if q["query_id"] in referenced_queries):
        raise AgentError("claim_depends_on_truncated_query")
    predicate = proposal["predicate"]
    processes = [e for e in events if e.kind == "process"]
    writes = [e for e in events if e.kind == "file_write"]
    networks = [e for e in events if e.kind == "network" and e.ident("destination")]
    valid = False

    def same_process(process, activity):
        require(process, "process_key")
        require(activity, "process_key")
        if not uuid_instance(process):
            require(process, "boot_id")
            require(activity, "boot_id")
        return index.valid_process(process, activity)

    if predicate == "session_origin":
        logins = [e for e in events if e.kind == "login" and e.ident("outcome") == "success"]
        if len(events) == 2 and len(logins) == 1:
            login = logins[0]
            activity = next(e for e in events if e is not login)
            require(login, "boot_id", "session", "source", "account", "outcome")
            require(activity, "boot_id", "session")
            if (login.ident("boot_id") and login.ident("boot_id") == activity.ident("boot_id")
                    and login.ident("session") and login.ident("session") == activity.ident("session")
                    and login.ident("source") and login.ident("account") and login.time <= activity.time
                    and (not activity.ident("account") or activity.ident("account") == login.ident("account"))):
                count = index.db.execute("SELECT payload FROM events WHERE host=? AND boot=? AND session=? "
                                         "AND kind='login' AND at<=?", (login.host, login.ident("boot_id"),
                                         login.ident("session"), activity.time.timestamp())).fetchall()
                from .index import unpack
                valid = sum(unpack(row[0]).ident("outcome") == "success" for row in count) == 1
    elif predicate == "scoped_process_activity":
        valid = len(events) == 2 and len(processes) == 1 and same_process(
            processes[0], next(e for e in events if e is not processes[0]))
    elif predicate == "encoded_execution":
        for process in processes:
            require(process, "image", "command")
            if not suspicious_encoded(process):
                continue
            for activity in writes + networks:
                require(activity, "path" if activity.kind == "file_write" else "destination")
                if same_process(process, activity):
                    valid = len(events) == 2
    elif predicate == "credential_dump":
        for process in processes:
            require(process, "image", "command")
            if "credential_access_command" not in {s.rule for s in signals(process)}:
                continue
            for write in writes:
                require(write, "path")
                if (path_key(write.ident("path")).casefold().endswith((".dmp", ".dump"))
                        and references_path(process.ident("command"), write.ident("path"))
                        and same_process(process, write)):
                    valid = len(events) == 2
    elif predicate == "script_execution":
        if len(events) == 3 and len(processes) == 1 and len(writes) == 1 and len(networks) == 1:
            process, write, network = processes[0], writes[0], networks[0]
            require(write, "path")
            require(network, "destination")
            artifact = path_key(write.ident("path"))
            matches_image = path_key(process.ident("image")) == artifact
            require(process, "image" if matches_image else "command")
            valid = (artifact.casefold().endswith((".ps1", ".exe", ".dll", ".sh", ".js", ".vbs"))
                     and 0 <= (process.time - write.time).total_seconds() <= 900
                     and (matches_image or references_path(process.ident("command"), artifact))
                     and same_process(process, network))
    if not valid:
        raise AgentError("behavior_template_not_supported")
    try:
        claim = ledger.add(predicate, {"records": ids}, [ids],
                           case=case, field_bundles=[refs],
                           proof={"validator": "agent_evidence_v1", "template": predicate,
                                  "mechanical_evidence": "verified",
                                  "intent": "model_assessment_required_not_formally_proven"})
    except ValueError:
        raise AgentError("claim_ledger_rejected") from None
    return claim, TACTICS.get(predicate)
