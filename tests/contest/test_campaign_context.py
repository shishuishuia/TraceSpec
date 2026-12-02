"""End-to-end checks on historical campaign candidates and benign lookalikes."""

from contextlib import redirect_stderr
from datetime import datetime, timezone
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tests.contest.test_generalization import Observation, write_scene
from tracespec.contest import run_contest


BASE_TIME = int(datetime(2024, 1, 18, tzinfo=timezone.utc).timestamp())
COMPONENT_TACTICS = {"TA0003", "TA0006", "TA0112"}
CAMPAIGN_TACTICS = COMPONENT_TACTICS | {"TA0005"}


def session_rows():
    session = {"session_id": "88", "logon_id": "test-logon"}

    def event(key, kind, action, at, props, *, obj, parent=""):
        return Observation(key, "edge", "ecar.json", {
            "object": kind, "action": action, "hostname": "edge", "boot_id": "boot-a",
            "principal": "operator", "timestamp_ms": (BASE_TIME + at) * 1000,
            "objectID": obj, "actorID": parent, "properties": {**session, **props},
        })

    rows = [
        event("login", "USER_SESSION", "LOGIN", 2, {"session_type": "local", "outcome": "success"}, obj="user"),
        event("shell", "PROCESS", "CREATE", 4, {"image_path": "/bin/bash", "command_line": "-bash"}, obj="shell-instance"),
    ]
    for key, at, image, args in (
        ("call-x", 24, "/usr/local/bin/lina", ""),
        ("inspect", 46, "/usr/bin/show", " configuration"),
        ("call-y", 122, "/usr/local/bin/lina", ""),
        ("diagnostic", 239, "/usr/local/bin/crash_dump", ""),
    ):
        rows.append(event(key, "PROCESS", "CREATE", at, {
            "image_path": image, "command_line": image + args, "parent_image_path": "/bin/bash",
        }, obj=key, parent="shell-instance"))
        rows.append(event(key + "-end", "PROCESS", "TERMINATE", at + 2, {"image_path": image}, obj=key))
    return rows


def network_rows(*, peer="185.167.60.85", at=180, host="edge", boot="boot-a"):
    ts = BASE_TIME + at
    image = "/usr/bin/health-monitor"
    endpoint = {"hostname": host, "boot_id": boot, "principal": "service"}
    fields = {"id.orig_h": "10.9.0.5", "id.orig_p": 49800, "id.resp_h": peer, "id.resp_p": 443}
    return [
        Observation("client", host, "ecar.json", {
            **endpoint, "object": "PROCESS", "action": "CREATE", "timestamp_ms": (ts - 20) * 1000,
            "objectID": "client-instance", "properties": {"image_path": image, "command_line": image},
        }),
        Observation("flow", host, "ecar.json", {
            **endpoint, "object": "FLOW", "action": "CONNECT", "timestamp_ms": ts * 1000, "actorID": "client-instance",
            "properties": {"image_path": image, "direction": "OUTBOUND", "protocol": "tcp",
                           "src_ip": fields["id.orig_h"], "src_port": fields["id.orig_p"],
                           "dst_ip": fields["id.resp_h"], "dst_port": fields["id.resp_p"]},
        }),
        Observation("conn", "sensor", "conn.json", {**fields, "ts": ts, "proto": "tcp", "uid": "tls-connection"}),
        Observation("tls", "sensor", "ssl.json", {
            **fields, "ts": ts + 1, "uid": "tls-connection", "established": True, "cert_chain_fuids": ["server-leaf"],
        }),
        Observation("leaf", "sensor", "x509.json", {
            "id": "server-leaf", "ts": ts + 1, "host_cert": True, "certificate.subject": "CN=" + peer,
            "certificate.issuer": "CN=" + peer,
        }),
    ]


class CampaignContextTest(unittest.TestCase):
    def prediction(self, rows, *, shift=0):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scene = root / "input" / "sample"
            ids = write_scene(scene, rows, salt="rotated-identities", reorder=True, rename_hosts=True, shift=shift)
            with redirect_stderr(StringIO()):
                self.assertEqual(run_contest(scene.parent, root / "out"), 0)
            result = json.loads((root / "out" / "sample" / "predict.json").read_bytes())
        return result, ids

    def test_supported_context_ranks_both_component_calls_without_expanding_the_record_set(self):
        result, ids = self.prediction(session_rows() + network_rows())
        by_tactic = result["ta_physical_ids"]
        for tactic in COMPONENT_TACTICS:
            with self.subTest(tactic=tactic):
                self.assertTrue({ids["call-x"], ids["call-y"]}.issubset(by_tactic[tactic][:3]))
        self.assertIn(ids["diagnostic"], by_tactic["TA0005"][:3])
        baseline, _ = self.prediction(session_rows() + network_rows(peer="8.8.4.4"))
        self.assertEqual(result["physical_id_set"], baseline["physical_id_set"])

    def test_campaign_tactics_require_period_locality_and_independent_observations(self):
        session, network = session_rows(), network_rows()
        wrong_tls = [r._replace(raw={**r.raw, "id.orig_p": 49801}) if r.key == "tls" else r for r in network]
        wrong_session = [r._replace(raw={**r.raw, "properties": {**r.raw["properties"], "session_id": "17"}})
                         if r.key == "diagnostic" else r for r in session]
        wrong_command = [r._replace(raw={**r.raw, "properties": {**r.raw["properties"], "command_line": "/usr/bin/show status"}})
                         if r.key == "inspect" else r for r in session]
        cases = {
            "process names alone": (session, 0),
            "infrastructure alone": (network, 0),
            "uncatalogued peer": (session + network_rows(peer="8.8.4.4"), 0),
            "published shared infrastructure": (session + network_rows(peer="185.123.101.250"), 0),
            "different host": (session + network_rows(host="other"), 0),
            "different boot": (session + network_rows(boot="boot-b"), 0),
            "distant connection": (session + network_rows(at=24 * 3600), 0),
            "after historical period": (session + network, 366 * 24 * 3600),
            "conflicting source port": (session + wrong_tls, 0),
            "incomplete transport evidence": (session + [r for r in network if r.key != "conn"], 0),
            "missing certificate": (session + [r for r in network if r.key != "leaf"], 0),
            "missing component": ([r for r in session if r.key != "diagnostic"] + network, 0),
            "session mismatch": (wrong_session + network, 0),
            "different configuration command": (wrong_command + network, 0),
            "ambiguous login": (session + [session[0]._replace(key="second-login")] + network, 0),
        }
        for case, (rows, shift) in cases.items():
            with self.subTest(case=case):
                result, _ = self.prediction(rows, shift=shift)
                self.assertTrue(CAMPAIGN_TACTICS.isdisjoint(result["ta_physical_ids"]))

    def test_one_connection_cannot_choose_between_two_equally_eligible_shells(self):
        alternate = []
        for row in session_rows():
            data = dict(row.raw)
            data["principal"] = "another-operator"
            for key in ("objectID", "actorID"):
                if data[key]:
                    data[key] += "-other"
            props = {**data["properties"], "session_id": "99", "logon_id": "other-logon"}
            # Separate installed paths keep both sets eligible for the rarity filter.
            for key in ("image_path", "command_line"):
                if key in props:
                    props[key] = props[key].replace("/usr/local/bin/", "/usr/local/sbin/").replace("/usr/bin/show", "/usr/sbin/show")
            alternate.append(row._replace(key=row.key + "-other", raw={**data, "properties": props}))

        alternate_result, _ = self.prediction(alternate + network_rows())
        self.assertTrue(CAMPAIGN_TACTICS.issubset(alternate_result["ta_physical_ids"]))
        competing_result, _ = self.prediction(session_rows() + alternate + network_rows())
        self.assertTrue(CAMPAIGN_TACTICS.isdisjoint(competing_result["ta_physical_ids"]))
