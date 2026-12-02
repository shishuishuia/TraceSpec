"""End-to-end checks on synthetic observations without training labels."""

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from typing import NamedTuple
import unittest

from tracespec.contest import run_contest


class Observation(NamedTuple):
    key: str
    host: str
    filename: str
    raw: dict


def process(key, action, seconds, *, host="app", boot="boot-one", instance="process-one", parent=""):
    return Observation(key, host, "ecar.json", {
        "object": "PROCESS", "action": action, "hostname": host, "timestamp_ms": seconds * 1000,
        "objectID": instance, "boot_id": boot, "pid": 713,
        "properties": {"image_path": "/usr/bin/bash", "parent_image_path": parent,
                       "command_line": "/usr/bin/bash -c :" if action == "CREATE" else ""},
    })


def opaque_id(*parts):
    return sha256("/".join(parts).encode()).hexdigest()[:24]


def write_scene(scene, rows, *, salt, reorder, shift, rename_hosts):
    index = {}
    files = defaultdict(list)
    ids = {}
    for row in reversed(rows) if reorder else rows:
        hostname = "host-" + opaque_id(salt, row.host) if rename_hosts else row.host
        path = f"data/{hostname}/{row.filename}"
        record = dict(row.raw)
        if "hostname" in record:
            record["hostname"] = hostname
        if "timestamp_ms" in record:
            record["timestamp_ms"] += shift * 1000
        if "ts" in record:
            record["ts"] += shift
        files[path].append(json.dumps(record))
        rid = "pr-" + opaque_id(salt, scene.name, row.key)
        ids[row.key] = rid
        index[rid] = {"filepath": path, "linenumber": len(files[path])}
    for relative, lines in files.items():
        path = scene / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    entries = list(index.items())
    if reorder:
        Random(31).shuffle(entries)
    (scene / "Label_Index.json").write_text(json.dumps(dict(entries)), encoding="utf-8")
    return ids


class ContestGeneralizationTests(unittest.TestCase):
    def test_evidence_survives_identity_time_and_order_changes_without_linking_controls(self):
        exit_row = process("linked-exit", "TERMINATE", 105)
        connection = Observation("web-connection", "sensor", "conn.json", {
            "ts": 101, "uid": "web-session", "id.orig_h": "192.0.2.32", "id.orig_p": 50000,
            "id.resp_h": "192.0.2.128", "id.resp_p": 80, "proto": "tcp",
        })
        request = Observation("web-request", "sensor", "http.json", {
            "ts": 102, "uid": "web-session", "uri": "/health", "status_code": 200,
            "host": "app.example.test",
        })
        mixed = [
            process("web-shell", "CREATE", 100, parent="/usr/sbin/nginx"),
            exit_row,
            Observation("server-script", "app", "ecar.json", {
                "object": "FILE", "action": "CREATE", "hostname": "app", "timestamp_ms": 103000,
                "properties": {"image_path": "/usr/sbin/nginx", "file_path": "/var/www/preview/status.php"},
            }),
            process("other-boot", "TERMINATE", 106, boot="boot-two"),
            process("other-instance", "TERMINATE", 107, instance="process-other"),
            process("other-host", "TERMINATE", 108, host="app-two"),
            process("scheduled-maintenance", "CREATE", 110, instance="scheduler-job", parent="/usr/sbin/cron"),
            connection,
            request,
        ]
        control = [exit_row, connection, request]
        positives = {"web-shell", "linked-exit", "server-script"}
        variants = (
            ("baseline", False, 0, False),
            ("identity-and-order", True, 0, True),
            ("shifted-clock", False, 1_706_000_000, False),
            ("combined", True, 1_706_000_000, True),
        )

        for salt, reorder, shift, rename_hosts in variants:
            with self.subTest(variant=salt), TemporaryDirectory() as directory:
                root = Path(directory)
                inputs, answers = root / "inputs", root / "answers"
                options = {"salt": salt, "reorder": reorder, "shift": shift, "rename_hosts": rename_hosts}
                # The control scene reuses identities and times. A prediction may only use local evidence.
                mixed_ids = write_scene(inputs / "case-one", mixed, **options)
                control_ids = write_scene(inputs / "case-two", control, **options)

                self.assertEqual(run_contest(inputs, answers), 0)
                self.assertEqual((answers / "done.txt").read_bytes(), b"")
                result = json.loads((answers / "case-one" / "predict.json").read_bytes())
                negative = json.loads((answers / "case-two" / "predict.json").read_bytes())
                self.assertEqual(negative, {"ta_physical_ids": {}, "physical_id_set": []})

                all_ids = set(mixed_ids.values()) | set(control_ids.values())
                expected = {mixed_ids[key] for key in positives}
                predicted = set(result["physical_id_set"]) | set(negative["physical_id_set"])
                tp = predicted & expected
                fp = predicted - expected
                fn = expected - predicted
                tn = all_ids - (expected | predicted)
                self.assertEqual((len(tp), len(fp), len(fn), len(tn)), (3, 0, 0, 9))
                self.assertEqual(result["ta_physical_ids"], {
                    "TA0002": [mixed_ids["web-shell"]], "TA0003": [mixed_ids["server-script"]],
                })
