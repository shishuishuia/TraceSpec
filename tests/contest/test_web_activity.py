"""Exercise web request and endpoint joins through the competition predictor."""

from datetime import datetime, timezone
import unittest

from tracespec.contest import predict


HOST = "app.example.test"
PEER = "192.0.2.20"
DESTINATION = "192.0.2.100"
ROUTE = "/tools/Report.php"
WORKER = "/usr/sbin/nginx"
EXPORT = f"data/{HOST}"


def endpoint(rid, at, kind, action, **fields):
    return rid, f"{EXPORT}/ecar.json", 1, {
        "object": kind, "action": action, "timestamp_ms": at * 1000, "hostname": HOST,
        "boot_id": "boot-one", **fields,
    }


def access(rid="request", at=140, route=ROUTE, export=EXPORT):
    stamp = datetime.fromtimestamp(at, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S %z")
    return rid, f"{export}/web_access.log", 1, {
        "raw_text": f'{PEER} - - [{stamp}] "POST {route}?view=status HTTP/1.1" 200 42 "-" "-"',
    }


def observations():
    return [
        endpoint("script", 125, "FILE", "WRITE", actorID="worker", pid=18,
                 properties={"image_path": WORKER, "file_path": "/var/www/html" + ROUTE}),
        endpoint("execution", 142, "PROCESS", "CREATE", objectID="child", actorID="worker", pid=23,
                 properties={"image_path": "/bin/sh", "parent_image_path": WORKER, "command_line": "sh worker"}),
    ]


def run(rows):
    return predict(reversed(rows), {row[0] for row in rows})


class WebActivityTests(unittest.TestCase):
    def test_web_request_requires_recent_exact_script_and_worker(self):
        basic = observations()
        expected = ["execution", "request", "script"]
        result = run(basic + [access()])
        self.assertEqual(result["physical_id_set"], expected)
        self.assertEqual(result["ta_physical_ids"], {"TA0002": ["execution"], "TA0003": ["script"]})

        controls = [
            access(route="/other/Report.php"),
            access(route=ROUTE.casefold()),
            access(at=130),
            access(export="data/other.example.test"),
        ]
        for guessed in controls:
            with self.subTest(guessed=guessed):
                self.assertNotIn("execution", run(basic + [guessed])["physical_id_set"])

    def test_conflicting_requests_or_worker_lifecycle_discard_link(self):
        records = observations()
        self.assertNotIn("execution", run(records + [access(), access("another", 141)])["physical_id_set"])
        end = endpoint("end", 132, "PROCESS", "TERMINATE", objectID="worker", pid=18,
                       properties={"image_path": WORKER})
        self.assertNotIn("execution", run(records + [end, access()])["physical_id_set"])
        records[1][3]["actorID"] = "other-worker"
        self.assertNotIn("execution", run(records + [access()])["physical_id_set"])

    def test_network_request_needs_time_bounded_server_address_binding(self):
        http = ("zeek", "data/sensor/http.json", 1, {
            "method": "POST", "uri": ROUTE, "status_code": 200, "id.orig_h": PEER, "id.resp_h": DESTINATION,
            "ts": 140.5,
        })
        lease = ("lease", "data/sensor/dhcp.json", 1, {
            "ts": 50, "lease_time": 450, "assigned_addr": DESTINATION, "host_name": "app",
            "domain": "example.test", "msg_types": ["ACK"],
        })
        records = observations() + [access(), http]
        self.assertNotIn("zeek", run(records)["physical_id_set"])
        self.assertEqual(run(records + [lease])["physical_id_set"], ["execution", "request", "script", "zeek"])
        duplicate = ("reassigned", *lease[1:3], lease[3] | {"host_name": "other"})
        self.assertNotIn("zeek", run(records + [lease, duplicate])["physical_id_set"])
