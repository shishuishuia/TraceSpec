import unittest

from tracespec.contest import predict
from tracespec.contest.detectors.data_transfer import DataTransferEvidence
from tracespec.contest.detectors.network_activity import NetworkActivityEvidence


HOST = "endpoint.test"
SENSOR = "data/sensor-primary"
TEMP_IMAGE = "/var/tmp/telemetry-fixture"
PUBLIC_IP = "1.1.1.1"
LOCAL_IP = "10.50.0.10"
DIGEST = "ab" * 32


def endpoint(detector, rid, kind, action, at, fields, *, actor="fixture-actor", host=HOST, boot="run-one"):
    detector.observe(rid, "data/collection", "ecar.json", {
        "object": kind, "action": action, "hostname": host, "boot_id": boot,
        "timestamp_ms": at * 1000, "properties": fields, "actorID": actor, "objectID": actor,
    })


def process(detector, *, path=TEMP_IMAGE, parent="/usr/bin/bash"):
    endpoint(detector, "launch", "PROCESS", "CREATE", 10, {"image_path": path, "parent_image_path": parent})


def connection(detector, index, at, *, destination=PUBLIC_IP, port=443, protocol="tcp", state="SF",
               local=False, path=TEMP_IMAGE, endpoint_enabled=True, boot="run-one", outcome=""):
    sport = 32000 + index
    detector.observe(f"connection-{index}", SENSOR, "conn.json", {
        "uid": f"session-{index}", "ts": at, "id.orig_h": LOCAL_IP, "id.orig_p": sport, "id.resp_h": destination,
        "id.resp_p": port, "proto": protocol, "conn_state": state, "local_orig": True, "local_resp": local,
        "orig_bytes": 128, "resp_bytes": 96,
    })
    if endpoint_enabled:
        endpoint(detector, f"flow-{index}", "FLOW", "CONNECT", at + 1, {
            "src_ip": LOCAL_IP, "src_port": sport, "dst_ip": destination, "dst_port": port,
            "protocol": protocol, "direction": "OUTBOUND", "image_path": path, "outcome": outcome,
        }, boot=boot)


def hits(detector):
    return {(tactic, rid) for tactic, _, rid in detector.matches()}


class NetworkActivityTests(unittest.TestCase):
    def discovery(self, *, path=TEMP_IMAGE, parent="/usr/bin/bash", repeated=False, endpoint_enabled=True):
        detector = NetworkActivityEvidence()
        process(detector, path=path, parent=parent)
        for index in range(6):
            destination = f"10.50.1.{1 if repeated else index + 1}"
            connection(detector, index, 20 + index, destination=destination, port=445,
                       state="S0", local=True, path=path, endpoint_enabled=endpoint_enabled)
        return detector

    def test_internal_discovery_with_exact_origin_and_destinations(self):
        result = hits(self.discovery())
        self.assertEqual(result, {("TA0007", f"connection-{index}") for index in range(6)}
                         | {("", "launch")} | {("", f"flow-{index}") for index in range(6)})
        self.assertFalse(hits(self.discovery(path="/usr/bin/inventory")))
        self.assertFalse(hits(self.discovery(parent="/usr/sbin/crond")))
        self.assertFalse(hits(self.discovery(repeated=True)))
        self.assertFalse(hits(self.discovery(endpoint_enabled=False)))

    def dns_activity(self, *, cross_sensor=False, common_query=False, qtype="TXT"):
        detector = NetworkActivityEvidence()
        process(detector)
        for index in range(4):
            at = 20 + index
            connection(detector, index, at, destination="10.51.0.20", port=53, protocol="udp", local=True)
            label = "ordinary" if common_query else "serviceprobeobservation" + str(index)
            detector.observe(f"dns-{index}", "data/unrelated-sensor" if cross_sensor else SENSOR, "dns.json", {
                "ts": at + .1, "uid": f"session-{index}", "query": f"{label}.sample.test",
                "qtype_name": qtype, "rcode_name": "NOERROR", "answers": ["fixture"],
            })
        return detector

    def test_unusual_dns_requires_sensor_scoped_uid_and_attributable_queries(self):
        result = hits(self.dns_activity())
        self.assertEqual({rid for tactic, rid in result if tactic == "TA0011"}, {f"dns-{index}" for index in range(4)})
        self.assertFalse(hits(self.dns_activity(cross_sensor=True)))
        self.assertFalse(hits(self.dns_activity(common_query=True)))
        self.assertFalse(hits(self.dns_activity(qtype="A")))

    def repeated(self, *, path=TEMP_IMAGE, times=(30, 60, 90, 120, 150), boot="run-one", outcome=""):
        detector = NetworkActivityEvidence()
        process(detector, path=path)
        for index, at in enumerate(times):
            connection(detector, index, at, path=path, boot=boot, outcome=outcome)
        return detector

    def test_periodic_outbound_uses_live_process_and_regular_timing(self):
        result = hits(self.repeated())
        self.assertEqual({rid for tactic, rid in result if tactic == "TA0011"},
                         {f"connection-{index}" for index in range(5)})
        self.assertFalse(hits(self.repeated(path="/usr/bin/update-service")))
        self.assertFalse(hits(self.repeated(times=(30, 45, 100, 120, 159))))
        self.assertFalse(hits(self.repeated(boot="other-boot")))
        self.assertFalse(hits(self.repeated(outcome="failure")))
        exited = self.repeated()
        endpoint(exited, "stop", "PROCESS", "TERMINATE", 100, {"image_path": TEMP_IMAGE})
        self.assertFalse(hits(exited))

    def test_conflicting_endpoint_flow_prevents_attribution(self):
        detector = self.repeated()
        endpoint(detector, "other-flow", "FLOW", "CONNECT", 31, {
            "src_ip": LOCAL_IP, "src_port": 32000, "dst_ip": PUBLIC_IP, "dst_port": 443,
            "protocol": "tcp", "direction": "OUTBOUND", "image_path": "/usr/bin/ordinary",
        }, host="other.test", actor="unrelated")
        self.assertFalse(hits(detector))


class DataTransferTests(unittest.TestCase):
    def transfer(self, *, path=TEMP_IMAGE, archive_digest=DIGEST, network_digest=DIGEST, network_source="HTTP",
                 originator=True, sensor=SENSOR, read_boot="run-one", sender=LOCAL_IP, connection_outcome="",
                 detector=None, read_archive=False, filename="", missing_bytes=0):
        detector = DataTransferEvidence() if detector is None else detector
        process(detector, path=path)
        for index in range(5):
            endpoint(detector, f"read-{index}", "FILE", "READ", 15 + index, {
                "image_path": path, "file_path": f"/srv/fixture/folder-{index % 2}/record-{index}.txt",
            }, boot=read_boot)
        endpoint(detector, "archive", "FILE", "WRITE", 25, {
            "image_path": path, "file_path": "/var/tmp/fixture.zip", "sha256": archive_digest,
        })
        if read_archive:
            endpoint(detector, "archive-read", "FILE", "READ", 28, {
                "image_path": path, "file_path": "/var/tmp/fixture.zip",
            })
        connection(detector, 0, 30, path=path, outcome=connection_outcome)
        detector.observe("file", sensor, "files.json", {
            "ts": 32, "fuid": "file-fixture", "conn_uids": ["session-0"], "tx_hosts": [sender], "rx_hosts": [PUBLIC_IP],
            "source": network_source, "is_orig": originator, "mime_type": "application/zip", "sha256": network_digest,
            "filename": filename, "total_bytes": 128, "seen_bytes": 128, "missing_bytes": missing_bytes,
        })
        return detector

    def test_shared_process_traffic_reaches_contest_output(self):
        class Records(list):
            def observe(self, rid, directory, filename, raw):
                self.append((rid, f"{directory}/{filename}", 1, raw))

        rows = self.transfer(detector=Records())
        result = predict(reversed(rows), {row[0] for row in rows})
        self.assertEqual(result["ta_physical_ids"], {"TA0009": ["archive"], "TA0010": ["file", "connection-0"]})
        self.assertEqual(set(result["physical_id_set"]), {row[0] for row in rows})

    def test_same_process_reads_archive_and_verifiable_outbound_transfer(self):
        result = hits(self.transfer())
        self.assertEqual({rid for tactic, rid in result if tactic == "TA0009"}, {"archive"})
        self.assertEqual({rid for tactic, rid in result if tactic == "TA0010"}, {"connection-0", "file"})
        self.assertIn(("", "flow-0"), result)
        self.assertTrue(all(("", f"read-{index}") in result for index in range(5)))

    def test_transfer_avoids_byte_count_inference_and_rejects_wrong_file_witness(self):
        cases = (
            {"archive_digest": ""},
            {"network_digest": "cd" * 32},
            {"network_source": "SSL"},
            {"originator": False},
            {"sensor": "data/other-sensor"},
            {"sender": "10.50.0.99"},
            {"connection_outcome": "failure"},
        )
        for controls in cases:
            with self.subTest(controls=controls):
                result = hits(self.transfer(**controls))
                self.assertIn(("TA0009", "archive"), result)
                self.assertFalse(any(tactic == "TA0010" for tactic, _ in result))

    def test_filename_fallback_requires_complete_file_and_exact_live_read(self):
        controls = {"archive_digest": "", "network_digest": "", "read_archive": True, "filename": "fixture.zip"}
        result = hits(self.transfer(**controls))
        self.assertIn(("TA0010", "file"), result)
        self.assertIn(("", "archive-read"), result)
        for change in ({"read_archive": False}, {"filename": "other.zip"}, {"missing_bytes": 1},
                       {"archive_digest": DIGEST, "network_digest": "cd" * 32}):
            with self.subTest(change=change):
                evidence = hits(self.transfer(**(controls | change)))
                self.assertIn(("TA0009", "archive"), evidence)
                self.assertFalse(any(tactic == "TA0010" for tactic, _ in evidence))

    def test_backup_and_unlinked_file_reads_do_not_imply_collection(self):
        self.assertFalse(hits(self.transfer(path="/usr/bin/backup-service")))
        self.assertFalse(hits(self.transfer(read_boot="previous")))
