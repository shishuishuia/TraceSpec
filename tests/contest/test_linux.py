import unittest

from tracespec.contest.detectors.linux import LinuxEvidence


class LinuxEvidenceTest(unittest.TestCase):
    def ecar(self, evidence, rid, obj, action, at, properties, *, actor="", directory="endpoint",
             hostname="", boot="", identity=None):
        evidence.observe(rid, directory, "ecar.json", {
            "object": obj, "action": action, "timestamp_ms": at * 1000,
            "objectID": rid if identity is None else identity, "actorID": actor,
            "principal": "user.test", "hostname": hostname, "boot_id": boot, "properties": properties,
        })

    def interactive(self, *, other_session=False, other_host=False, hostname="", boot="",
                    end_hostname=None, end_boot=None, split=False, short_syslog=False):
        evidence = LinuxEvidence()
        session = {"session_id": "12", "logon_id": "0x1234"}
        location = {"hostname": hostname, "boot": boot}
        self.ecar(evidence, "login", "USER_SESSION", "LOGIN", 10,
                  {**session, "session_type": "local", "outcome": "success"}, **location)
        authenticated_host = hostname.split(".", 1)[0] if short_syslog else hostname
        authenticated_host = authenticated_host or "host"
        syslog_dir = "syslog-collector" if split else "endpoint"
        evidence.observe("pam", syslog_dir, "syslog.log", {
            "raw_text": f'<86>1 1970-01-01T00:00:10Z {authenticated_host} login 10 pam [site id="office"] '
                        "pam_unix(login:session): session opened for user user.test(uid=123)"
        })
        evidence.observe("logind", syslog_dir, "syslog.log", {
            "raw_text": f"<86>1 1970-01-01T00:00:11Z {authenticated_host} systemd-logind 11 - - "
                        "New session 12 of user user.test."
        })
        create_dir = "process-collector" if split else "endpoint"
        self.ecar(evidence, "shell", "PROCESS", "CREATE", 12, {**session, "image_path": "/bin/bash"},
                  directory=create_dir, **location)
        for i, path in enumerate(("/usr/local/bin/widget", "/opt/bin/helper", "/usr/bin/sysview"), 50):
            identity = str(i)
            props = {**session, "session_id": 12, "image_path": path, "parent_image_path": "/bin/bash"}
            if other_session and i == 52:
                props["session_id"] = "13"
            self.ecar(evidence, identity, "PROCESS", "CREATE", i, props,
                      actor="shell", directory=create_dir, **location)
            end_dir = "termination-collector" if split else "endpoint"
            self.ecar(evidence, "end-" + identity, "PROCESS", "TERMINATE", i + 8, {"image_path": path},
                      directory="elsewhere" if other_host and i == 52 else end_dir, identity=identity,
                      hostname=end_hostname if i == 52 and end_hostname is not None else hostname,
                      boot=end_boot if i == 52 and end_boot is not None else boot)
        return evidence

    def test_interactive_cluster_matches_its_login_shell_and_lifecycle(self):
        hits = list(self.interactive().matches())
        self.assertEqual({tactic for tactic, _, _ in hits}, {"TA0002"})
        self.assertEqual({rid for _, _, rid in hits},
                         {"login", "shell", "pam", "logind", "50", "51", "52", "end-50", "end-51", "end-52"})
        ranked_rows = [rid for _, _, rid in sorted(hits, key=lambda hit: (-hit[1], hit[2]))]
        self.assertEqual(ranked_rows[:2], ["shell", "login"])

    def test_process_lifecycle_requires_same_host_and_session(self):
        self.assertEqual(list(self.interactive(other_host=True).matches()), [])
        self.assertEqual(list(self.interactive(other_session=True).matches()), [])

    def test_explicit_endpoint_identity_links_split_collectors_without_merging_hosts_or_boots(self):
        hits = list(self.interactive(hostname="Host.Corp.Test.", boot="run-1", split=True).matches())
        self.assertEqual({rid for _, _, rid in hits},
                         {"login", "shell", "pam", "logind", "50", "51", "52", "end-50", "end-51", "end-52"})
        self.assertEqual(list(self.interactive(hostname="host.corp.test", end_hostname="host.other.test").matches()), [])
        self.assertEqual(list(self.interactive(hostname="host.corp.test", boot="run-1", end_boot="run-2").matches()), [])

    def test_duplicate_process_key_in_same_boot_is_ambiguous(self):
        evidence = self.interactive(hostname="host.test", boot="run-1")
        properties = {"image_path": "/usr/bin/sysview"}
        self.ecar(evidence, "unrelated-boot", "PROCESS", "CREATE", 200, properties,
                  identity="52", hostname="host.test", boot="run-2")
        self.assertEqual(len(list(evidence.matches())), 10)
        self.ecar(evidence, "reused-identity", "PROCESS", "CREATE", 200, properties,
                  identity="52", hostname="host.test", boot="run-1")
        self.assertEqual(list(evidence.matches()), [])

    def test_syslog_short_hostname_needs_one_endpoint_identity_in_the_directory(self):
        evidence = self.interactive(hostname="host.first.test", short_syslog=True)
        self.assertIn("logind", {rid for _, _, rid in evidence.matches()})
        self.ecar(evidence, "other-host", "PROCESS", "CREATE", 100,
                  {"image_path": "/usr/bin/other"}, hostname="host.second.test")
        rows = {rid for _, _, rid in evidence.matches()}
        self.assertIn("shell", rows)
        self.assertTrue({"pam", "logind"}.isdisjoint(rows))

    def tls(self, *, source_port=49152, sensor="sensor", public_name="", endpoint_start=100,
            without_conn=False, ssl_port=None, without_cert=False):
        evidence = LinuxEvidence()
        self.ecar(evidence, "app", "PROCESS", "CREATE", endpoint_start, {"image_path": "/usr/bin/app"})
        self.ecar(evidence, "flow", "FLOW", "CONNECT", 820, {
            "image_path": "/usr/bin/app", "direction": "OUTBOUND", "protocol": "tcp",
            "src_ip": "10.0.0.2", "src_port": source_port, "dst_ip": "8.8.4.4", "dst_port": "443",
        }, actor="app")
        tuple_fields = {
            "id.orig_h": "10.0.0.2", "id.orig_p": 49152,
            "id.resp_h": "8.8.4.4", "id.resp_p": 443,
        }
        if not without_conn:
            evidence.observe("conn", sensor, "conn.json", {"uid": "conn-1", "ts": 820, "proto": "tcp", **tuple_fields})
        evidence.observe("ssl", "sensor", "ssl.json", {
            "uid": "conn-1", "ts": 821, "established": True, "cert_chain_fuids": ["cert-1"],
            "server_name": public_name,
            **({**tuple_fields, "id.orig_p": ssl_port} if ssl_port is not None else {}),
        })
        if not without_cert:
            evidence.observe("x509", "sensor", "x509.json", {
                "id": "cert-1", "host_cert": True, "certificate.subject": "CN=lab", "certificate.issuer": "CN=lab",
            })
        evidence.observe("file", "sensor", "files.json", {"conn_uids": ["conn-1"], "source": "SSL", "fuid": "cert-1"})
        evidence.observe("another-file", "sensor", "files.json", {
            "conn_uids": ["conn-2"], "source": "SSL", "fuid": "cert-1",
        })
        return evidence

    def test_unnamed_tls_correlates_only_when_endpoint_and_certificate_agree(self):
        hits = list(self.tls().matches())
        self.assertEqual({tactic for tactic, _, _ in hits}, {"TA0011"})
        self.assertEqual({rid for _, _, rid in hits}, {"app", "flow", "conn", "ssl", "x509", "file"})
        self.assertEqual(list(self.tls(source_port=49153).matches()), [])
        self.assertEqual(list(self.tls(sensor="different").matches()), [])
        self.assertEqual(list(self.tls(public_name="example.test").matches()), [])
        self.assertEqual(list(self.tls(endpoint_start=-100).matches()), [])

    def test_missing_conn_can_use_ssl_tuple_with_independent_certificate_and_process(self):
        hits = list(self.tls(without_conn=True, ssl_port=49152).matches())
        self.assertEqual({rid for _, _, rid in hits}, {"app", "flow", "ssl", "x509", "file"})
        self.assertEqual(list(self.tls(without_conn=True).matches()), [])
        self.assertEqual(list(self.tls(without_conn=True, ssl_port=49153).matches()), [])
        self.assertEqual(list(self.tls(without_conn=True, ssl_port=49152, without_cert=True).matches()), [])
        self.assertEqual(list(self.tls(ssl_port=49153).matches()), [])

    def test_tls_does_not_use_ended_actor_or_invalidate_uid_to_force_fallback(self):
        ended = self.tls(ssl_port=49152)
        self.ecar(ended, "end-app", "PROCESS", "TERMINATE", 300, {"image_path": "/usr/bin/app"}, identity="app")
        self.assertEqual(list(ended.matches()), [])
        conflicted = self.tls(ssl_port=49152)
        conflicted.observe("other", "sensor", "conn.json", {"uid": "conn-1", "ts": 820, "proto": "udp"})
        self.assertEqual(list(conflicted.matches()), [])

    def artifact_execution(self, *, execution_path="/var/tmp/cache-fixture", written_at=32,
                           writer="worker", writer_boot="current", worker_image="/usr/sbin/nginx"):
        evidence = LinuxEvidence()
        self.ecar(evidence, "worker", "PROCESS", "CREATE", 10, {"image_path": worker_image}, boot="current")
        self.ecar(evidence, "write", "FILE", "WRITE", written_at,
                  {"image_path": worker_image, "file_path": "/var/tmp/cache-fixture"},
                  actor=writer, boot=writer_boot)
        self.ecar(evidence, "execution", "PROCESS", "CREATE", 60,
                  {"image_path": execution_path, "parent_image_path": worker_image},
                  actor="worker", boot="current")
        return evidence

    def test_written_artifact_and_web_lineage_identify_execution(self):
        hits = list(self.artifact_execution().matches())
        self.assertEqual({(tactic, rid) for tactic, _, rid in hits}, {("TA0002", "execution"), ("", "write")})

    def test_artifact_requires_exact_path_actor_boot_order_and_risk_context(self):
        cases = (
            {"execution_path": "/var/tmp/Cache-Fixture"},
            {"execution_path": "/tmp/cache-fixture"},
            {"written_at": 61},
            {"written_at": 9},
            {"writer": "another-process"},
            {"writer_boot": "previous"},
            {"worker_image": "/usr/bin/maintenance"},
        )
        for options in cases:
            with self.subTest(options=options):
                self.assertEqual(list(self.artifact_execution(**options).matches()), [])

    def ssh_execution(self, *, read_path="", executed_artifact=False, terminal="/usr/sbin/sshd",
                      source="10.1.2.3", accepted_port="55201", read_boot="boot-1"):
        evidence = LinuxEvidence()
        scope = {"hostname": "edge.test", "boot": "boot-1"}
        session = {"session_id": "45", "logon_id": "109"}
        self.ecar(evidence, "remote-login", "USER_SESSION", "LOGIN", 30, {
            **session, "session_type": "ssh", "outcome": "success", "src_ip": source, "src_port": 55201,
        }, **scope)
        evidence.observe("sshd-accepted", "auth-collector", "syslog.log", {
            "raw_text": "<86>1 1970-01-01T00:00:30Z edge.test sshd-session 451 - - "
                        f"Accepted publickey for user.test from 10.1.2.3 port {accepted_port} ssh2",
        })
        self.ecar(evidence, "sshd", "PROCESS", "CREATE", 31,
                  {**session, "image_path": terminal}, **scope)
        self.ecar(evidence, "shell", "PROCESS", "CREATE", 35, {
            **session, "image_path": "/bin/bash", "parent_image_path": terminal,
        }, actor="sshd", **scope)
        self.ecar(evidence, "inspection", "PROCESS", "CREATE", 50, {
            **session, "image_path": "/usr/bin/head", "parent_image_path": "/bin/bash",
        }, actor="shell", **scope)
        if read_path:
            self.ecar(evidence, "read", "FILE", "READ", 52,
                      {"image_path": "/usr/bin/head", "file_path": read_path},
                      actor="inspection", hostname="edge.test", boot=read_boot)
        if executed_artifact:
            self.ecar(evidence, "stage", "FILE", "CREATE", 56,
                      {"image_path": "/bin/bash", "file_path": "/tmp/telemetry-fixture"}, actor="shell", **scope)
            self.ecar(evidence, "stage-start", "PROCESS", "CREATE", 57, {
                **session, "image_path": "/tmp/telemetry-fixture", "parent_image_path": "/bin/bash",
            }, actor="shell", **scope)
        return evidence

    def test_ssh_records_require_verified_post_login_activity(self):
        artifact = {(tactic, rid) for tactic, _, rid in self.ssh_execution(executed_artifact=True).matches()}
        self.assertEqual(artifact,
                         {("TA0002", "stage-start"), ("", "stage"), ("", "remote-login"), ("", "sshd-accepted")})
        credential = {(tactic, rid) for tactic, _, rid in self.ssh_execution(read_path="/etc/shadow").matches()}
        self.assertEqual(credential,
                         {("TA0006", "read"), ("", "inspection"), ("", "remote-login"), ("", "sshd-accepted")})
        self.assertEqual(list(self.ssh_execution(read_path="/etc/passwd").matches()), [])

    def test_ssh_correlation_rejects_different_source_port_boot_and_unverified_daemon(self):
        cases = (
            {"source": "10.1.2.4"},
            {"accepted_port": "55202"},
            {"read_boot": "boot-2"},
            {"terminal": "/tmp/sshd"},
        )
        for options in cases:
            with self.subTest(options=options):
                self.assertEqual(list(self.ssh_execution(read_path="/etc/shadow", **options).matches()), [])


if __name__ == "__main__":
    unittest.main()
