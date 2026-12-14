"""Tests for scripts/mezmo_scan.py, shared with the Codex plugin, and setup's scan command.

Every probe runs against fakes: kubectl and docker are shell scripts in a temp folder that log their argv,
and HOME and the file system root are temp folders. No test reads the developer's own configs.
"""

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402,F401  (puts scripts/ on sys.path and isolates HOME)
import mezmo_scan as scan  # noqa: E402
import mezmo_setup as setup  # noqa: E402

SECRETS = ("sk-live-0d1e2a3d4b5e6e7f", "TOPSECRETBEARER", "hunter2-password", "AKIAEXAMPLESECRETKEY")
# What the scan may run, written out here, not read from the module: widening ALLOWED_COMMANDS fails this test.
READ_ONLY = {
    "kubectl config current-context",
    "kubectl config get-contexts -o name",
    "kubectl get namespaces -o name --request-timeout=5s",
    "docker ps --format {{.Names}}",
}


class Machine:
    """A fake machine: a bin folder for PATH, a HOME and a file system root, all temp folders."""

    def __init__(self, case: unittest.TestCase) -> None:
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-scan-"))
        case.addCleanup(__import__("shutil").rmtree, self.dir, True)
        self.bin, self.home, self.root = self.dir / "bin", self.dir / "home", self.dir / "root"
        for folder in (self.bin, self.home, self.root):
            folder.mkdir()
        self.log = self.dir / "argv.log"

    def tool(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(f'#!/bin/sh\necho "{name} $*" >> "{self.log}"\n{textwrap.dedent(body)}')
        path.chmod(0o755)

    def kubectl(self, namespaces: str = "exit 0", current: str = "echo prod-east") -> None:
        self.tool("kubectl", f"""\
            case "$*" in
              "config get-contexts -o name") printf 'prod-east\\ndev\\n' ;;
              "config current-context") {current} ;;
              "get namespaces -o name --request-timeout=5s") {namespaces} ;;
              *) exit 9 ;;
            esac
            """)

    def file(self, relative: str, text: str, home: bool = False) -> pathlib.Path:
        path = (self.home if home else self.root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
        return path

    def scan(self, timeout: float = scan.PROBE_SECONDS) -> dict:
        path = str(self.bin)
        return scan.scan(home=self.home, root=self.root, path=path, environ={"PATH": path},
                         run=scan.make_runner(path, timeout))

    def ran(self) -> set:
        return set(self.log.read_text().splitlines()) if self.log.exists() else set()


class ProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.machine = Machine(self)

    def test_kubernetes_lists_contexts_and_the_current_contexts_namespaces(self) -> None:
        self.machine.kubectl(namespaces="printf 'namespace/default\\nnamespace/payments\\n'")
        kube = self.machine.scan()["scan"]["kubernetes"]
        self.assertEqual(kube["status"], "found")
        self.assertEqual(kube["current_context"], "prod-east")
        self.assertEqual(kube["contexts"], ["prod-east", "dev"])
        self.assertEqual(kube["namespaces"], ["default", "payments"])

    def test_no_current_context_lists_no_namespaces(self) -> None:
        self.machine.kubectl(current="echo 'error: current-context is not set' >&2; exit 1")
        kube = self.machine.scan()["scan"]["kubernetes"]
        self.assertIsNone(kube["current_context"])
        self.assertEqual(kube["namespaces_status"], "skipped")
        self.assertNotIn("kubectl get namespaces -o name --request-timeout=5s", self.machine.ran())

    def test_docker_counts_and_names_running_containers(self) -> None:
        self.machine.tool("docker", "printf 'api\\ndb\\n'\n")
        docker = self.machine.scan()["scan"]["docker"]
        self.assertEqual((docker["status"], docker["running"], docker["containers"]), ("found", 2, ["api", "db"]))

    def test_a_failed_command_is_an_error_with_its_exit_code_never_its_output(self) -> None:
        leak = "echo 'Cannot connect: token=hunter2-password' >&2\necho hunter2-password\nexit 1\n"
        self.machine.tool("docker", leak)
        result = self.machine.scan()
        docker = result["scan"]["docker"]
        self.assertEqual(docker["status"], "error")
        self.assertIn("exited 1", docker["detail"])
        self.assertNotIn("hunter2-password", json.dumps(result) + scan.summary(result))

    def test_missing_tools_are_reported_absent_and_the_scan_still_succeeds(self) -> None:
        result = self.machine.scan()
        found = result["scan"]
        for name in ("kubernetes", "docker", "aws", "gcloud", "azure"):
            self.assertEqual(found[name]["status"], "absent", name)
        self.assertEqual(found["collectors"], [])
        self.assertEqual(result["proposals"], [])
        self.assertIn("No Mezmo pipeline source to propose", scan.summary(result))

    def test_a_hung_tool_times_out_and_its_children_are_ended(self) -> None:
        # The child it leaves holding stdout must not keep the scan waiting either.
        self.machine.tool("kubectl", "/bin/sleep 30 &\n/bin/sleep 30\n")
        start = time.monotonic()
        kube = self.machine.scan(timeout=0.5)["scan"]["kubernetes"]
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(kube["status"], "timeout")

    def test_a_timeout_on_namespaces_keeps_the_contexts(self) -> None:
        self.machine.kubectl(namespaces="/bin/sleep 30")
        kube = self.machine.scan(timeout=0.5)["scan"]["kubernetes"]
        self.assertEqual((kube["status"], kube["namespaces_status"]), ("found", "timeout"))
        self.assertIn("namespaces timeout", scan.summary(self.machine.scan(timeout=0.5)))

    def test_the_scan_runs_only_the_read_only_commands(self) -> None:
        self.machine.kubectl(namespaces="echo namespace/default")
        self.machine.tool("docker", "echo api\n")
        for name in ("aws", "gcloud", "az"):
            self.machine.tool(name, "exit 0\n")
        self.machine.scan()
        self.assertEqual(self.machine.ran(), READ_ONLY)
        self.assertEqual({" ".join(argv) for argv in scan.ALLOWED_COMMANDS}, READ_ONLY)

    def test_the_runner_refuses_any_other_command(self) -> None:
        run = scan.make_runner(str(self.machine.bin))
        for argv in (("kubectl", "delete", "namespace", "default"), ("docker", "rm", "api"), ("sh", "-c", "true")):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                run(argv)

    def test_cloud_profiles_come_from_config_headers_never_credentials(self) -> None:
        self.machine.file(".aws/config", """\
            [default]
            region = us-east-1
            [profile dev]
            aws_secret_access_key = AKIAEXAMPLESECRETKEY
            [sso-session corp]
            """, home=True)
        self.machine.file(".aws/credentials", "[leaked]\naws_secret_access_key = AKIAEXAMPLESECRETKEY\n", home=True)
        self.machine.file(".config/gcloud/configurations/config_default", "[core]\naccount = me@example.test\n",
                          home=True)
        self.machine.file(".config/gcloud/configurations/config_staging", "", home=True)
        self.machine.file(".azure/azureProfile.json", '{"subscriptions": [{"name": "hunter2-password"}]}', home=True)
        read = []
        real = scan.read_text
        with patch.object(scan, "read_text", side_effect=lambda path: read.append(path.name) or real(path)):
            result = self.machine.scan()
        found = result["scan"]
        self.assertEqual(found["aws"]["profiles"], ["default", "dev"])
        self.assertEqual(found["gcloud"]["profiles"], ["default", "staging"])
        self.assertEqual((found["azure"]["status"], found["azure"]["profiles"]), ("found", []))
        self.assertNotIn("credentials", read)
        shown = json.dumps(result) + scan.summary(result)
        for secret in SECRETS + ("me@example.test", "leaked", "us-east-1"):
            self.assertNotIn(secret, shown)

    def test_collector_configs_report_source_types_and_never_values(self) -> None:
        m = self.machine
        m.file("etc/otelcol-contrib/config.yaml", """\
            receivers:
              otlp:
                protocols:
                  grpc:
                    endpoint: 0.0.0.0:4317
              filelog/app:
                include: [/var/log/app/*.log]
            exporters:
              otlphttp:
                headers:
                  authorization: Bearer TOPSECRETBEARER
                  api_key: sk-live-0d1e2a3d4b5e6e7f
            service:
              pipelines:
                logs:
                  receivers: [otlp, filelog/app]
            """)
        m.file("etc/vector/vector.toml", """\
            [sources.app_logs]
            type = "file"
            include = ["/var/log/app.log"]
            [sources.k8s]
            type = "kubernetes_logs"
            [sinks.out]
            type = "http"
            auth.password = "hunter2-password"
            """)
        m.file("etc/fluent-bit/fluent-bit.conf", """\
            [INPUT]
                Name   tail
                Path   /var/log/*.log
            [INPUT]
                Name   systemd
            [OUTPUT]
                Name   http
                Http_Passwd hunter2-password
            """)
        m.file("opt/homebrew/etc/vector/vector.yaml", """\
            sources:
              my_journal:
                type: journald
                password: hunter2-password
              demo:
                type: "demo_logs"
            sinks:
              out:
                type: console
            """)
        result = m.scan()
        types = {item["path"]: item["types"] for item in result["scan"]["collectors"]}
        self.assertEqual(types, {
            "/etc/otelcol-contrib/config.yaml": ["filelog", "otlp"],
            "/etc/vector/vector.toml": ["file", "kubernetes_logs"],
            "/opt/homebrew/etc/vector/vector.yaml": ["demo_logs", "journald"],
            "/etc/fluent-bit/fluent-bit.conf": ["systemd", "tail"],
        })
        shown = json.dumps(result) + scan.summary(result)
        for secret in SECRETS + ("0.0.0.0:4317", "/var/log/app", "app_logs", "my_journal"):
            self.assertNotIn(secret, shown)

    def test_fluent_bit_yaml_and_vector_json_inputs(self) -> None:
        yaml = """\
            pipeline:
              inputs:
                - name: tail
                  path: /var/log/*.log
                  processors:
                    logs:
                      - name: content_modifier
                - tag: sys
                  name: systemd
              outputs:
                - name: stdout
            """
        self.assertEqual(scan.fluent_bit_inputs(textwrap.dedent(yaml), ".yaml"), ["systemd", "tail"])
        text = json.dumps({"sources": {"a": {"type": "file", "token": "x"}, "b": {"type": "Bad Type"}},
                           "sinks": {"c": {"type": "http"}}})
        self.assertEqual(scan.vector_sources(text, ".json"), ["file"])
        self.assertEqual(scan.vector_sources("{not json", ".json"), [])

    def test_an_unreadable_config_is_an_error_not_a_crash(self) -> None:
        path = self.machine.file("etc/otelcol/config.yaml", "receivers:\n  otlp:\n")
        with patch.object(scan, "read_text", side_effect=lambda p: (_ for _ in ()).throw(PermissionError(13, "no"))
                          if p == path else None):
            collectors = self.machine.scan()["scan"]["collectors"]
        self.assertEqual([(c["path"], c["status"]) for c in collectors], [("/etc/otelcol/config.yaml", "error")])

    def test_log_dirs_that_exist_are_listed(self) -> None:
        (self.machine.root / "var/log").mkdir(parents=True)
        (self.machine.home / "Library/Logs").mkdir(parents=True)
        dirs = self.machine.scan()["scan"]["log_dirs"]
        self.assertEqual(dirs, ["/var/log", str(self.machine.home / "Library/Logs")])


class ProposalTests(unittest.TestCase):
    def test_each_finding_maps_to_a_mezmo_source_type(self) -> None:
        m = Machine(self)
        m.kubectl(namespaces="echo namespace/default")
        m.tool("docker", "echo api\n")
        m.file(".aws/config", "[default]\n", home=True)
        m.file("etc/otelcol/config.yaml", "receivers:\n  otlp:\n")
        (m.root / "var/log").mkdir(parents=True)
        result = m.scan()
        pairs = [(item["from"], item["source_type"]) for item in result["proposals"]]
        self.assertEqual(pairs, [("kubernetes", "mezmo-agent"), ("docker", "fluent"), ("aws", "kinesis-firehose"),
                                 ("aws", "s3"), ("otel-collector", "open-telemetry"), ("log-dirs", "mezmo-agent")])
        self.assertEqual(result["changed"], "nothing")
        text = scan.summary(result)
        self.assertIn("Proposed Mezmo pipeline sources (none is created):", text)
        self.assertIn("open-telemetry", text)

    def test_the_source_types_are_get_node_catalog_names(self) -> None:
        # The source node types Mezmo's pipeline node catalog lists; a renamed or invented one fails here.
        catalog = {"http", "fluent", "mezmo-agent", "open-telemetry", "kafka", "s3", "sqs", "kinesis-firehose",
                   "azure-event-hub", "prometheus-remote-write", "splunk-hec", "logstash", "webhook", "http-client"}
        self.assertLessEqual({kind for _, kind, _ in scan.SOURCE_KINDS}, catalog)


def env(m: Machine) -> dict:
    """The scan's environment: this fake machine's HOME and PATH, and no cloud config path from the real one."""
    return {"HOME": str(m.home), "PATH": str(m.bin), "AWS_CONFIG_FILE": str(m.home / ".aws" / "config"),
            "CLOUDSDK_CONFIG": str(m.home / ".config" / "gcloud"), "AZURE_CONFIG_DIR": str(m.home / ".azure"),
            "MEZMO_EXPERIMENTAL": "scan"}


class ScanCommandTests(unittest.TestCase):
    def test_setup_scan_prints_json_and_changes_nothing(self) -> None:
        m = Machine(self)
        m.file(".aws/config", "[profile dev]\n", home=True)
        before = sorted(str(p) for p in m.dir.rglob("*"))
        out = io.StringIO()
        with patch.dict(os.environ, env(m)), contextlib.redirect_stdout(out):
            code = setup.main(["scan", "--json"])
        self.assertEqual(code, 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["scan"]["aws"]["profiles"], ["dev"])
        self.assertEqual(sorted(str(p) for p in m.dir.rglob("*")), before)

    def test_setup_scan_prints_a_summary(self) -> None:
        m = Machine(self)
        out = io.StringIO()
        with patch.dict(os.environ, env(m)), contextlib.redirect_stdout(out):
            self.assertEqual(setup.main(["scan"]), 0)
        self.assertIn("read only; nothing was changed", out.getvalue())
        self.assertIn("Kubernetes  absent", out.getvalue())

    def test_setup_scan_is_off_unless_mezmo_experimental_names_scan(self) -> None:
        m = Machine(self)
        m.kubectl()
        m.tool("docker", "echo api\n")
        for value in ("", "admin-policy-apply"):
            with self.subTest(value=value):
                out, err = io.StringIO(), io.StringIO()
                with patch.dict(os.environ, {**env(m), "MEZMO_EXPERIMENTAL": value}), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = setup.main(["scan", "--json"])
                self.assertNotEqual(code, 0)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("MEZMO_EXPERIMENTAL=scan", err.getvalue())
                self.assertEqual(m.ran(), set())  # no probe ran


if __name__ == "__main__":
    unittest.main()
