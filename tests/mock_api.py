"""Exercise the generated projects with Ansible against a local HTTPS API."""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "xc-http.inputs.json"
NAMESPACE = "/api/config/namespaces/ansible-sandbox"
POOL = f"{NAMESPACE}/origin_pools/ansible-sample-1-pool"
LB = f"{NAMESPACE}/http_loadbalancers/ansible-sample-1-http"
HTTPS_LB = f"{NAMESPACE}/http_loadbalancers/ansible-sample-1-https"
HEALTH = f"{NAMESPACE}/healthchecks/ansible-sample-1-health"
POOL_COLLECTION = POOL.rsplit("/", 1)[0]
LB_COLLECTION = LB.rsplit("/", 1)[0]
HEALTH_COLLECTION = HEALTH.rsplit("/", 1)[0]
TOKEN = secrets.token_urlsafe(32)


class XCServer(ThreadingHTTPServer):
    """Keep isolated config, revisions, write faults and request evidence."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), XCHandler)
        self.objects: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.errors: dict[tuple[str, str], tuple[int, bool]] = {}
        self.revision = 0
        self.stale = False
        self.missing_form = False


class XCHandler(BaseHTTPRequestHandler):
    """Implement just the configuration resources used by these examples."""

    server: XCServer

    def log_message(self, *_args):
        pass

    def respond(self, status: int, payload: Any = None) -> None:
        data = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_request(self):
        api = self.server
        url = urlsplit(self.path)
        method, path = self.command, url.path
        api.calls.append((method, path))
        if self.headers.get("Authorization") != f"APIToken {TOKEN}":
            self.respond(401)
            return
        error = api.errors.pop((method, path), None)
        if error and not error[1]:
            self.respond(error[0], {"message": TOKEN})
        elif method == "GET":
            self.read_object(path, parse_qs(url.query).get("response_format") == ["2"])
        elif method == "DELETE":
            dependents = {POOL: (LB, HTTPS_LB), HEALTH: (POOL,)}
            if any(target in api.objects for target in dependents.get(path, ())):
                self.respond(409)
            else:
                self.respond(200 if api.objects.pop(path, None) else 404)
        else:
            self.write_object(path, error)

    def read_object(self, path: str, want_form: bool) -> None:
        api = self.server
        if path == "/api/web/namespaces":
            self.respond(200, {"items": [{"name": "ansible-sandbox"}]})
            return
        if path not in api.objects:
            self.respond(404)
            return
        form = copy.deepcopy(api.objects[path])
        # Real servers can add writable defaults alongside managed values.
        if path == POOL:
            form["spec"]["origin_servers"][0]["public_name"]["refresh_interval"] = 0
        if path in (LB, HTTPS_LB):
            form["spec"]["default_route_pools"][0]["pool"]["tenant"] = ""
        self.respond(
            200,
            {
                **form,
                **(
                    {"replace_form": form} if want_form and not api.missing_form else {}
                ),
            },
        )

    def write_object(self, path: str, error: tuple[int, bool] | None) -> None:
        api = self.server
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.command == "POST":
            path += "/" + request["metadata"]["name"]
            if path in api.objects or (
                path in (LB, HTTPS_LB) and POOL not in api.objects
            ):
                self.respond(409)
                return
        if self.command == "PUT":
            existing = api.objects.get(path, {})
            if api.stale:
                existing["resource_version"] = "new-racer-version"
                api.stale = False
            if (
                not existing
                or request["resource_version"] != existing["resource_version"]
            ):
                self.respond(409)
                return
        if path == HTTPS_LB and not self.valid_https(request["spec"]):
            self.respond(400)
            return
        if (
            path == POOL
            and request["spec"].get("healthcheck")
            and HEALTH not in api.objects
        ):
            self.respond(409)
            return
        api.revision += 1
        request["resource_version"] = str(api.revision)
        api.objects[path] = request
        self.respond(error[0] if error else 200, {} if error else request)

    @staticmethod
    def valid_https(spec: dict) -> bool:
        listener = spec["https_auto_cert"]
        policies = {
            "default_security",
            "medium_security",
            "low_security",
            "custom_security",
        }
        return (
            not {"http", "https"} & spec.keys()
            and "port_ranges" not in listener
            and len(policies & listener["tls_config"].keys()) == 1
        )

    # These names are the standard http.server request dispatch interface.
    do_GET = do_POST = do_PUT = do_DELETE = handle_request  # noqa: N815


def tool_path(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        message = f"Required test tool is missing: {name}"
        raise RuntimeError(message)
    return path


class PlaybookRunner:
    """Generate a project and assert its effect on the mock API."""

    def __init__(self, scratch: Path, certificate: Path, server: XCServer):
        self.scratch = scratch
        self.server = server
        inputs = json.loads(SAMPLE.read_text(encoding="utf-8"))
        inputs["apiUrl"] = f"https://127.0.0.1:{server.server_port}"
        self.inputs = scratch / "inputs.json"
        self.inputs.write_text(json.dumps(inputs), encoding="utf-8")
        config = scratch / "ansible.cfg"
        config.write_text("[defaults]\n", encoding="utf-8")
        self.env = {
            **os.environ,
            "SSL_CERT_FILE": str(certificate),
            "XCSH_API_TOKEN": TOKEN,
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_NOCOLOR": "1",
        }
        self.ansible = tool_path("ansible-playbook")
        self.project = scratch / "pilot"
        self.params: dict[str, Any] = {}

    def generate(self, example: str | None = None) -> None:
        self.project = self.scratch / (example or "pilot")
        # All executable arguments belong to this test or its private fixture.
        subprocess.run(  # noqa: S603
            [
                sys.executable,
                str(ROOT / "scripts" / "generate.py"),
                "--input",
                str(self.inputs),
                "--output",
                str(self.project),
                *(["--example", example] if example else []),
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        self.params = json.loads(
            (self.project / "pilot-vars.json").read_text(encoding="utf-8")
        )

    def __call__(
        self,
        playbook: str,
        *flags: str,
        changed: int | None = None,
        error: str | None = None,
        writes: tuple[tuple[str, str], ...] = (),
    ) -> None:
        (self.project / "pilot-vars.json").write_text(
            json.dumps(self.params), encoding="utf-8"
        )
        self.server.calls.clear()
        # This executes only the generated test playbooks.
        result = subprocess.run(  # noqa: S603
            [self.ansible, "-i", "inventory.yml", f"{playbook}.yml", *flags],
            cwd=self.project,
            env=self.env,
            text=True,
            capture_output=True,
            timeout=90,
            check=False,
        )
        output = result.stdout + result.stderr
        assert TOKEN not in output
        assert (result.returncode == 0) == (error is None), output
        if error:
            assert error in output, output
        if changed is not None:
            assert re.search(rf"changed={changed}\b", output), output
        actual = [call for call in self.server.calls if call[0] != "GET"]
        assert actual == list(writes), (actual, writes, output)


def http_campaign(run: PlaybookRunner, server: XCServer) -> None:
    run.generate()
    run("apply", "--syntax-check")
    run("apply", "--check", changed=2)
    run("inspect", changed=0)

    # The first POST succeeds server-side and its acknowledgment is lost.
    server.errors["POST", POOL_COLLECTION] = (503, True)
    run("apply", changed=2, writes=(("POST", POOL_COLLECTION), ("POST", LB_COLLECTION)))
    run("apply", changed=0)

    run.params["xc_route_weight"] = 2
    run("apply", "--check", changed=1)
    run("apply", changed=1, writes=(("PUT", LB),))
    run("apply", changed=0)

    run.params["xc_origin_port"] = 8080
    server.objects[POOL]["spec"]["other_api_field"] = "preserve"
    server.objects[POOL]["metadata"]["description"] = "preserve"
    server.missing_form = True
    run("apply", error="no usable replace_form")
    server.missing_form = False
    server.stale = True
    run("apply", error="stale resource_version", writes=(("PUT", POOL),))
    assert server.objects[POOL]["spec"]["port"] == 80

    server.errors["PUT", POOL] = (503, False)
    run("apply", error="Independent GET did not confirm", writes=(("PUT", POOL),))
    assert server.calls[-1] == ("GET", POOL)
    run("apply", changed=1, writes=(("PUT", POOL),))
    assert server.objects[POOL]["spec"]["other_api_field"] == "preserve"
    assert server.objects[POOL]["metadata"]["description"] == "preserve"
    assert (
        server.objects[POOL]["spec"]["origin_servers"][0]["public_name"][
            "refresh_interval"
        ]
        == 0
    )
    run("apply", changed=0)

    server.errors["GET", POOL] = (403, False)
    run("apply", error="Check the token and its namespace access.")
    server.errors["GET", POOL] = (429, False)
    run("apply", error="XC throttled the request.")

    server.objects[LB]["metadata"]["labels"]["ansible-pilot"] = "another-owner"
    run("teardown", error="unexpected identity or ownership")
    server.objects[LB]["metadata"]["labels"]["ansible-pilot"] = "sample-1"
    run("teardown", "--check", changed=2)
    run("teardown", changed=2, writes=(("DELETE", LB), ("DELETE", POOL)))
    assert not server.objects
    run("teardown", changed=0)


def https_campaign(run: PlaybookRunner, server: XCServer) -> None:
    run.generate("https")
    run("apply", "--check", changed=2)
    run("apply", changed=2, writes=(("POST", POOL_COLLECTION), ("POST", LB_COLLECTION)))
    run("inspect", changed=0)
    run("apply", changed=0)
    https = server.objects[HTTPS_LB]["spec"]["https_auto_cert"]
    assert https["port"] == 443
    assert https["http_redirect"] is True
    assert https["tls_config"] == {"default_security": {}}
    https["server_name"] = "preserve"
    server.objects[HTTPS_LB]["spec"]["http"] = {"port": 80}
    https["port_ranges"] = "443"
    run.params.update(xc_tls_policy="medium_security", xc_add_hsts=True)
    run("apply", "--check", changed=1)
    server.errors["PUT", HTTPS_LB] = (503, True)
    run("apply", changed=1, writes=(("PUT", HTTPS_LB),))
    result = server.objects[HTTPS_LB]["spec"]
    assert "http" not in result
    assert result["https_auto_cert"] == {
        "port": 443,
        "http_redirect": True,
        "add_hsts": True,
        "tls_config": {"medium_security": {}},
        "server_name": "preserve",
    }
    run("apply", changed=0)
    run.params.update(xc_tls_policy="default_security", xc_add_hsts=False)
    server.stale = True
    run("apply", error="stale resource_version", writes=(("PUT", HTTPS_LB),))
    run("apply", changed=1, writes=(("PUT", HTTPS_LB),))
    run("teardown", changed=2, writes=(("DELETE", HTTPS_LB), ("DELETE", POOL)))
    assert not server.objects


def health_campaign(run: PlaybookRunner, server: XCServer) -> None:
    run.generate("https-health")
    run("apply", "--check", changed=3)
    run(
        "apply",
        changed=3,
        writes=(
            ("POST", HEALTH_COLLECTION),
            ("POST", POOL_COLLECTION),
            ("POST", LB_COLLECTION),
        ),
    )
    run("apply", changed=0)
    assert server.objects[POOL]["spec"]["healthcheck"] == [
        {"name": "ansible-sample-1-health", "namespace": "ansible-sandbox"}
    ]
    run.params["xc_origin_health_path"] = "/httpbin/status/404"
    server.objects[HEALTH]["metadata"]["labels"]["ansible-pilot"] = "another-owner"
    run("apply", error="unexpected identity or ownership")
    server.objects[HEALTH]["metadata"]["labels"]["ansible-pilot"] = "sample-1"
    run("apply", "--check", changed=1)
    run("apply", changed=1, writes=(("PUT", HEALTH),))
    assert (
        server.objects[HEALTH]["spec"]["http_health_check"]["path"]
        == "/httpbin/status/404"
    )
    run.params["xc_origin_health_path"] = "/httpbin/status/200"
    run("apply", changed=1, writes=(("PUT", HEALTH),))
    run("apply", changed=0)
    run(
        "teardown",
        changed=3,
        writes=(("DELETE", HTTPS_LB), ("DELETE", POOL), ("DELETE", HEALTH)),
    )
    assert not server.objects


def campaign(scratch: Path) -> None:
    certificate = scratch / "cert.pem"
    key = scratch / "key.pem"
    # Generate a test-owned certificate for the loopback listener.
    subprocess.run(  # noqa: S603
        [
            tool_path("openssl"),
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    with XCServer() as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        runner = PlaybookRunner(scratch, certificate, server)
        try:
            http_campaign(runner, server)
            https_campaign(runner, server)
            health_campaign(runner, server)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ansible-mock-") as directory:
        campaign(Path(directory))
    sys.stdout.write("Mock XC lifecycle passed with direct Ansible\n")
