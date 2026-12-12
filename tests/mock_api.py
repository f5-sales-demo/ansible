"""Exercise the standalone playbooks against a local HTTPS XC API."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
PROJECT = EXAMPLES / "xc-http"
FIXTURE = EXAMPLES / "fixtures" / "widget-api" / "openapi.json"
SAMPLE = EXAMPLES / "xc-http.inputs.json"
MOCK_NAMESPACE = "example-sandbox"
CONFIG_PATH = f"/api/config/namespaces/{MOCK_NAMESPACE}"
POOL = f"{CONFIG_PATH}/origin_pools/ansible-sample-1-pool"
LB = f"{CONFIG_PATH}/http_loadbalancers/ansible-sample-1-http"
HTTPS_LB = f"{CONFIG_PATH}/http_loadbalancers/ansible-sample-1-https"
HEALTH = f"{CONFIG_PATH}/healthchecks/ansible-sample-1-health"
POOL_COLLECTION = POOL.rsplit("/", 1)[0]
LB_COLLECTION = LB.rsplit("/", 1)[0]
HEALTH_COLLECTION = HEALTH.rsplit("/", 1)[0]
API_DEFINITION_COLLECTION = f"{CONFIG_PATH}/api_definitions"
API_DEFINITION = f"{API_DEFINITION_COLLECTION}/ansible-sample-1-api"
WAF_COLLECTION = f"{CONFIG_PATH}/app_firewalls"
WAF = f"{WAF_COLLECTION}/ansible-sample-1-waf"
SWAGGER_COLLECTION = (
    f"/api/object_store/namespaces/{MOCK_NAMESPACE}/stored_objects/swagger"
)
SWAGGER_NAME = "ansible-sample-1-swagger"
SWAGGER = f"{SWAGGER_COLLECTION}/{SWAGGER_NAME}"
VERSION = "2026-12-09.fixture_v1"
EXACT_SWAGGER = f"{SWAGGER}/{VERSION}"
TOKEN = secrets.token_urlsafe(32)
FALLBACK = "wrong-legacy-fixture"
SECURITY = {
    "https-waf": "app_firewall",
    "https-api-discovery": "enable_api_discovery",
    "https-rate-limit": "rate_limit",
    "https-ip-reputation": "enable_ip_reputation",
    "https-malicious-user-detection": "enable_malicious_user_detection",
}
PLAYBOOKS = ("inspect", "apply", "verify", "teardown")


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
        self.swagger: dict[str, dict[str, Any]] = {}
        self.upload_received = Event()
        self.resume_upload = Event()
        self.resume_upload.set()

    @property
    def origin(self) -> str:
        return f"https://127.0.0.1:{self.server_port}"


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
        elif path.startswith(SWAGGER_COLLECTION):
            self.handle_storage(method, path, parse_qs(url.query), error)
        elif method == "GET":
            self.read_object(path, parse_qs(url.query).get("response_format") == ["2"])
        elif method == "DELETE":
            dependents = {
                POOL: (LB, HTTPS_LB),
                HEALTH: (POOL,),
                API_DEFINITION: (HTTPS_LB,),
                WAF: (HTTPS_LB,),
            }
            if any(target in api.objects for target in dependents.get(path, ())):
                self.respond(409)
            else:
                self.respond(200 if api.objects.pop(path, None) else 404)
        else:
            self.write_object(path, error)

    def handle_storage(self, method, path, query, error) -> None:
        api = self.server
        if method == "GET" and path == SWAGGER_COLLECTION:
            assert query == {
                "name": [SWAGGER_NAME],
                "query_type": ["EXACT_MATCH"],
                "latest_version_only": ["false"],
            }
            versions = [{"version": version} for version in api.swagger]
            items = [{"name": f"{MOCK_NAMESPACE}/{SWAGGER_NAME}", "versions": versions}]
            self.respond(200, {"items": items if versions else []})
        elif method == "PUT" and path == SWAGGER:
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert request["namespace"] == MOCK_NAMESPACE
            assert request["name"] == SWAGGER_NAME
            assert request["object_type"] == "swagger"
            assert request["content_format"] == "json"
            api.swagger[VERSION] = storage_record(api, request["string_value"])
            if not api.resume_upload.is_set():
                api.upload_received.set()
                assert api.resume_upload.wait(45), (
                    "Timed out awaiting the competing run"
                )
            self.respond(error[0] if error else 200)
        elif method == "GET" and path.startswith(f"{SWAGGER}/"):
            record = api.swagger.get(path.rsplit("/", 1)[-1])
            self.respond(200 if record else 404, record)
        elif method == "DELETE" and path == EXACT_SWAGGER:
            if API_DEFINITION in api.objects:
                self.respond(409)
            else:
                deleted = api.swagger.pop(VERSION, None)
                self.respond(error[0] if error else 200 if deleted else 404)
        else:
            self.respond(404)

    def read_object(self, path: str, want_form: bool) -> None:
        api = self.server
        if path == "/api/web/namespaces":
            self.respond(200, {"items": [{"name": MOCK_NAMESPACE}]})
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
        if path == API_DEFINITION and (
            request["spec"]["swagger_specs"] != [api.origin + EXACT_SWAGGER]
            or VERSION not in api.swagger
        ):
            self.respond(409)
            return
        if path == HTTPS_LB and (
            (
                "api_specification" in request["spec"]
                and API_DEFINITION not in api.objects
            )
            or ("app_firewall" in request["spec"] and WAF not in api.objects)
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


def storage_record(api: XCServer, text: str) -> dict:
    return {
        "metadata": {
            "namespace": MOCK_NAMESPACE,
            "name": SWAGGER_NAME,
            "version": VERSION,
            "url": api.origin + EXACT_SWAGGER,
        },
        "string_value": text,
    }


class PlaybookRunner:
    """Run the documented entry points and assert their effect on the mock API."""

    def __init__(self, scratch: Path, certificate: Path, server: XCServer):
        self.scratch = scratch
        self.server = server
        inputs = json.loads(SAMPLE.read_text(encoding="utf-8"))
        inputs.update(apiUrl=server.origin, namespace=MOCK_NAMESPACE)
        self.inputs = scratch / "inputs.json"
        self.inputs.write_text(json.dumps(inputs), encoding="utf-8")
        config = scratch / "ansible.cfg"
        config.write_text("[defaults]\n", encoding="utf-8")
        self.env = {
            **os.environ,
            "SSL_CERT_FILE": str(certificate),
            "F5XC_API_TOKEN": TOKEN,
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_NOCOLOR": "1",
        }
        self.env.pop("XCSH_API_TOKEN", None)
        self.ansible = tool_path("ansible-playbook")
        self.project = scratch / "pilot"
        self.params: dict[str, Any] = {}

    def prepare(self, example: str = "http") -> None:
        self.project = self.scratch / example
        self.project.mkdir(mode=0o700)
        shutil.copytree(PROJECT, self.project, dirs_exist_ok=True)
        self.params = json.loads(
            (self.project / "pilot-vars.json").read_text(encoding="utf-8")
        )
        self.edit_site(xc_api_url=self.server.origin, xc_namespace=MOCK_NAMESPACE)
        if example != "http":
            shutil.copyfile(
                EXAMPLES / "profiles" / f"{example}.json", self.project / "profile.json"
            )
        if example == "https-api":
            shutil.copyfile(FIXTURE, self.project / "openapi.json")

    def edit_site(self, **values: Any) -> None:
        self.params.update(values)
        (self.project / "pilot-vars.json").write_text(
            json.dumps(self.params), encoding="utf-8"
        )

    def generate_legacy(self) -> None:
        self.project = self.scratch / "legacy"
        # All executable arguments belong to this test or its private fixture.
        subprocess.run(  # noqa: S603
            [
                sys.executable,
                str(ROOT / "scripts" / "generate.py"),
                "--input",
                str(self.inputs),
                "--output",
                str(self.project),
                "--example",
                "https-api",
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        self.params = json.loads(
            (self.project / "pilot-vars.json").read_text(encoding="utf-8")
        )
        assert self.params["xc_api_validation"] == "block"
        assert (self.project / "openapi.json").read_bytes() == FIXTURE.read_bytes()

    def invoke(self, playbook: str, *flags: str) -> tuple[int, str]:
        # The caller selects the project containing the reviewed playbook.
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
        assert FALLBACK not in output
        return result.returncode, output

    def preview(self, playbook: str, changed: int) -> None:
        before = self.project_files()
        self(playbook, "--check", changed=changed)
        assert self.project_files() == before

    def project_files(self) -> dict:
        return {
            path: path.read_bytes()
            for path in self.project.rglob("*")
            if path.is_file()
        }

    def __call__(
        self,
        playbook: str,
        *flags: str,
        changed: int | None = None,
        error: str | None = None,
        writes: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.server.calls.clear()
        status, output = self.invoke(playbook, *flags)
        assert (status == 0) == (error is None), output
        if error:
            assert error in output, output
        if changed is not None:
            assert re.search(rf"changed={changed}\b", output), output
        actual = [call for call in self.server.calls if call[0] != "GET"]
        assert actual == list(writes), (actual, writes, output)


def http_campaign(run: PlaybookRunner, server: XCServer) -> None:
    run.prepare()
    for playbook in PLAYBOOKS:
        run(playbook, "--syntax-check")
    run.preview("apply", changed=2)
    run("inspect", changed=0)

    # The first POST succeeds server-side and its acknowledgment is lost.
    server.errors["POST", POOL_COLLECTION] = (503, True)
    run("apply", changed=2, writes=(("POST", POOL_COLLECTION), ("POST", LB_COLLECTION)))
    run("apply", changed=0)

    run.edit_site(xc_route_weight=2)
    run("apply", "--check", changed=1)
    run("apply", changed=1, writes=(("PUT", LB),))
    run("apply", changed=0)

    run.edit_site(xc_origin_port=8080)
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
    run.prepare("https")
    run.preview("apply", changed=2)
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
    profile = run.project / "profile.json"
    advanced_tls = {
        "xc_listener": "https_auto_cert",
        "xc_tls_policy": "medium_security",
        "xc_add_hsts": True,
    }
    profile.write_text(json.dumps(advanced_tls), encoding="utf-8")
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
    shutil.copyfile(EXAMPLES / "profiles" / "https.json", profile)
    server.stale = True
    run("apply", error="stale resource_version", writes=(("PUT", HTTPS_LB),))
    run("apply", changed=1, writes=(("PUT", HTTPS_LB),))
    run("teardown", changed=2, writes=(("DELETE", HTTPS_LB), ("DELETE", POOL)))
    assert not server.objects


def health_campaign(run: PlaybookRunner, server: XCServer) -> None:
    run.prepare("https-health")
    run.preview("apply", changed=3)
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
        {"name": "ansible-sample-1-health", "namespace": MOCK_NAMESPACE}
    ]
    profile = run.project / "profile.json"
    options = json.loads(profile.read_text(encoding="utf-8"))
    options["xc_origin_health_path"] = "/httpbin/status/404"
    profile.write_text(json.dumps(options), encoding="utf-8")
    server.objects[HEALTH]["metadata"]["labels"]["ansible-pilot"] = "another-owner"
    run("apply", error="unexpected identity or ownership")
    server.objects[HEALTH]["metadata"]["labels"]["ansible-pilot"] = "sample-1"
    run("apply", "--check", changed=1)
    run("apply", changed=1, writes=(("PUT", HEALTH),))
    assert (
        server.objects[HEALTH]["spec"]["http_health_check"]["path"]
        == "/httpbin/status/404"
    )
    shutil.copyfile(EXAMPLES / "profiles" / "https-health.json", profile)
    run("apply", changed=1, writes=(("PUT", HEALTH),))
    run("apply", changed=0)
    run(
        "teardown",
        changed=3,
        writes=(("DELETE", HTTPS_LB), ("DELETE", POOL), ("DELETE", HEALTH)),
    )
    assert not server.objects


def security_campaign(run: PlaybookRunner, server: XCServer) -> None:
    for example, field in SECURITY.items():
        run.prepare(example)
        extra_create = (("POST", WAF_COLLECTION),) if example == "https-waf" else ()
        extra_delete = (("DELETE", WAF),) if example == "https-waf" else ()
        count = 2 + len(extra_create)
        run.preview("apply", changed=count)
        run(
            "apply",
            changed=count,
            writes=(*extra_create, ("POST", POOL_COLLECTION), ("POST", LB_COLLECTION)),
        )
        assert field in server.objects[HTTPS_LB]["spec"]
        run("apply", changed=0)
        run.preview("teardown", changed=count)
        run(
            "teardown",
            changed=count,
            writes=(("DELETE", HTTPS_LB), ("DELETE", POOL), *extra_delete),
        )
        assert not server.objects


def swagger_campaign(run: PlaybookRunner, server: XCServer) -> None:
    run.prepare("https-api")
    run("inspect", changed=0)
    run.preview("apply", changed=4)
    receipt = run.project / ".swagger-receipt.json"
    lock = run.project / ".swagger-lock"
    doc = (run.project / "openapi.json").read_bytes()
    record = {
        "origin": server.origin,
        "namespace": MOCK_NAMESPACE,
        "name": SWAGGER_NAME,
        "sha256": hashlib.sha256(doc).hexdigest(),
        "version": VERSION,
    }

    receipt.write_text("{broken", encoding="utf-8")
    receipt.chmod(0o600)
    run("apply", error="Invalid Swagger receipt")
    receipt.unlink()
    server.swagger[VERSION] = storage_record(server, doc.decode())
    run("apply", error="Swagger version conflict")
    run("teardown", error="Swagger version conflict")
    server.swagger.clear()

    # Use the wrong token as the legacy value so this run proves precedence.
    run.env["XCSH_API_TOKEN"] = FALLBACK
    swagger_create = (
        ("PUT", SWAGGER),
        ("POST", API_DEFINITION_COLLECTION),
        ("POST", POOL_COLLECTION),
        ("POST", LB_COLLECTION),
    )
    # A collision can leave identical foreign content in storage. A definitive
    # rejection must clear the local intent so a retry cannot claim that version.
    server.errors["PUT", SWAGGER] = (409, True)
    run(
        "apply",
        error="Swagger upload was rejected (HTTP 409)",
        writes=(("PUT", SWAGGER),),
    )
    assert not receipt.exists()
    run("apply", error="Swagger version conflict")
    server.swagger.clear()

    server.errors["PUT", SWAGGER] = (503, True)
    server.resume_upload.clear()
    contender_rejected = Event()
    competing = Thread(
        target=check_competing_run,
        args=(run, server, lock, receipt, contender_rejected),
    )
    competing.start()
    try:
        run("apply", changed=4, writes=swagger_create)
    finally:
        server.resume_upload.set()
        competing.join(timeout=60)
    assert not competing.is_alive()
    assert contender_rejected.is_set()
    run.env.pop("XCSH_API_TOKEN")
    assert json.loads(receipt.read_text(encoding="utf-8")) == record
    assert receipt.stat().st_mode & 0o777 == 0o600
    assert not list(run.project.glob(".swagger-lock*"))

    # The version may be returned as bytes. A pending receipt must recover it
    # without uploading again, including the exact original whitespace.
    stored = server.swagger[VERSION]
    del stored["string_value"]
    stored["bytes_value"] = base64.b64encode(doc).decode()
    receipt.write_text(json.dumps({**record, "version": None}), encoding="utf-8")
    run("apply", changed=0)
    assert json.loads(receipt.read_text(encoding="utf-8")) == record
    run("apply", changed=0)
    run.preview("teardown", changed=4)

    check_swagger_deletion(run, server, receipt, record, doc)


def check_swagger_deletion(
    run: PlaybookRunner, server: XCServer, receipt: Path, record: dict, doc: bytes
) -> None:
    stored = server.swagger[VERSION]
    receipt.write_text(
        json.dumps({**record, "version": "other-version"}), encoding="utf-8"
    )
    run("teardown", error="Swagger version conflict")
    receipt.write_text(json.dumps(record), encoding="utf-8")
    stored["bytes_value"] = base64.b64encode(b"different content").decode()
    run("apply", error="Swagger readback does not match")
    run("teardown", error="Swagger readback does not match")
    stored["bytes_value"] = base64.b64encode(doc).decode()
    server.swagger["foreign"] = stored
    run("teardown", error="Swagger version conflict")
    del server.swagger["foreign"]

    # A rejected deletion retains the receipt; a lost reply on a successful
    # deletion is resolved by exact GET and an empty listing.
    deletes = (
        ("DELETE", HTTPS_LB),
        ("DELETE", POOL),
        ("DELETE", API_DEFINITION),
        ("DELETE", EXACT_SWAGGER),
    )
    server.errors["DELETE", EXACT_SWAGGER] = (403, False)
    run("teardown", error="GET deleted Swagger version", writes=deletes)
    assert receipt.exists()
    server.errors["DELETE", EXACT_SWAGGER] = (503, True)
    run("teardown", changed=1, writes=(("DELETE", EXACT_SWAGGER),))
    assert not receipt.exists()
    assert not list(run.project.glob(".swagger-lock*"))
    assert not server.swagger
    assert not server.objects
    run("teardown", changed=0)


def check_competing_run(
    run: PlaybookRunner, server: XCServer, lock: Path, receipt: Path, rejected: Event
) -> None:
    try:
        assert server.upload_received.wait(45)
        identity = lock.stat().st_ino
        assert json.loads(receipt.read_text(encoding="utf-8"))["version"] is None
        status, output = run.invoke("teardown")
        assert status != 0, output
        assert "Could not acquire .swagger-lock" in output, output
        assert lock.stat().st_ino == identity
        rejected.set()
    finally:
        server.resume_upload.set()


def legacy_campaign(run: PlaybookRunner) -> None:
    run.generate_legacy()
    run.env.update(F5XC_API_TOKEN="", XCSH_API_TOKEN=TOKEN)
    run.preview("apply", changed=4)
    run.env["F5XC_API_TOKEN"] = TOKEN
    run.env.pop("XCSH_API_TOKEN")


@contextmanager
def mock_controller(scratch: Path) -> Iterator[PlaybookRunner]:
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
        try:
            yield PlaybookRunner(scratch, certificate, server)
        finally:
            server.shutdown()
            thread.join()


def campaign(scratch: Path) -> None:
    with mock_controller(scratch) as runner:
        http_campaign(runner, runner.server)
        https_campaign(runner, runner.server)
        health_campaign(runner, runner.server)
        security_campaign(runner, runner.server)
        swagger_campaign(runner, runner.server)
        legacy_campaign(runner)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ansible-mock-") as directory:
        campaign(Path(directory))
    sys.stdout.write("Mock XC lifecycle passed with direct Ansible\n")
