"""Exercise the generated pilot with ansible-playbook against a local TLS API."""

import copy
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "xc-http.inputs.json"
NAMESPACE = "/api/config/namespaces/ansible-sandbox"
POOL = f"{NAMESPACE}/origin_pools/ansible-sample-1-pool"
LB = f"{NAMESPACE}/http_loadbalancers/ansible-sample-1-http"
HTTPS_LB = f"{NAMESPACE}/http_loadbalancers/ansible-sample-1-https"
TOKEN = "mock-credential-must-not-appear"


class XCHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self, status, payload=None):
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
            return
        if method == "GET":
            if path == "/api/web/namespaces":
                self.respond(200, {"items": [{"name": "ansible-sandbox"}]})
            elif path in api.objects:
                form = copy.deepcopy(api.objects[path])
                # Real servers can add writable defaults alongside managed values.
                if path == POOL:
                    form["spec"]["origin_servers"][0]["public_name"]["refresh_interval"] = 0
                if path in (LB, HTTPS_LB):
                    form["spec"]["default_route_pools"][0]["pool"]["tenant"] = ""
                want_form = parse_qs(url.query).get("response_format") == ["2"]
                self.respond(
                    200,
                    {
                        **form,
                        **({"replace_form": form} if want_form and not api.missing_form else {}),
                    },
                )
            else:
                self.respond(404)
            return
        if method == "DELETE":
            if path == POOL and (LB in api.objects or HTTPS_LB in api.objects):
                self.respond(409)
            else:
                self.respond(200 if api.objects.pop(path, None) else 404)
            return
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if method == "POST":
            path += "/" + request["metadata"]["name"]
            if path in api.objects or (path in (LB, HTTPS_LB) and POOL not in api.objects):
                self.respond(409)
                return
        if method == "PUT":
            existing = api.objects.get(path, {})
            if api.stale:
                existing["resource_version"] = "new-racer-version"
                api.stale = False
            if not existing or request["resource_version"] != existing["resource_version"]:
                self.respond(409)
                return
        if path == HTTPS_LB:
            spec = request["spec"]
            listener = spec["https_auto_cert"]
            policies = {"default_security", "medium_security", "low_security", "custom_security"}
            if (
                {"http", "https"} & spec.keys()
                or "port_ranges" in listener
                or len(policies & listener["tls_config"].keys()) != 1
            ):
                self.respond(400)
                return
        api.revision += 1
        request["resource_version"] = str(api.revision)
        api.objects[path] = request
        self.respond(error[0] if error else 200, {} if error else request)

    do_GET = do_POST = do_PUT = do_DELETE = handle_request


def campaign(scratch):
    certificate = scratch / "cert.pem"
    key = scratch / "key.pem"
    subprocess.run(
        [
            "openssl",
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
    play = scratch / "pilot"
    with ThreadingHTTPServer(("127.0.0.1", 0), XCHandler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.objects, server.revision, server.calls, server.errors = {}, 0, [], {}
        server.stale = server.missing_form = False
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        inputs = json.loads(SAMPLE.read_text(encoding="utf-8"))
        inputs["apiUrl"] = f"https://127.0.0.1:{server.server_port}"
        inputs_file = scratch / "inputs.json"
        inputs_file.write_text(json.dumps(inputs), encoding="utf-8")
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "generate.py"),
             "--input", str(inputs_file), "--output", str(play)],
            check=True,
            capture_output=True,
            timeout=15,
        )
        variables = play / "pilot-vars.json"
        params = json.loads(variables.read_text(encoding="utf-8"))
        config = scratch / "ansible.cfg"
        config.write_text("[defaults]\n")
        env = {
            **os.environ,
            "SSL_CERT_FILE": str(certificate),
            "XCSH_API_TOKEN": TOKEN,
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_NOCOLOR": "1",
        }

        def run(playbook, *flags, changed=None, error=None, writes=()):
            variables.write_text(json.dumps(params))
            server.calls.clear()
            result = subprocess.run(
                ["ansible-playbook", "-i", "inventory.yml", f"{playbook}.yml", *flags],
                cwd=play,
                env=env,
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
            actual = [call for call in server.calls if call[0] != "GET"]
            assert actual == list(writes), (actual, writes, output)

        try:
            run("apply", "--syntax-check")
            run("apply", "--check", changed=2)
            assert all(method == "GET" for method, _ in server.calls)
            run("inspect", changed=0)

            # The first POST succeeds server-side and its acknowledgment is lost.
            pool_collection, lb_collection = (path.rsplit("/", 1)[0] for path in (POOL, LB))
            server.errors["POST", pool_collection] = (503, True)
            run("apply", changed=2, writes=(("POST", pool_collection), ("POST", lb_collection)))
            run("apply", changed=0)

            params["xc_route_weight"] = 2
            run("apply", "--check", changed=1)
            run("apply", changed=1, writes=(("PUT", LB),))
            run("apply", changed=0)

            params["xc_origin_port"] = 8080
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
                server.objects[POOL]["spec"]["origin_servers"][0]["public_name"]["refresh_interval"]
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

            play = scratch / "https"
            subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "generate.py"), "--example", "https",
                 "--input", str(inputs_file), "--output", str(play)],
                check=True,
                capture_output=True,
                timeout=15,
            )
            variables = play / "pilot-vars.json"
            params = json.loads(variables.read_text(encoding="utf-8"))
            run("apply", "--check", changed=2)
            run("apply", changed=2, writes=(("POST", pool_collection), ("POST", lb_collection)))
            run("inspect", changed=0)
            run("apply", changed=0)
            https = server.objects[HTTPS_LB]["spec"]["https_auto_cert"]
            assert https["port"] == 443
            assert https["http_redirect"] is True
            assert https["tls_config"] == {"default_security": {}}
            https["server_name"] = "preserve"
            server.objects[HTTPS_LB]["spec"]["http"] = {"port": 80}
            https["port_ranges"] = "443"
            params.update(xc_tls_policy="medium_security", xc_add_hsts=True)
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
            params.update(xc_tls_policy="default_security", xc_add_hsts=False)
            server.stale = True
            run("apply", error="stale resource_version", writes=(("PUT", HTTPS_LB),))
            run("apply", changed=1, writes=(("PUT", HTTPS_LB),))
            run("teardown", changed=2, writes=(("DELETE", HTTPS_LB), ("DELETE", POOL)))
            assert not server.objects
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ansible-mock-") as directory:
        campaign(Path(directory))
    print("Mock XC lifecycle passed with direct Ansible")
