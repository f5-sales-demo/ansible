"""Generate a standalone XC load balancer example from a JSON input file."""

import argparse
import ipaddress
import json
import re
import shutil
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "xc-http"
PROFILES = EXAMPLE.parent / "profiles"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RUN_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}[a-z0-9]")
API_ORIGIN = re.compile(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?/?")
HEALTH_PATH = re.compile(r"/[a-zA-Z0-9._~/-]*")
MAX_DNS_NAME = 253
MAX_PORT = 65535
MAX_BODY_LENGTH = 4096


def is_dns_name(value: object) -> bool:
    """Accept a DNS name built from lowercase labels."""
    if not isinstance(value, str) or len(value) > MAX_DNS_NAME:
        return False
    labels = value.split(".")
    return (
        len(labels) > 1
        and all(LABEL.fullmatch(label) for label in labels)
        and "a" <= labels[-1][0] <= "z"
    )


def is_ipv4(value: object) -> bool:
    """Accept a text IPv4 address."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def tenant_origin(value: object) -> str:
    """Normalize a tenant's HTTPS origin."""
    if isinstance(value, str) and API_ORIGIN.fullmatch(value):
        api = urlsplit(value)
        hostname = api.hostname
        if hostname and (is_dns_name(hostname) or hostname == "127.0.0.1"):
            port = api.port
            if port != 0:
                authority = hostname if port in (None, 443) else f"{hostname}:{port}"
                return f"https://{authority}"
    message = "apiUrl must be an HTTPS tenant origin."
    raise ValueError(message)


def project_variables(inputs: object) -> dict[str, object]:
    """Validate the inputs and map them to standalone project variables."""
    keys = {
        "apiUrl",
        "namespace",
        "runId",
        "hostname",
        "origin",
        "originPort",
        "healthPath",
        "expectedBody",
    }
    if not isinstance(inputs, dict) or inputs.keys() != keys:
        message = f"Supply exactly these input fields: {', '.join(sorted(keys))}."
        raise ValueError(message)
    api_url = tenant_origin(inputs["apiUrl"])
    namespace, run_id = inputs["namespace"], inputs["runId"]
    if not isinstance(namespace, str) or not LABEL.fullmatch(namespace):
        message = "namespace must be a lowercase DNS label."
        raise ValueError(message)
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        message = "runId must be 2 to 41 lowercase letters, digits, or hyphens."
        raise ValueError(message)
    hostname, origin = inputs["hostname"], inputs["origin"]
    if not is_dns_name(hostname):
        message = "hostname must be a lowercase DNS name."
        raise ValueError(message)
    if not (is_dns_name(origin) or is_ipv4(origin)) or origin == hostname:
        message = "origin must be a distinct lowercase DNS name or IPv4 address."
        raise ValueError(message)
    port = inputs["originPort"]
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= MAX_PORT:
        message = "originPort must be an integer from 1 to 65535."
        raise ValueError(message)
    health_path = inputs["healthPath"]
    if not isinstance(health_path, str) or not HEALTH_PATH.fullmatch(health_path):
        message = "healthPath must be an absolute HTTP path."
        raise ValueError(message)
    body = inputs["expectedBody"]
    if (
        not isinstance(body, str)
        or not 1 <= len(body) <= MAX_BODY_LENGTH
        or any(marker in body for marker in ("{{", "{%", "{#"))
        or any(unicodedata.category(char) == "Cs" for char in body)
    ):
        message = (
            "expectedBody must contain 1 to 4096 characters of plain response text."
        )
        raise ValueError(message)
    return {
        "xc_api_url": api_url,
        "xc_namespace": namespace,
        "xc_run_id": run_id,
        "xc_hostname": hostname,
        "xc_origin": origin,
        "xc_origin_port": port,
        "xc_route_weight": 1,
        "xc_health_path": health_path,
        "xc_expected_body": body,
    }


def generate(inputs: object, output: Path, example: str = "http") -> Path:
    """Write a standalone project, applying the selected bundled profile."""
    variables = project_variables(inputs)
    if example != "http":
        if example not in example_names():
            message = f"Unknown example: {example}."
            raise ValueError(message)
        profile = json.loads((PROFILES / f"{example}.json").read_text(encoding="utf-8"))
        variables.update(profile)
    # Claim the directory before copying so concurrent runs cannot overwrite it.
    output.mkdir(mode=0o700)
    try:
        shutil.copytree(EXAMPLE, output, dirs_exist_ok=True)
        if example == "https-api":
            fixture = EXAMPLE.parent / "fixtures" / "widget-api"
            shutil.copyfile(fixture / "openapi.json", output / "openapi.json")
        (output / "pilot-vars.json").write_text(
            json.dumps(variables, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    except BaseException:
        shutil.rmtree(output)
        raise
    return output.resolve()


def example_names() -> list[str]:
    """List valid generator selectors."""
    return ["http", *(profile.stem for profile in sorted(PROFILES.glob("*.json")))]


def main() -> None:
    """Parse arguments and generate the selected project."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="JSON input file")
    parser.add_argument(
        "--output", required=True, help="new project directory under an existing parent"
    )
    parser.add_argument(
        "--example", choices=example_names(), default="http", help="example profile"
    )
    args = parser.parse_args()
    if not args.output.strip() or any(
        unicodedata.category(char) == "Cc" for char in args.output
    ):
        parser.error("--output must identify a new project directory")
    try:
        inputs = json.loads(args.input.read_text(encoding="utf-8"))
        print(generate(inputs, Path(args.output), args.example))
    except (ValueError, OSError) as error:
        parser.exit(1, f"Generation failed: {error}\n")


if __name__ == "__main__":
    main()
