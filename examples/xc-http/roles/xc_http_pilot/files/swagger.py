"""Reconcile the exact Swagger object version recorded by an Ansible project."""

# Ansible runs this copied role file as a standalone script.
# ruff: noqa: INP001

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import sys
from http import HTTPStatus
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class StoreError(Exception):
    """A sanitized error safe to report in Ansible output."""


class NoRedirect(HTTPRedirectHandler):
    """Keep tenant credentials on the selected HTTPS origin."""

    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        """Decline redirects from storage requests."""


class SwaggerStore:
    """Manage one namespace, object name, and document digest."""

    def __init__(self, origin: str, namespace: str, name: str, document: bytes) -> None:
        """Bind storage access to one validated HTTPS origin and object name."""
        if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", origin) or any(
            not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,61}[a-z0-9]|[a-z0-9]", part)
            for part in (namespace, name)
        ):
            msg = "Invalid Swagger storage scope."
            raise StoreError(msg)
        self.origin = origin
        self.collection = (
            f"/api/object_store/namespaces/{namespace}/stored_objects/swagger"
        )
        self.item = f"{self.collection}/{name}"
        self.identity = {
            "origin": origin,
            "namespace": namespace,
            "name": name,
            "sha256": hashlib.sha256(document).hexdigest(),
        }
        self.document = document
        self.client = build_opener(ProxyHandler({}), NoRedirect())
        self.headers = {
            "Authorization": "APIToken " + os.environ["XCSH_API_TOKEN"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def request(
        self, method: str, path: str, body: dict | None = None
    ) -> tuple[int, dict]:
        """Return the status and JSON object without logging credentials or bodies."""
        data = json.dumps(body).encode() if body is not None else None
        # The constructor accepts HTTPS origins only and the opener declines redirects.
        request = Request(self.origin + path, data, self.headers, method=method)  # noqa: S310
        try:
            with self.client.open(request, timeout=15) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else {}
        except HTTPError as error:
            return error.code, {}
        except (OSError, URLError, ValueError):
            return -1, {}

    def versions(self) -> list[str]:
        """List exact-name versions to detect existing objects and ambiguous writes."""
        name = self.identity["name"]
        query = urlencode(
            {
                "name": name,
                "query_type": "EXACT_MATCH",
                "latest_version_only": "false",
            }
        )
        status, body = self.request("GET", self.collection + "?" + query)
        if status != HTTPStatus.OK:
            msg = f"Exact Swagger listing failed (HTTP {status})."
            raise StoreError(msg)
        items = body.get("items")
        if not isinstance(items, list) or len(items) > 1:
            msg = "Exact Swagger listing is ambiguous."
            raise StoreError(msg)
        if not items:
            return []
        item = items[0]
        if item["name"] not in (name, f"{self.identity['namespace']}/{name}"):
            msg = "Swagger listing returned a different object."
            raise StoreError(msg)
        versions = [value["version"] for value in item["versions"]]
        if not versions or any(
            not isinstance(value, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value)
            or value.lower() == "latest"
            for value in versions
        ):
            msg = "Swagger storage returned an invalid version."
            raise StoreError(msg)
        return versions

    def reference(self, version: str) -> str:
        """Verify identity, content, and the URL of an exact version."""
        path = f"{self.item}/{version}"
        status, body = self.request("GET", path)
        if status != HTTPStatus.OK:
            msg = f"Exact Swagger read failed (HTTP {status})."
            raise StoreError(msg)
        metadata = body["metadata"]
        reference = self.origin + path
        identity = self.identity
        has_text = body.get("string_value") is not None
        has_bytes = body.get("bytes_value") is not None
        if (
            (
                metadata["namespace"],
                metadata["name"],
                metadata["version"],
                metadata["url"],
            )
            != (identity["namespace"], identity["name"], version, reference)
            or has_text == has_bytes
            or body.get("presigned_url") is not None
        ):
            msg = "Swagger readback does not match the scoped version."
            raise StoreError(msg)
        raw = (
            body["string_value"].encode()
            if has_text
            else base64.b64decode(body["bytes_value"], validate=True)
        )
        if hashlib.sha256(raw).hexdigest() != identity["sha256"]:
            msg = "Swagger content differs from the project document."
            raise StoreError(msg)
        return reference

    def write_receipt(self, receipt: Path, version: str | None) -> None:
        """Record intent or the verified version using a private atomic write."""
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=receipt.parent, delete=False
        ) as stream:
            staged = Path(stream.name)
            try:
                json.dump({**self.identity, "version": version}, stream)
                stream.flush()
                os.fsync(stream.fileno())
                staged.replace(receipt)
            finally:
                staged.unlink(missing_ok=True)

    def reconcile(self, action: str, receipt: Path) -> dict:
        """Read or update versioned storage after checking ownership."""
        record = (
            json.loads(receipt.read_text(encoding="utf-8"))
            if receipt.exists()
            else None
        )
        if record is not None and any(
            record.get(key) != value for key, value in self.identity.items()
        ):
            msg = "Swagger receipt belongs to another project or document."
            raise StoreError(msg)
        versions = self.versions()
        if len(versions) > 1:
            msg = "Swagger version conflict. Use the original project receipt or a new run ID."
            raise StoreError(msg)
        version = versions[0] if versions else None
        if version is not None:
            if record is None:
                msg = "Swagger version conflict. Use the original project receipt or a new run ID."
                raise StoreError(msg)
            if record["version"] not in (None, version):
                msg = "Swagger version differs from the project receipt."
                raise StoreError(msg)
            reference = self.reference(version)
            if action == "delete":
                status, _ = self.request("DELETE", f"{self.item}/{version}")
                absent, _ = self.request("GET", f"{self.item}/{version}")
                if absent != HTTPStatus.NOT_FOUND or self.versions():
                    msg = (
                        f"Swagger delete did not confirm exact absence (HTTP {status})."
                    )
                    raise StoreError(msg)
                receipt.unlink()
                return {"operation": "delete", "changed": True}
            if action == "preview-delete":
                return {"operation": "delete", "changed": False}
            if action == "apply" and record["version"] is None:
                self.write_receipt(receipt, version)
            return {"operation": "none", "changed": False, "reference": reference}
        if action == "delete":
            receipt.unlink(missing_ok=True)
        if action in ("delete", "preview-delete"):
            return {"operation": "none", "changed": False}
        if record is not None:
            msg = "Recorded Swagger upload has no exact version. Inspect the receipt and storage before retrying."
            raise StoreError(msg)
        if action != "apply":
            return {"operation": "create", "changed": False}
        self.write_receipt(receipt, None)
        status, _ = self.request(
            "PUT",
            self.item,
            {
                "namespace": self.identity["namespace"],
                "name": self.identity["name"],
                "object_type": "swagger",
                "content_format": "json",
                "string_value": self.document.decode(),
            },
        )
        versions = self.versions()
        if len(versions) != 1:
            if (
                not versions
                and HTTPStatus.BAD_REQUEST <= status < HTTPStatus.INTERNAL_SERVER_ERROR
            ):
                receipt.unlink()
            msg = f"Swagger upload did not confirm one exact version (HTTP {status})."
            raise StoreError(msg)
        version = versions[0]
        reference = self.reference(version)
        self.write_receipt(receipt, version)
        return {"operation": "create", "changed": True, "reference": reference}


def main() -> None:
    """Run one read or reconciliation operation for the generated project."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["apply", "delete", "observe", "preview-delete"]
    )
    parser.add_argument("origin")
    parser.add_argument("namespace")
    parser.add_argument("name")
    parser.add_argument("project", type=Path)
    args = parser.parse_args()
    try:
        document = (args.project / "openapi.json").read_bytes()
        store = SwaggerStore(args.origin, args.namespace, args.name, document)
        # Coordinate concurrent operations on the same project without a lock file.
        directory = os.open(args.project, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            result = store.reconcile(
                args.action, args.project / ".swagger-receipt.json"
            )
        finally:
            os.close(directory)
    except StoreError as error:
        sys.exit(str(error))
    except (KeyError, OSError, TypeError, ValueError):
        sys.exit(
            "Invalid Swagger response or project receipt. Inspect the exact scoped object before retrying."
        )
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
