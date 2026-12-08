"""Check recovery and ownership for versioned Swagger storage."""

import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

FILE = (
    Path(__file__).resolve().parents[1]
    / "examples/xc-http/roles/xc_http_pilot/files/swagger.py"
)
SPEC = importlib.util.spec_from_file_location("pilot_swagger", FILE)
assert SPEC
assert SPEC.loader
SWAGGER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SWAGGER)
ORIGIN = "https://tenant.example.com"
DOC = b'{"openapi":"3.0.3","info":{"title":"fixture","version":"1"},"paths":{}}'
VERSION = "fixture-v1"


class ObjectStore:
    """Model a versioned API that can lose its upload acknowledgement."""

    def __init__(self, collection, name, document):
        self.collection = collection
        self.name = name
        self.document = document
        self.present = False
        self.writes = []

    def request(self, method, path, _body=None):
        exact = f"{self.collection}/{self.name}/{VERSION}"
        if method == "GET" and urlsplit(path).path == self.collection:
            versions = [{"name": self.name, "versions": [{"version": VERSION}]}]
            return 200, {"items": versions if self.present else []}
        if method == "PUT":
            self.writes.append((method, path))
            self.present = True
            return 503, {}
        if method == "DELETE" and path == exact:
            self.writes.append((method, path))
            self.present = False
            return 200, {}
        if method == "GET" and path == exact and self.present:
            return 200, {
                "metadata": {
                    "namespace": "ansible",
                    "name": self.name,
                    "version": VERSION,
                    "url": ORIGIN + exact,
                },
                "string_value": self.document.decode(),
            }
        return 404, {}


class SwaggerRecoveryTest(unittest.TestCase):
    """Exercise the receipt and exact-version write boundaries."""

    def setUp(self):
        scratch = tempfile.mkdtemp(prefix="ansible-swagger-")
        self.addCleanup(shutil.rmtree, scratch)
        self.receipt = Path(scratch) / ".swagger-receipt.json"
        with patch.dict("os.environ", {"XCSH_API_TOKEN": "local-fixture"}):
            self.store = SWAGGER.SwaggerStore(ORIGIN, "ansible", "fixture-swagger", DOC)
        self.api = ObjectStore(self.store.collection, "fixture-swagger", DOC)
        finalizer = patch.object(self.store, "request", side_effect=self.api.request)
        finalizer.start()
        self.addCleanup(finalizer.stop)

    def test_lost_upload_reply_reuses_version(self):
        assert self.store.reconcile("observe", self.receipt)["operation"] == "create"
        assert not self.receipt.exists()
        assert not self.api.writes
        created = self.store.reconcile("apply", self.receipt)
        assert created["changed"]
        state = json.loads(self.receipt.read_text(encoding="utf-8"))
        assert state["version"] == VERSION
        assert state["sha256"] == hashlib.sha256(DOC).hexdigest()
        assert self.receipt.stat().st_mode & 511 == 384
        assert not self.store.reconcile("apply", self.receipt)["changed"]
        assert self.api.writes == [("PUT", self.store.item)]
        assert (
            self.store.reconcile("preview-delete", self.receipt)["operation"]
            == "delete"
        )
        assert self.store.reconcile("delete", self.receipt)["changed"]
        assert not self.receipt.exists()
        assert self.api.writes[-1] == ("DELETE", f"{self.store.item}/{VERSION}")
        assert not self.api.present

    def test_other_version_cannot_be_adopted_or_deleted(self):
        self.api.present = True
        for action in ("observe", "apply", "delete"):
            with self.subTest(action=action):
                try:
                    self.store.reconcile(action, self.receipt)
                except SWAGGER.StoreError as error:
                    conflict = str(error)
                else:
                    self.fail(
                        f"Unexpected success for an unowned Swagger version on {action}"
                    )
                assert "version conflict" in conflict
        assert not self.api.writes
        assert not self.receipt.exists()


if __name__ == "__main__":
    unittest.main()
