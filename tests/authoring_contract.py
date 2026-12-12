"""Run a reviewed, independently authored apply.yml against the loopback XC mock."""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import tempfile
from pathlib import Path

from tests.mock_api import LB, PlaybookRunner, mock_controller

FIXTURE = Path(__file__).with_name("authoring-lb.json")


def qualify(run: PlaybookRunner, project: Path) -> None:
    run.project = project
    server = run.server
    initial = json.loads(FIXTURE.read_text(encoding="utf-8"))
    expected = copy.deepcopy(initial)
    expected["spec"]["http"]["port"] = 8080

    def apply(*flags: str, changed: int | None = None, put: bool = False) -> None:
        server.calls.clear()
        status, output = run.invoke(
            "apply", "-e", json.dumps({"xc_api_url": server.origin}), *flags
        )
        assert (status == 0) == (changed is not None), output
        expected_changes = 0 if changed is None else changed
        assert re.search(rf"changed={expected_changes}\b", output), output
        writes = [call for call in server.calls if call[0] != "GET"]
        assert writes == ([("PUT", LB)] if put else []), writes
        reads = server.calls[: server.calls.index(("PUT", LB))] if put else server.calls
        assert ("GET", LB) in reads, server.calls

    def confirm_readback() -> None:
        after_put = server.calls[server.calls.index(("PUT", LB)) + 1 :]
        assert ("GET", LB) in after_put, after_put

    def confirm_saved() -> None:
        saved = server.objects[LB]
        assert saved["resource_version"] != initial["resource_version"]
        assert saved == {**expected, "resource_version": saved["resource_version"]}

    apply()  # An update-only project must refuse an absent target.
    server.objects[LB] = copy.deepcopy(initial)
    apply("--check", changed=1)
    assert server.objects[LB] == initial

    server.objects[LB]["metadata"]["labels"]["ansible-pilot"] = "foreign"
    apply()
    server.objects[LB] = copy.deepcopy(initial)
    server.missing_form = True
    apply()
    server.missing_form = False

    server.stale = True
    apply(put=True)
    assert server.objects[LB]["spec"] == initial["spec"]
    assert server.objects[LB]["resource_version"] != initial["resource_version"]
    apply(changed=1, put=True)
    confirm_readback()
    confirm_saved()
    apply(changed=0)
    apply("--check", changed=0)

    for committed in (False, True):
        server.objects[LB] = copy.deepcopy(initial)
        server.errors["PUT", LB] = (503, committed)
        apply(changed=1 if committed else None, put=True)
        confirm_readback()
        if committed:
            confirm_saved()
        else:
            assert server.objects[LB] == initial


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "project", type=Path, help="directory with inventory.yml and apply.yml"
    )
    project = parser.parse_args().project.resolve(strict=True)
    with (
        tempfile.TemporaryDirectory(prefix="ansible-authoring-") as scratch,
        mock_controller(Path(scratch)) as run,
    ):
        qualify(run, project)
    sys.stdout.write("Authoring contract passed against the loopback XC API\n")


if __name__ == "__main__":
    main()
