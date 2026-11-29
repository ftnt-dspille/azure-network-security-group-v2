"""Coverage gate: every operation in info.json needs its input and output models, a success mock that
validates against the output model, an error mock, and at least one offline test that calls it.

Status-class error mocks (400, 401, 403, 404, 429) are required once for the connector: 401 is the
Entra ID sign-in refusal, 403 and 404 come from Resource Manager, 400 from an invalid api-version.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from fixtures.registry import SYNTHETIC_OPS, SYNTHETIC_STATUS  # noqa: E402
from nsgv2.typed import OPERATION_MODELS  # noqa: E402

INFO = json.loads((REPO / "info.json").read_text())
OPS = [o["operation"] for o in INFO["operations"]]
LIVE = REPO / "fixtures" / "live"
REQUIRED_STATUS = ("400", "401", "403", "404", "429")
# Real lab resource names come from the environment at test time, never from tracked source.
LAB_NAMES = [v for v in (os.environ.get(k) for k in ("NSG_LAB_RESOURCE_GROUP", "NSG_LAB_NSG_NAME", "NSG_LAB_TEST_NSG_NAME", "NSG_LAB_SUBSCRIPTION_ID")) if v]



def _test_text() -> str:
    return "\n".join(p.read_text() for p in (REPO / "tests").glob("test_*.py")
                     if p.name != "test_operation_coverage.py")


def _success_mocks(op: str):
    return sorted(LIVE.glob(op + ".json")) + sorted(LIVE.glob(op + "__*.json"))


def test_every_operation_has_input_and_output_models():
    missing = [op for op in OPS if op not in OPERATION_MODELS]
    assert not missing, "no input/output model pair for: " + ", ".join(missing)


def test_input_models_match_the_declared_parameters():
    problems = []
    for op in INFO["operations"]:
        declared = {p["name"] for p in op.get("parameters", [])}
        model_in, _ = OPERATION_MODELS[op["operation"]]
        fields = set(model_in.model_fields)
        if declared != fields:
            problems.append("%s: info.json %s vs model %s" % (op["operation"], sorted(declared), sorted(fields)))
    assert not problems, "\n".join(problems)


def test_every_operation_has_a_success_mock_that_validates():
    problems = []
    for op in OPS:
        mocks = _success_mocks(op)
        if not mocks:
            problems.append(op + ": no success mock under fixtures/live/")
            continue
        for path in mocks:
            data = json.loads(path.read_text())
            try:
                OPERATION_MODELS[op][1].model_validate(data["output"])
            except Exception as error:
                problems.append("%s: %s does not validate (%s)" % (op, path.name, str(error).splitlines()[0][:120]))
    assert not problems, "\n".join(problems)


def test_every_operation_has_an_error_mock():
    problems = []
    for op in OPS:
        path = LIVE / "errors" / (op + ".json")
        if not path.exists():
            problems.append(op + ": no fixtures/live/errors/%s.json" % op)
            continue
        data = json.loads(path.read_text())
        if not isinstance(data.get("error"), str) or not data["error"]:
            problems.append(op + ": error mock has no error text")
        if data.get("source") != "live":
            problems.append(op + ": error mock must be a live capture")
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("code", REQUIRED_STATUS)
def test_status_class_error_mocks_exist(code):
    live = LIVE / "status" / (code + ".json")
    synth = REPO / "fixtures" / "synthetic" / "status" / (code + ".json")
    assert live.exists() or synth.exists(), "no status mock for HTTP %s" % code
    if code in SYNTHETIC_STATUS:
        assert synth.exists() and not live.exists(), "HTTP %s is synthetic: keep it in fixtures/synthetic" % code
    else:
        assert live.exists(), "HTTP %s was captured live: the live capture belongs in fixtures/live/status" % code


def test_synthetic_entries_are_explained():
    assert all(reason.strip() for reason in list(SYNTHETIC_OPS.values()) + list(SYNTHETIC_STATUS.values()))
    assert set(SYNTHETIC_OPS) <= set(OPS)


def test_every_operation_is_called_by_an_offline_test():
    text = _test_text()
    untested = [op for op in OPS if not re.search(r"\b%s\b" % re.escape(op), text)]
    assert not untested, "no offline test calls: " + ", ".join(untested)


def test_mocks_carry_no_real_tenant_or_lab_identifiers():
    bad = []
    for path in list(LIVE.rglob("*.json")) + list((REPO / "fixtures" / "synthetic").rglob("*.json")):
        text = path.read_text()
        for match in re.findall(r"[a-z0-9-]+\.onmicrosoft\.com", text):
            if match != "contoso.onmicrosoft.com":
                bad.append("%s: %s" % (path.name, match))
        # sanitised GUIDs are the zero and lab-unknown placeholders or version-5 values (see tools/capture_nsg.py)
        for guid in re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text):
            if guid[:8] not in ("00000000", "11111111") and guid[14] != "5":
                bad.append("%s: unsanitised GUID-shaped value" % path.name)
        if any(name.lower() in text.lower() for name in LAB_NAMES):
            bad.append("%s: real lab name" % path.name)
    assert not bad, "identifiers not sanitised: " + ", ".join(sorted(set(bad))[:10])
