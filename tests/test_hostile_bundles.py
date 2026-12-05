"""A verifier is pointed at strangers' bundles, so a malformed one must come
back as a REJECTION with a reason: never a traceback that aborts the board,
never a hang, never "consistent".
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from bundlekit import ROOT, issue, load_aj, reseal, save_aj

from deadcheck import build, verify
from deadcheck.recompute import main as recompute_main


def _good(tmp_path, name="good"):
    from examples.flight_rubric import written_v2
    d, repo = issue(tmp_path, written_v2, name=name)
    return d, repo


def _man(d):
    return json.loads((d / "vac.json").read_text())


def _put_man(d, man):
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")


def _both_reject(d):
    row, reasons = verify(d)
    assert row is None and reasons
    assert recompute_main([str(d)]) == 1


def test_evidence_that_is_a_directory(tmp_path):
    d, _ = _good(tmp_path)
    (d / "sub").mkdir()
    man = _man(d)
    man["evidence"].append({"path": "sub", "sha256": "0" * 64})
    _put_man(d, man)
    _both_reject(d)


def test_evidence_entry_without_a_path(tmp_path):
    d, _ = _good(tmp_path)
    man = _man(d)
    man["evidence"].append({"sha256": "0" * 64})
    _put_man(d, man)
    _both_reject(d)


def test_manifest_that_is_a_list(tmp_path):
    d, _ = _good(tmp_path)
    (d / "vac.json").write_text("[]")
    _both_reject(d)


def test_assay_without_calibration(tmp_path):
    d, repo = _good(tmp_path)
    aj = load_aj(d)
    del aj["calibration"]
    save_aj(d, aj)
    _both_reject(d)


def test_deeply_nested_json(tmp_path):
    d, _ = _good(tmp_path)
    (d / "assay.json").write_text("[" * 200000 + "]" * 200000)
    _both_reject(d)


def test_string_counts(tmp_path):
    d, _ = _good(tmp_path)
    aj = load_aj(d)
    aj["checkpoints"][0]["detection"] = ["4", "4"]
    save_aj(d, aj)
    _both_reject(d)


def test_classes_as_a_dict(tmp_path):
    d, _ = _good(tmp_path)
    aj = load_aj(d)
    aj["classes"] = {"a": 1}
    save_aj(d, aj)
    _both_reject(d)


def test_nan_and_duplicate_keys(tmp_path):
    d, _ = _good(tmp_path)
    raw = (d / "assay.json").read_text()
    (d / "assay.json").write_text(raw.replace('"floor": 0.0', '"floor": NaN', 1))
    _both_reject(d)
    d2, _ = _good(tmp_path, "dup")
    raw = (d2 / "assay.json").read_text()
    (d2 / "assay.json").write_text(raw.replace('{\n "agreement"', '{\n "schema": 1,\n "agreement"', 1))
    _both_reject(d2)


def test_a_symlink_to_outside_the_bundle(tmp_path):
    d, _ = _good(tmp_path)
    outside = tmp_path / "outside.md"
    outside.write_text((d / "CERTIFICATE.md").read_text())
    (d / "CERTIFICATE.md").unlink()
    (d / "CERTIFICATE.md").symlink_to(outside)
    _both_reject(d)


def test_an_absolute_evidence_path(tmp_path):
    d, _ = _good(tmp_path)
    man = _man(d)
    man["evidence"][0]["path"] = str((d / man["evidence"][0]["path"]).resolve())
    _put_man(d, man)
    _both_reject(d)


def test_every_hash_wrong(tmp_path):
    d, _ = _good(tmp_path)
    man = _man(d)
    for e in man["evidence"]:
        e["sha256"] = "0" * 64
    _put_man(d, man)
    _both_reject(d)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_a_fifo_never_hangs_the_verifier(tmp_path):
    d, _ = _good(tmp_path)
    os.mkfifo(d / "pipe")
    man = _man(d)
    man["evidence"].append({"path": "pipe", "sha256": "0" * 64})
    _put_man(d, man)
    code = ("import sys, pathlib; from deadcheck import verify; "
            "from deadcheck.recompute import main; "
            "r = verify(pathlib.Path(sys.argv[1])); "
            "assert r[0] is None, r; sys.exit(main([sys.argv[1]]))")
    p = subprocess.run([sys.executable, "-c", code, str(d)], capture_output=True,
                       text=True, timeout=30, cwd=ROOT,
                       env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert p.returncode == 1, p.stderr


def test_one_hostile_bundle_does_not_abort_the_board(tmp_path):
    good, _ = _good(tmp_path)
    bad = tmp_path / "certs" / "bad"
    bad.mkdir()
    (bad / "vac.json").write_text("[]")
    (bad / "assay.json").write_text('{"classes": {"x": 1}}')
    reg = build([good, bad])
    assert [r.path for r in reg.rows] == ["good"]
    assert [x.path for x in reg.rejected] == ["bad"]


def test_a_bundle_dir_that_does_not_exist_is_a_usage_error(tmp_path, capsys):
    assert recompute_main([str(tmp_path / "nope")]) == 2
