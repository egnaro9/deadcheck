"""Ids held to the tool's own rule, board code spans, no RuntimeWarning under
-m, the uncalibrated mark and the registry exit code."""
from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_hardening_forged_bundles import (MAT, SLIPPY, SUBJ_NAIVE, SUBJ_W2, _copy, _forge,  # noqa: E402,
                              certs, ISSUER)
from deadcheck import (AssayError, Checkpoint, Rubric, Specimen, SpecimenSet,  # noqa: E402
                       calibrate, run)
from deadcheck.adversary import attack  # noqa: E402
from deadcheck.calibration import Probe  # noqa: E402
from deadcheck.certificate import certify  # noqa: E402
from deadcheck.recompute import check  # noqa: E402
from deadcheck.registry import _table, build, render_markdown, verify  # noqa: E402

REL = ROOT / "tests" / "fixtures" / "release_v0_1_0"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")


def _sub(*args, **kw):
    return subprocess.run([PY, *args], capture_output=True, text=True, env=ENV,
                          cwd=str(ROOT), **kw)


def _swap(node, old, new):
    """Replace a string everywhere in a JSON tree (values and keys)."""
    if isinstance(node, str):
        return new if node == old else node
    if isinstance(node, list):
        return [_swap(x, old, new) for x in node]
    if isinstance(node, dict):
        return {_swap(k, old, new): _swap(v, old, new) for k, v in node.items()}
    return node


def _rename(a, old, new):
    fresh = _swap(a, old, new)
    a.clear()
    a.update(fresh)


def _table_lines(md):
    return [l for l in md.splitlines() if l.startswith("| `")]


# -------------------------------------------------------------

BAD_NAMES = [
    "none on this material<!--",      # HTML comment hides the residual
    "-->",
    "none on this material",          # spaces
    "has space",
    "bold**x**",
    "zero\u200bwidth",                # Cf: zero width space
    "rtl\u202eover",                  # Cf: bidi override
    "UPPER",
    "dash-name",
    "[link](http://x)",
]


@pytest.mark.parametrize("bad", BAD_NAMES)
@pytest.mark.parametrize("what", ["class", "checkpoint", "probe"])
def test_ids_outside_the_snake_case_rule_are_refused(certs, tmp_path, what, bad):
    d = _copy(certs, "subject_naive", tmp_path)
    a0 = json.loads((d / "assay.json").read_text())
    old = {"class": a0["residual"][0],
           "checkpoint": a0["checkpoints"][0]["checkpoint_id"],
           "probe": a0["calibration"]["probes"][0]["probe_id"]}[what]
    _forge(certs, d, lambda a: _rename(a, old, bad))
    code, report = check(d)
    assert code == 2, (what, bad, report)
    assert "snake_case" in report
    row, reasons = verify(d)
    assert row is None and any("snake_case" in r for r in reasons)
    assert _table_lines(render_markdown(build([d]))) == []


def test_best_probe_alone_is_held_to_the_rule(certs, tmp_path):
    d = _copy(certs, "subject_naive", tmp_path)
    _forge(certs, d, lambda a: a["calibration"].update(best_probe="x<!--y"))
    code, report = check(d)
    assert code == 2 and "best_probe" in report and "snake_case" in report, report


def test_evaded_specimen_ids_are_held_to_the_rule(certs, tmp_path):
    d = _copy(certs, "slippy_v1", tmp_path)
    a0 = json.loads((d / "assay.json").read_text())
    assert a0["attack"]["evaded"], "the fixture must carry an evaded specimen"
    old = a0["attack"]["evaded"][0]["specimen_id"]
    _forge(certs, d, lambda a: _rename(a, old, "x<!--y"))
    code, report = check(d)
    assert code == 2 and "snake_case" in report, report


@pytest.mark.parametrize("what", ["class", "checkpoint", "probe"])
def test_control_a_renamed_but_valid_id_still_verifies(certs, tmp_path, what):
    """The rule, not the forgery, is what refuses the cases above."""
    d = _copy(certs, "subject_naive", tmp_path)
    a0 = json.loads((d / "assay.json").read_text())
    old = {"class": a0["residual"][0],
           "checkpoint": a0["checkpoints"][0]["checkpoint_id"],
           "probe": a0["calibration"]["probes"][0]["probe_id"]}[what]
    _forge(certs, d, lambda a: _rename(a, old, old + "x"))
    code, report = check(d)
    assert code == 0, report
    assert verify(d)[0] is not None


def test_the_rule_is_not_fooled_by_a_trailing_newline():
    # model._ID ended in `$`, which matches before a trailing newline.
    from deadcheck.model import _check_id
    for bad in ("abc\n", "abc\n\n", "a b", ""):
        with pytest.raises(AssayError):
            _check_id("defect class", bad)
    assert _check_id("defect class", "abc_9") == "abc_9"


def test_a_probe_id_outside_the_rule_cannot_be_issued_in_the_first_place():
    # calibrate() builds Rubric("probe_<id>"), which model._check_id refuses
    # (same code at 4054b7e), so an honest bundle never carries one.
    odd = Probe("my-probe", "custom", lambda cls: Checkpoint(
        f"p_{cls}", {cls}, lambda t: True))
    with pytest.raises(AssayError, match="snake_case"):
        calibrate(MAT, probes=(odd,))


def test_certify_refuses_ids_outside_the_rule_before_writing(certs, tmp_path, monkeypatch):
    import deadcheck.certificate as C
    real = C.assay_json

    def dirty(*a, **k):
        aj = real(*a, **k)
        aj["classes"][0]["defect_class"] = "x y"
        return aj
    monkeypatch.setattr(C, "assay_json", dirty)
    cal = calibrate(MAT)
    root = certs["_repo"] / "certs"
    out = root / "id_refused"
    with pytest.raises(AssayError, match="snake_case"):
        certify(out, SUBJ_W2, MAT, run(SUBJ_W2, MAT), cal, None, issuer=ISSUER,
                repo=certs["_repo"], cert_root=root, allow_uncalibrated=True)
    assert not (out / "assay.json").exists()


def test_the_probe_id_rule_matches_what_calibrate_can_emit():
    from deadcheck.recompute import id_violations
    ok = {"calibration": {"best_probe": "_edge", "probes": [
        {"probe_id": "_edge", "covered_classes": []}, {"probe_id": "", "covered_classes": []}]}}
    assert id_violations(ok) == []
    for bad in ("Edge", "a b", "a-b", "a\u200bb", "a<!--"):
        ok["calibration"]["probes"][0]["probe_id"] = bad
        assert len(id_violations(ok)) == 1, bad


@pytest.mark.parametrize("name", sorted(p.name for p in REL.iterdir() if p.is_dir()))
def test_every_4054b7e_bundle_obeys_the_rule(name):
    from deadcheck.recompute import id_violations
    aj = json.loads((REL / name / "assay.json").read_text())
    assert id_violations(aj) == []


def test_every_shipped_probe_and_evasion_id_obeys_the_rule():
    import re
    from deadcheck.adversary import GENERIC_EVASIONS
    from deadcheck.calibration import NAIVE_PROBES
    for pid in [p.id for p in NAIVE_PROBES] + [e.id for e in GENERIC_EVASIONS]:
        assert re.fullmatch(r"[a-z0-9][a-z0-9_]*", pid), pid


# -- defence in depth: the board code-spans bundle strings

def _row(certs):
    row, _ = verify(certs["subject_naive"])
    return row


def test_board_residual_and_underpowered_are_code_spans(certs):
    row = _row(certs)
    row = dataclasses.replace(row, residual=("a<!--", "-->"),
                              underpowered=("b**x**",))
    line = _table(    [row])[2]
    assert "`a<!--`" in line and "`-->`" in line and "`b**x**`" in line
    # the literal an empty residual prints is never what a class name looks like
    empty = _table([dataclasses.replace(row, residual=())])[2]
    assert "none on this material" in empty and "`none on this material`" not in empty
    fake = _table([dataclasses.replace(row, residual=("none on this material",))])[2]
    assert "`none on this material`" in fake


def test_rejected_reasons_are_code_spans(tmp_path):
    d = tmp_path / "bad<!--dir"
    shutil.copytree(REL / "naive_v1", d)
    a = json.loads((d / "assay.json").read_text())
    (d / "assay.json").write_text(json.dumps(a).replace("wrong_versus_absent", "x<!--y"))
    md = render_markdown(build([d]))
    rej = md.split("## Rejected", 1)[1]
    for line in rej.splitlines():
        if "<!--" in line:
            # every occurrence sits inside backticks
            outside = "".join(seg for i, seg in enumerate(line.split("`")) if i % 2 == 0)
            assert "<!--" not in outside, line


def test_unsafe_text_docstring_claims_only_what_the_code_does():
    from deadcheck.recompute import unsafe_text
    doc = unsafe_text.__doc__
    assert "Every string" not in doc and "No honest id needs one" not in doc
    assert "id_violations" in doc            # points at what covers the rest
    for what in ("HTML", "format"):
        assert what in doc                   # says what it does NOT cover


# -------------------------------------------------------------

def test_python_m_recompute_warns_about_nothing_and_passes_under_W_error():
    r = _sub("-W", "error", "-m", "deadcheck.recompute", str(REL / "written_v2"))
    assert r.returncode == 0, (r.stdout[-300:], r.stderr[-400:])
    assert "RuntimeWarning" not in r.stderr and r.stderr == ""
    r = _sub("-m", "deadcheck.recompute", str(REL / "written_v2"))
    assert r.returncode == 0 and r.stderr == ""


def test_importing_the_package_does_not_load_recompute():
    r = _sub("-c", "import sys, deadcheck; "
                   "sys.exit(0 if 'deadcheck.recompute' not in sys.modules else 3)")
    assert r.returncode == 0, r.stderr


def test_the_registry_and_cli_still_work_without_the_eager_import(tmp_path):
    r = _sub("-m", "deadcheck.cli", "registry", str(REL / "written_v2"))
    assert r.returncode == 0 and "written_v2" in r.stdout, r.stderr
    r = _sub("-W", "error", "-m", "deadcheck.cli", "recompute", str(REL / "written_v2"))
    assert r.returncode == 0, r.stderr


# ----------------------------------------------------------------

@pytest.fixture(scope="module")
def hundred(tmp_path_factory):
    """100 classes, exactly one reachable by a naive probe: floor 1/100."""
    base = tmp_path_factory.mktemp("board_ids")
    from test_hardening_forged_bundles import _repo
    repo = _repo(base)
    specs = [Specimen(f"s{i:03d}", f"REPLY: c{i:03d} broken", {f"c{i:03d}"})
             for i in range(100)]
    specs += [Specimen("clean_a", "REPLY: fine"), Specimen("clean_b", "REPLY: ok")]
    mat = SpecimenSet("hundred_v1", specs)
    rub = Rubric("hundred_one", [Checkpoint("cp_c000", {"c000"}, lambda t: "c000" in t)],
                 kind="subject")
    one = Probe("only_first", "reaches one class",
                lambda cls: Checkpoint(f"p_{cls}", {cls},
                                       lambda t, c=cls: c == "c000" and "c000" in t))
    cal = calibrate(mat, probes=(one,))
    root = repo / "certs"
    certify(root / rub.id, rub, mat, run(rub, mat), cal, None, issuer=ISSUER,
            repo=repo, cert_root=root, allow_uncalibrated=True)
    return root / rub.id


def test_the_uncalibrated_mark_fires_at_a_one_percent_floor(hundred):
    row, reasons = verify(hundred)
    assert row is not None, reasons
    assert row.classes == 100 and abs(row.floor - 0.01) < 1e-9
    assert row.uncalibrated is True
    assert "UNCALIBRATED" in "\n".join(_table([row]))


def test_one_bad_bundle_among_good_ones_makes_the_whole_run_exit_1(tmp_path):
    good = tmp_path / "good"
    shutil.copytree(REL / "written_v2", good)
    bad = tmp_path / "bad"
    shutil.copytree(REL / "written_v2", bad)
    a = json.loads((bad / "assay.json").read_text())
    (bad / "assay.json").write_text(json.dumps(a, indent=3))   # evidence hash no longer matches
    assert check(bad)[0] == 1
    for order in ((bad, good), (good, bad), (bad, good, good)):
        r = _sub("-m", "deadcheck.recompute", *map(str, order))
        assert r.returncode == 1, (order, r.returncode, r.stdout[-300:])
    # and an unreadable one dominates an inconsistent one
    r = _sub("-m", "deadcheck.recompute", str(bad), str(tmp_path / "missing"), str(good))
    assert r.returncode == 2


# -- every id position is checked on its own (unit level, one edit each)

def _base_aj():
    aj = json.loads((REL / "naive_v1" / "assay.json").read_text())
    aj["agreement"] = [{"checkpoint_id": aj["checkpoints"][0]["checkpoint_id"]}]
    aj["attack"]["evaded"] = [{"specimen_id": "s_one", "evasion_ids": ["recase"]}]
    aj["power"]["underpowered"] = ["wrong_versus_absent"]
    return aj


POSITIONS = {
    "rubric_id": lambda a, b: a.update(rubric_id=b),
    "specimen_set_id": lambda a, b: a.update(specimen_set_id=b),
    "classes.defect_class": lambda a, b: a["classes"][0].update(defect_class=b),
    "classes.covering": lambda a, b: a["classes"][0].update(covering_checkpoints=[b]),
    "checkpoints.id": lambda a, b: a["checkpoints"][0].update(checkpoint_id=b),
    "checkpoints.targets": lambda a, b: a["checkpoints"][0].update(targets=[b]),
    "residual": lambda a, b: a.update(residual=[b]),
    "undeclared": lambda a, b: a.update(undeclared_classes=[b]),
    "unmeasured": lambda a, b: a.update(unmeasured_targets=[b]),
    "power.underpowered": lambda a, b: a["power"].update(underpowered=[b]),
    "power.classes": lambda a, b: a["power"]["classes"][0].update(defect_class=b),
    "cheap": lambda a, b: a["calibration"].update(cheap_classes=[b]),
    "best_probe": lambda a, b: a["calibration"].update(best_probe=b),
    "probe_id": lambda a, b: a["calibration"]["probes"][0].update(probe_id=b),
    "probe_covered": lambda a, b: a["calibration"]["probes"][0].update(covered_classes=[b]),
    "evaded": lambda a, b: a["attack"].update(evaded=[{"specimen_id": b, "evasion_ids": ["recase"]}]),
    "agreement": lambda a, b: a.update(agreement=[{"checkpoint_id": b}]),
}


def test_the_base_has_no_violations_and_every_position_is_covered():
    from deadcheck.recompute import id_violations
    assert id_violations(_base_aj()) == []
    assert id_violations({}) == [] and id_violations([]) == [] and id_violations(None) == []


@pytest.mark.parametrize("where", sorted(POSITIONS))
@pytest.mark.parametrize("bad", ["x<!--y", "a\u200bb", "has space"])
def test_each_id_position_is_checked(where, bad):
    from deadcheck.recompute import id_violations
    aj = _base_aj()
    POSITIONS[where](aj, bad)
    got = id_violations(aj)
    assert len(got) == 1 and repr(bad) in got[0], got


def test_ids_that_are_not_strings_are_left_to_the_shape_checks():
    from deadcheck.recompute import id_violations
    aj = _base_aj()
    aj["classes"][0]["defect_class"] = 5
    aj["residual"] = "oops"
    aj["calibration"]["probes"] = "oops"
    assert id_violations(aj) == []


@pytest.mark.parametrize("bad", ["naive_v1\u202e", "flight_v1\u200b", "a b", "x<!--"])
@pytest.mark.parametrize("field", ["rubric_id", "specimen_set_id"])
def test_a_resealed_rubric_or_material_id_outside_the_rule_is_refused(certs, tmp_path, field, bad):
    d = _copy(certs, "subject_naive", tmp_path)
    _forge(certs, d, lambda a: a.update({field: bad}))
    code, report = check(d)
    assert code == 2 and "snake_case" in report, report
    assert verify(d)[0] is None
