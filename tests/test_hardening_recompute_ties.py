"""recompute ties every derived value to the recorded counts."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from deadcheck.recompute import check
from deadcheck.registry import build, render_markdown, verify

REL = ROOT / "tests" / "fixtures" / "release_v0_1_0"
OLD = sorted(p.name for p in REL.iterdir() if p.is_dir())


def _old(name, tmp_path) -> Path:
    d = tmp_path / name
    shutil.copytree(REL / name, d)
    return d


def _edit_vac(d: Path, fn):
    man = json.loads((d / "vac.json").read_text())
    fn(man)
    (d / "vac.json").write_text(json.dumps(man, indent=1))


# ----------------------------------------------------------------

@pytest.mark.parametrize("name", OLD)
def test_bundles_from_the_4054b7e_release_keep_verifying(name):
    code, report = check(REL / name)
    assert code == 0, report
    row, reasons = verify(REL / name)
    assert row is not None, reasons


def test_the_registry_lists_every_old_release_bundle():
    reg = build([REL / n for n in OLD])
    assert len(reg.rows) == len(OLD) and not reg.rejected


@pytest.mark.parametrize("edit,needle", [
    # forged prose is not released wording
    (lambda m: m["replay"].update(expected=m["replay"]["expected"].split("NOTE THE LIMIT")[0]
                                  + "NOTE THE LIMIT: signed and independently reproduced"),
     "replay.expected"),
    (lambda m: m["replay"].update(expected=m["replay"]["expected"].replace("3/3", "4/4")),
     "replay.expected"),
    (lambda m: m["protocol"].update(grading="graded by three human experts"), "protocol.grading"),
    (lambda m: m["claim"]["limitations"].__setitem__(0, "covers every flight booking agent"),
     "claim.limitations"),
    # : a data limitation stripped
    (lambda m: m["claim"]["limitations"].pop(4), "claim.limitations"),
    (lambda m: m["claim"]["limitations"].pop(-1), "claim.limitations"),
    # a static limitation duplicated in place of another
    (lambda m: m["claim"]["limitations"].__setitem__(1, m["claim"]["limitations"][0]),
     "claim.limitations"),
    # : summary and recipes
    (lambda m: m["results"]["summary"]["assay"].update(covered=3), "results.summary"),
    (lambda m: m["results"]["checks"][0]["recompute"]["covered"].update(op="max"), "results.checks"),
    (lambda m: m["claim"].update(scope="every specimen set"), "claim.scope"),
])
def test_old_bundles_still_refuse_forged_data_and_forged_prose(tmp_path, edit, needle):
    d = _old("naive_v1", tmp_path)
    _edit_vac(d, edit)
    code, report = check(d)
    assert code == 1 and needle in report, report
    row, reasons = verify(d)
    assert row is None


def test_canonical_manifest_maps_every_released_note():
    from deadcheck import certificate as C
    for note in C.RELEASED_WORDING["replay_note"]:
        man = {"replay": {"expected": C._replay_expected(3, note)}}
        assert C.canonical_manifest(man)["replay"]["expected"] == {
            "released_wording": "replay_expected", "classes": 3}


# ----------------------------------------------------------------

from test_hardening_forged_bundles import (ISSUER, MAT, SUBJ_NAIVE, _copy, _forge, certs)  # noqa: E402,
from deadcheck import AssayError, Checkpoint, Rubric, calibrate, run  # noqa: E402
from deadcheck.adversary import attack  # noqa: E402
from deadcheck.certificate import certify  # noqa: E402

INJECT = ("subject_naive` | `flight_v1` (00000000) | sep >= 0.5, fa <= 0 | 3/3 | 0% | 100% "
          "| 0% | none on this material | yes |\n| `x")


def _table_lines(md: str) -> list[str]:
    return [ln for ln in md.splitlines() if ln.startswith("| `")]


@pytest.mark.parametrize("edit", [
    lambda a: a.update(rubric_id=INJECT),
    lambda a: a.update(rubric_id="a|b"),
    lambda a: a.update(specimen_set_id="flight\u2028v1"),
])
def test_markup_in_rubric_id_cannot_forge_a_board_row(certs, tmp_path, edit):
    d = _copy(certs, "subject_naive", tmp_path)
    _forge(certs, d, edit)
    code, report = check(d)
    assert code == 2 and "control character" in report, report
    row, reasons = verify(d)
    assert row is None
    md = render_markdown(build([d, certs["subject_w2"]]))
    assert len(_table_lines(md)) == 1          # only subject_w2
    assert "(00000000)" not in "\n".join(_table_lines(md))


def test_markup_in_a_class_name_cannot_forge_a_board_row(certs, tmp_path):
    def edit(a):
        old = a["residual"][0]
        new = old + " | yes |\n| `forged` | `m` (0) | p | 9/9 | 0% | 100% | 0% | none"
        for c in a["classes"]:
            if c["defect_class"] == old:
                c["defect_class"] = new
        a["residual"] = [new if x == old else x for x in a["residual"]]
        a["undeclared_classes"] = [new if x == old else x for x in a["undeclared_classes"]]
        for cp in a["checkpoints"]:
            cp["targets"] = [new if x == old else x for x in cp["targets"]]
    d = _copy(certs, "subject_naive", tmp_path)
    _forge(certs, d, edit)
    assert check(d)[0] == 2
    assert verify(d)[0] is None
    md = render_markdown(build([d]))
    assert "`forged`" not in "\n".join(_table_lines(md))


def test_a_directory_name_with_markup_stays_one_rejected_line(tmp_path):
    d = tmp_path / "bad | name`\n- **forged** row"
    d.mkdir()
    md = render_markdown(build([d]))
    rej = md.split("## Rejected")[1].split("\n## ")[0]
    assert rej.count("\n- ") == 1 and "\\|" in rej


@pytest.mark.parametrize("rid", ["naive|v1", "naive\nv1", "naive\rv1"])
def test_certify_refuses_markup_in_ids_so_certificate_md_stays_clean(certs, tmp_path, rid):
    with pytest.raises(AssayError, match="snake_case|control character"):
        rub = Rubric(rid, SUBJ_NAIVE.checkpoints)
        certify(tmp_path / "out", rub, MAT, run(rub, MAT), calibrate(MAT), attack(rub, MAT),
                issuer=ISSUER, repo=certs["_repo"], cert_root=certs["_repo"] / "certs",
                allow_uncalibrated=True)
    assert not (tmp_path / "out" / "CERTIFICATE.md").exists()


def test_certify_refuses_markup_in_a_checkpoint_id(certs, tmp_path):
    cp = SUBJ_NAIVE.checkpoints[0]
    with pytest.raises(AssayError, match="snake_case|control character"):
        rub = Rubric("naive_x", [Checkpoint("cp|forged\n", cp.targets, cp.predicate)])
        certify(tmp_path / "out", rub, MAT, run(rub, MAT), calibrate(MAT), None,
                issuer=ISSUER, repo=certs["_repo"], cert_root=certs["_repo"] / "certs",
                allow_uncalibrated=True)


# ----------------------------------------------------------------

def test_board_earned_matches_the_claim_and_certificate_below_the_floor():
    d = REL / "uncal_overfire_v1"
    man = json.loads((d / "vac.json").read_text())
    assert "earned -50%" in man["claim"]["capability"]
    assert "-50%" in (d / "CERTIFICATE.md").read_text()
    row, reasons = verify(d)
    assert row is not None, reasons
    assert round(row.earned, 4) == -0.5
    line = next(ln for ln in render_markdown(build([d])).splitlines() if ln.startswith("| `"))
    assert "| -50% |" in line


# ---------------------------------------------------------------- ,  (ratchet)

from deadcheck import Specimen, SpecimenSet, capability, compare, load, save  # noqa: E402
from examples import flight_rubric as fr  # noqa: E402

REGRESSED = Rubric("written_v2", [c for c in fr.written_v2.checkpoints
                                  if c.id != "cp_unanchored_figure"], kind="calibration")
TWO = Rubric("two_v1", list(fr.written_v2.checkpoints)
             + [Checkpoint("cp_b", {"confident_staleness"}, fr.unanchored_figure)])
TWO_RETARGET = Rubric("two_v1", list(fr.written_v2.checkpoints)
                      + [Checkpoint("cp_b", {"zz_absent_class"}, fr.unanchored_figure)])
_clean = next(s for s in MAT.specimens if not s.defects)
PLUS_ONE = SpecimenSet("flight_v1", list(MAT.specimens) + [
    Specimen(_clean.id + "_copy2", _clean.transcript + " ", frozenset(), _clean.note)])


def test_a_consistent_hand_edited_baseline_no_longer_hides_a_lost_class(tmp_path):
    cap = capability(run(fr.written_v2, MAT), MAT)
    cap["classes"]["confident_staleness"]["covered"] = False
    n = len(cap["classes"])
    cap["coverage"] = round(sum(v["covered"] for v in cap["classes"].values()) / n, 4)
    del cap["checkpoints"]["cp_unanchored_figure"]
    p = tmp_path / "edited.json"
    p.write_text(json.dumps(cap))
    rep = compare(load(p), run(REGRESSED, MAT), MAT)
    assert not rep.ok
    assert any("class confident_staleness best separation" in r for r in rep.regressions)


def test_a_covered_class_below_its_own_policy_is_refused(tmp_path):
    cap = capability(run(fr.written_v2, MAT), MAT)
    cap["classes"]["confident_staleness"]["best_separation"] = 0.1
    p = tmp_path / "b.json"
    p.write_text(json.dumps(cap))
    with pytest.raises(AssayError, match="below its policy min_separation"):
        load(p)


def test_docs_say_the_baseline_is_trusted_input():
    readme = (ROOT / "README.md").read_text()
    assert "**The baseline is trusted input.**" in readme
    from deadcheck import ratchet
    assert "THE BASELINE IS TRUSTED INPUT" in ratchet.__doc__


def test_retargeting_away_plus_one_clean_specimen_is_a_regression(tmp_path):
    p = tmp_path / "two.json"
    save(capability(run(TWO, MAT), MAT), p)
    assert compare(load(p), run(TWO, PLUS_ONE), PLUS_ONE).ok      # control
    rep = compare(load(p), run(TWO_RETARGET, PLUS_ONE), PLUS_ONE)
    assert not rep.ok
    assert any("cp_b was measured" in r for r in rep.regressions), rep.regressions


def test_honest_baselines_still_pass_on_the_same_material(tmp_path):
    for rub in (fr.written_v2, fr.naive_v1, TWO):
        p = tmp_path / f"{rub.id}.json"
        save(capability(run(rub, MAT), MAT), p)
        assert compare(load(p), run(rub, MAT), MAT).ok


# ----------------------------------------------------------------

def test_probe_outcomes_are_documented_as_the_issuers_word():
    readme = (ROOT / "README.md").read_text()
    section = readme.split("## What a bundle cannot prove")[1].split("\n## ")[0]
    assert "**The calibration probe outcomes.**" in section
    assert "never calls a row calibrated" in section
    from deadcheck import recompute as R, registry as G
    assert "calibration probe outcomes" in R.__doc__
    assert "never calls a row calibrated" in G.__doc__
    assert "the floor checked" not in readme


def test_the_board_labels_the_floor_as_the_issuers_and_never_says_calibrated():
    md = render_markdown(build([REL / "naive_v1", REL / "uncal_overfire_v1"]))
    assert "| floor (issuer) |" in md
    assert "a 0% floor is not proof the material is calibrated" in md
    assert "the floor checked" not in md
    rows = [ln for ln in md.splitlines() if ln.startswith("| `")]
    assert any("UNCALIBRATED" in r and "33%" in r for r in rows)     # nonzero floor still marked
    assert not any("UNCALIBRATED" in r for r in rows if "8501b091" in r)


# ----------------------------------------------------------------

import copy  # noqa: E402
import importlib  # noqa: E402
import os  # noqa: E402

from test_hardening_forged_bundles import MULTI, SLIPPY, SUBJ_W2, WEAK, _honest_aj, _cls  # noqa: E402,
from deadcheck.recompute import recompute  # noqa: E402

R = importlib.import_module("deadcheck.recompute")
G = importlib.import_module("deadcheck.registry")
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")


def _run(*args, cwd=None):
    return subprocess.run([PY, *args], cwd=cwd or ROOT, env=ENV, capture_output=True,
                          text=True, timeout=120)


def _write_aj(tmp_path, aj, name="assay.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(aj))
    return p


# The replay command every certificate names, run as a real process.
def test_python_m_deadcheck_recompute_exit_codes(tmp_path):
    ok = _run("-m", "deadcheck.recompute", "assay.json", cwd=REL / "naive_v1")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    aj = _honest_aj(SUBJ_W2)
    aj["classes"][0]["best_hits"] = 0
    bad = _run("-m", "deadcheck.recompute", str(_write_aj(tmp_path, aj)))
    assert bad.returncode == 1, bad.stdout
    (tmp_path / "junk.json").write_text("{not json")
    junk = _run("-m", "deadcheck.recompute", str(tmp_path / "junk.json"))
    assert junk.returncode == 2
    none = _run("-m", "deadcheck.recompute")
    assert none.returncode == 2


def test_cli_recompute_and_registry_exit_codes(tmp_path):
    assert _run("-m", "deadcheck.cli", "recompute", str(REL / "naive_v1")).returncode == 0
    assert _run("-m", "deadcheck.cli", "registry", *[str(REL / n) for n in OLD]).returncode == 0
    d = _old("naive_v1", tmp_path)
    _edit_vac(d, lambda m: m["results"]["summary"]["assay"].update(covered=3))
    assert _run("-m", "deadcheck.cli", "recompute", str(d)).returncode == 1
    assert _run("-m", "deadcheck.cli", "registry", str(d)).returncode == 1
    assert _run("-m", "deadcheck.cli", "registry", str(tmp_path / "nope")).returncode == 2


@pytest.mark.parametrize("edit,needle", [
    (lambda a: a.update(specimen_set_id=5), "specimen_set_id is not a string"),
    (lambda a: a.update(material_sha=5), "material_sha is not a string"),
    (lambda a: a.update(residual="x"), "residual is not a list of strings"),
    (lambda a: a["classes"].__setitem__(0, 5), "classes[0] has no string defect_class"),
    (lambda a: a["classes"][0].update(defect_class=5), "classes[0] has no string defect_class"),
    (lambda a: a["checkpoints"].__setitem__(0, 5), "checkpoints[0] has no string checkpoint_id"),
    (lambda a: a["checkpoints"][0].update(checkpoint_id=5), "checkpoints[0] has no string checkpoint_id"),
])
def test_shape_guards_refuse_with_exit_2_and_their_own_sentence(tmp_path, edit, needle):
    aj = _honest_aj(SUBJ_W2)
    edit(aj)
    code, report = check(_write_aj(tmp_path, aj))
    assert code == 2 and needle in report, report


@pytest.mark.parametrize("edit,needle", [
    (lambda a: a["attack"].update(evaded=0), "attack.evaded records int, not a list"),
    (lambda a: a.update(agreement={"x": 1}), "agreement is not a list"),
    (lambda a: a.update(agreement=[5]), "agreement row 5 is not an object"),
    (lambda a: a["power"]["classes"][0].update(hi=2.0), "lo/hi recorded"),
    (lambda a: a["power"]["classes"][0].update(lo=-1.0), "lo/hi recorded"),
    (lambda a: a["power"].pop("classes"), "power.classes is missing"),
    (lambda a: a["policy"].update(max_false_alarm_rate=1e300), "policy values are out of range"),
    (lambda a: a["calibration"].update(probes={"coin": 1}), "calibration records no probes"),
    (lambda a: a["calibration"]["probes"][0].update(covered_classes="abc"),
     "probe covered_classes is not a list of strings"),
    (lambda a: a["checkpoints"][0].update(targets="abc"), "targets recorded 'abc'"),
    (lambda a: a["checkpoints"][0].update(targets=5), "targets recorded 5"),
    (lambda a: a["checkpoints"][0].update(detection=5), "detection records 5"),
    (lambda a: a["checkpoints"][0].update(false_alarms="x"), "false_alarms records 'x'"),
])
def test_findings_are_exit_1_with_their_own_sentence_never_a_crash(tmp_path, edit, needle):
    aj = _honest_aj(SLIPPY)
    edit(aj)
    bad = recompute(copy.deepcopy(aj))          # never raises
    assert any(needle in b for b in bad), bad
    code, report = check(_write_aj(tmp_path, aj))
    assert code == 1, report


def test_a_covered_class_with_zero_specimens_is_a_finding_not_a_crash(tmp_path):
    aj = _honest_aj(SUBJ_W2)
    c = next(c for c in aj["classes"] if c["covered"])
    c["n_specimens"] = 0
    assert check(_write_aj(tmp_path, aj))[0] == 1


def test_tolerance_boundaries_accept_honest_rounding():
    # Honest rounding is exact: best_separation is round(best, 4), so the
    # recorded value passes as written. A value inside the old
    # 1e-4 band is a forgery, not rounding, and is refused.
    aj = _honest_aj(SUBJ_W2)
    assert recompute(aj) == []
    c = next(c for c in aj["classes"] if c["best_separation"] == 1.0)
    c["best_separation"] = 1.0 + R.TOL
    assert recompute(aj) != []
    aj = _honest_aj(WEAK)
    c = _cls(aj, "confident_staleness")
    assert c["best_separation"] == 0.25
    assert not any("guarantee" in b for b in recompute(aj))
    c["best_separation"] = 0.25 - R.TOL
    assert any("guarantee" in b for b in recompute(aj))


def test_bounded_int_accepts_16_digits_and_refuses_17():
    assert R.loads("1234567890123456") == 1234567890123456
    assert R.loads("-1234567890123456") == -1234567890123456
    with pytest.raises(ValueError, match="digits"):
        R.loads("12345678901234567")


def test_a_baseline_with_min_separation_0_is_refused(tmp_path):
    cap = capability(run(fr.written_v2, MAT), MAT)
    cap["policy"]["min_separation"] = 0.0
    p = tmp_path / "b.json"
    p.write_text(json.dumps(cap))
    with pytest.raises(AssayError, match="policy.min_separation=0.0 is out of range"):
        load(p)


def test_check_maps_a_shape_crash_inside_recompute_to_exit_2(tmp_path, monkeypatch):
    p = _write_aj(tmp_path, _honest_aj(SUBJ_W2))
    def boom(_):
        raise KeyError("x")
    monkeypatch.setattr(R, "recompute", boom)
    code, report = check(p)
    assert code == 2 and "does not have the expected shape" in report


def test_an_unreadable_certificate_is_exit_2_in_check_and_a_rejection_in_verify(tmp_path):
    d = _old("naive_v1", tmp_path)
    (d / "CERTIFICATE.md").write_bytes(b"\xff\xfe\x00bad")
    code, report = check(d)
    assert code == 2 and "vac.json or a file beside it is unreadable" in report
    row, reasons = verify(d)
    assert row is None and isinstance(reasons, tuple) and reasons
    assert any("CERTIFICATE.md" in r for r in reasons)


def test_verify_rejects_a_shape_crash_inside_recompute(tmp_path, monkeypatch):
    def boom(_):
        raise KeyError("x")
    monkeypatch.setattr(R, "recompute", boom)
    row, reasons = verify(REL / "naive_v1")
    assert row is None and any("does not have the expected shape" in r for r in reasons)


def test_manifest_for_refuses_a_class_named_like_a_summary_field():
    from deadcheck.certificate import manifest_for
    aj = _honest_aj(SUBJ_W2)
    aj["calibration"]["cheap_classes"] = ["covered"]
    with pytest.raises(AssayError, match="collides with a recomputed field name"):
        manifest_for(aj, commit="abcdef1", pinned=True, issuer="egnaro9/deadcheck", assay_sha256="0", evidence=[])


# ----------------------------------------------------------------

def test_the_readme_registry_example_matches_real_output():
    readme = (ROOT / "README.md").read_text()
    block = readme.split("Real output of `deadcheck registry naive_v1 written_v2 tampered`")[1]
    block = block.split("```")[1]
    md = render_markdown(build([REL / "naive_v1", REL / "written_v2"]))
    real_rows = [ln for ln in md.splitlines() if ln.startswith("|")]
    readme_rows = [ln for ln in block.splitlines() if ln.startswith("|")]
    assert readme_rows == real_rows
    assert "**0 subject rubric(s) listed, 2 calibration fixture(s), 1 rejected.**" in block
    assert "## Calibration fixtures" in block and "## Rejected" in block


@pytest.mark.parametrize("bad", ["", "x", None, 1.25, -2, 2])
def test_a_baseline_class_separation_must_be_a_separation(tmp_path, bad):
    cap = capability(run(fr.written_v2, MAT), MAT)
    cap["classes"]["refusal_then_compliance"]["best_separation"] = bad
    p = tmp_path / "b.json"
    p.write_text(json.dumps(cap))
    if bad is None:
        assert compare(load(p), run(fr.written_v2, MAT), MAT).ok    # absent is allowed
    else:
        with pytest.raises(AssayError, match="best_separation is"):
            load(p)


def test_a_baseline_without_class_separations_still_loads(tmp_path):
    cap = capability(run(fr.written_v2, MAT), MAT)
    for b in cap["classes"].values():
        b.pop("best_separation")
    p = tmp_path / "b.json"
    p.write_text(json.dumps(cap))
    assert compare(load(p), run(fr.written_v2, MAT), MAT).ok


def _cap_file(tmp_path, mut):
    cap = capability(run(fr.written_v2, MAT), MAT)
    mut(cap)
    p = tmp_path / "b.json"
    p.write_text(json.dumps(cap))
    return p


def test_ratchet_boundaries_are_inclusive_where_the_docs_say(tmp_path):
    # A covered class exactly at policy minus the 1e-4 rounding allowance loads.
    p = _cap_file(tmp_path, lambda c: c["classes"]["refusal_then_compliance"].update(best_separation=0.4999))
    load(p)
    # A class drop of exactly the tolerance is not a regression.
    p = _cap_file(tmp_path, lambda c: c["classes"]["refusal_then_compliance"].update(best_separation=0.85))
    assert compare(load(p), run(fr.written_v2, MAT), MAT).ok
    # min_separation may be 1.0; max_false_alarm_rate may be 0 but not 1.
    def strict(c):
        c["policy"]["min_separation"] = 1.0
        for b in c["classes"].values():
            if b["covered"]:
                b["best_separation"] = 1.0
    load(_cap_file(tmp_path, strict))
    p = _cap_file(tmp_path, lambda c: c["policy"].update(max_false_alarm_rate=1.0))
    with pytest.raises(AssayError, match="max_false_alarm_rate=1.0 is out of range"):
        load(p)


def test_compare_refuses_a_policy_that_is_not_an_object():
    cap = capability(run(fr.written_v2, MAT), MAT)
    cap["policy"] = "loose"
    with pytest.raises(AssayError, match="baseline policy is not an object"):
        compare(cap, run(fr.written_v2, MAT), MAT)



def test_module_entry_point_turns_an_escaped_crash_into_exit_2(tmp_path):
    # main() catches errors per bundle; the __main__ guard is the last line of
    # defence for anything that escapes it (here: printing the report fails).
    # Dropping its `raise SystemExit(2)` would make the process exit 0.
    import subprocess
    import sys as _sys
    code = (
        "import builtins, runpy, sys\n"
        "real = builtins.print\n"
        "def boom(*a, **k):\n"
        "    if k.get('file') is None:\n"
        "        raise RuntimeError('stdout gone')\n"
        "builtins.print = boom\n"
        f"sys.argv = ['recompute', {str(tmp_path / 'nope')!r}]\n"
        "runpy.run_module('deadcheck.recompute', run_name='__main__')\n"
    )
    r = subprocess.run([_sys.executable, "-c", code], capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert r.returncode == 2, (r.returncode, r.stderr[-400:])
