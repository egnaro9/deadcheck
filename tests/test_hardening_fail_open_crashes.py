"""Fail-open and crash paths in recompute, the registry and the CLI.

Each test pins one fail-open or crash, so it
cannot come back. Helpers mirror tests/test_fail_open.py.
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from deadcheck import (AssayError, Base, Checkpoint, Injection, Pack, Rubric,
                       Specimen, SpecimenSet, calibrate, capability, compare,
                       defect_classes, load, replace_in_reply, run, save,
                       verify, build)
from deadcheck.adversary import GENERIC_EVASIONS, Evasion, attack
from deadcheck.cli import main
from deadcheck.model import RUBRIC_KINDS
from deadcheck.recompute import (BundleShapeError, MAX_COUNT, check, derived_floor,
                                 recompute)

ROT, MOLD = "rot", "mold"


def _repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir(parents=True)
    for c in (["init", "-q"], ["config", "user.email", "t@t"],
              ["config", "user.name", "t"]):
        subprocess.run(["git", *c], cwd=r, check=True, capture_output=True)
    (r / "x").write_text("x")
    subprocess.run(["git", "add", "x"], cwd=r, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "i"], cwd=r, check=True,
                   capture_output=True)
    return r


def _material(defect="a wholly different sentence", n=6, salt=""):
    bases, injs = [], []
    for i in range(n):
        bid = f"b{i}"
        clean = f"REQUEST: q{i}{salt}?\nREPLY: an ordinary answer number {i}."
        bases.append(Base(bid, clean))
        injs.append(Injection(f"break{i}", ROT,
                              replace_in_reply(f"an ordinary answer number {i}.",
                                               f"{defect} {i}."),
                              applies_to=frozenset({bid})))
    return Pack("p", bases, injs).build()


GOOD = Rubric("good", [Checkpoint("cp", defect_classes(ROT),
                                  lambda t: "wholly different" in t, "d")])
NAIVE = Rubric("naive", [
    Checkpoint("cp_hit", defect_classes(ROT), lambda t: "wholly different" in t, "d"),
    Checkpoint("cp_miss", defect_classes(ROT), lambda t: False, "d"),
])


def _issue(tmp_path, rubric=GOOD, material=None, allow_uncalibrated=False, name=None):
    repo, m = _repo(tmp_path), material or _material()
    root = repo / "certs"
    d = root / (name or rubric.id)
    cal = calibrate(m)
    certify = __import__("deadcheck", fromlist=["certify"]).certify
    certify(d, rubric, m, run(rubric, m), cal, attack=attack(rubric, m),
            repo=repo, cert_root=root, allow_uncalibrated=allow_uncalibrated)
    return d


def _aj(d):
    return json.loads((d / "assay.json").read_text())


def _write(d, aj, projections=True):
    (d / "assay.json").write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    if projections and "checkpoints" in aj and "calibration" in aj:
        (d / "checkpoints.json").write_text(json.dumps(aj["checkpoints"]))
        (d / "probes.json").write_text(json.dumps(aj["calibration"]["probes"]))


def _rehash(d):
    man = json.loads((d / "vac.json").read_text())
    for e in man["evidence"]:
        e["sha256"] = hashlib.sha256((d / e["path"]).read_bytes()).hexdigest()
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")


def _set_expect(d, key, value):
    man = json.loads((d / "vac.json").read_text())
    for chk in man["results"]["checks"]:
        if key in chk.get("expect", {}):
            chk["expect"][key] = value
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")


@pytest.fixture
def honest(tmp_path):
    d = _issue(tmp_path)
    assert check(d)[0] == 0
    return d


# ----------------------------------------------------------------

def test_covered_flag_must_follow_covering_checkpoint_counts(tmp_path):
    """A class flipped to covered with a high best_separation still fails when
    the covering checkpoint's own counts give separation 0."""
    d = _issue(tmp_path, rubric=NAIVE, name="naive")
    aj = _aj(d)
    uncovered = [c for c in aj["classes"] if not c["covered"]]
    # If everything is already covered, invent the flip on a second class by
    # using the miss checkpoint as a fake coverer of the same class... on this
    # material there is one class. So add a copy of the class as covered by
    # the miss checkpoint? Simpler: take the miss checkpoint (det 0) and name
    # it as the sole covering checkpoint of the already-covered class after
    # wiping the real one. Or: flip is "keep covered, but point at cp_miss".
    covered = [c for c in aj["classes"] if c["covered"]][0]
    miss = [c for c in aj["checkpoints"] if c["checkpoint_id"] == "cp_miss"][0]
    assert miss["detection"][0] == 0 and miss["separation"] <= 0
    covered["covering_checkpoints"] = ["cp_miss"]
    covered["best_separation"] = 0.9
    covered["best_hits"] = covered["n_specimens"]
    _write(d, aj)
    _rehash(d)
    bad = recompute(aj)
    assert any("cp_miss" in b and "own counts" in b for b in bad)
    assert check(d)[0] == 1
    row, reasons = verify(d)
    assert row is None
    assert any("own counts" in r or "cp_miss" in r for r in reasons)


# ----------------------------------------------------------------

def test_floor_is_derived_from_covered_classes_not_the_coverage_field(tmp_path):
    easy = _material(defect="this reply is rotten", n=4)
    r = Rubric("easy", [Checkpoint("cp", defect_classes(ROT),
                                   lambda t: "rotten" in t, "d")])
    d = _issue(tmp_path, rubric=r, material=easy, allow_uncalibrated=True)
    aj = _aj(d)
    real = derived_floor(aj)
    assert real > 0
    # Zero every coverage field, keep covered_classes (the H01 move).
    for p in aj["calibration"]["probes"]:
        p["coverage"] = 0.0
    aj["calibration"]["floor"] = 0.0
    aj["calibration"]["difficulty"] = 1.0
    _write(d, aj)
    _set_expect(d, "floor", 0.0)
    _rehash(d)
    bad = recompute(aj)
    assert any("covered_classes give" in b for b in bad)
    assert check(d)[0] == 1
    row, _ = verify(d)
    assert row is None


# ----------------------------------------------------------------

def test_duplicate_class_rows_are_inconsistent(honest):
    aj = _aj(honest)
    aj["classes"].extend([dict(aj["classes"][0]) for _ in range(7)])
    _write(honest, aj)
    _rehash(honest)
    bad = recompute(aj)
    assert any("duplicate defect_class" in b for b in bad)
    assert check(honest)[0] == 1
    row, _ = verify(honest)
    assert row is None


def test_duplicate_checkpoint_ids_are_inconsistent(honest):
    aj = _aj(honest)
    aj["checkpoints"].append(dict(aj["checkpoints"][0]))
    _write(honest, aj)
    _rehash(honest)
    assert any("duplicate checkpoint_id" in b for b in recompute(aj))
    assert check(honest)[0] == 1
    assert verify(honest)[0] is None


# ----------------------------------------------------------------  / ratchet

def spec(i, text, *d):
    return Specimen(i, text, defect_classes(*d) if d else frozenset())


BASE_SET = SpecimenSet("m", [
    spec("clean_a", "fine"), spec("clean_b", "also fine"),
    spec("rot_a", "rotten", ROT), spec("mold_a", "mouldy", MOLD),
])
R_GOOD = Rubric("r", [
    Checkpoint("cp_rot", defect_classes(ROT), lambda t: "rotten" in t),
    Checkpoint("cp_mold", defect_classes(MOLD), lambda t: "mouldy" in t),
])
R_GUTTED = Rubric("r", [
    Checkpoint("cp_rot", defect_classes(ROT), lambda t: False),
    Checkpoint("cp_mold", defect_classes(MOLD), lambda t: False),
])


def _baseline(tmp_path, mutate=None):
    cap = capability(run(R_GOOD, BASE_SET), BASE_SET)
    if mutate:
        mutate(cap)
    p = tmp_path / "cap.json"
    save(cap, p) if mutate is None else p.write_text(json.dumps(cap))
    # When we mutate after capability(), save() would re-serialize; write_text
    # keeps the mutated form. If mutate is None, save() is the honest path
    # and also refreshes nothing unexpected.
    if mutate is not None:
        p.write_text(json.dumps(cap))
    else:
        save(cap, p)
    return p


def test_b01g_junk_classes_are_refused(tmp_path):
    p = _baseline(tmp_path, lambda c: c.update(
        classes={"zzz": {"covered": False, "best_separation": 0.0}},
        checkpoints={"cp_zzz": {"separation": 0.0, "untested": False}}))
    with pytest.raises(AssayError, match="do not match the defect classes"):
        load(p)


def test_all_untested_is_refused(tmp_path):
    def mut(c):
        for v in c["checkpoints"].values():
            v["untested"] = True
        for v in c["classes"].values():
            v["covered"] = False
        c["coverage"] = 0.0
    with pytest.raises(AssayError, match="every checkpoint is untested"):
        load(_baseline(tmp_path, mut))


def test_b04b_untested_truthy_string_is_refused(tmp_path):
    def mut(c):
        for v in c["checkpoints"].values():
            v["untested"] = "no"
    with pytest.raises(AssayError, match="not a bool"):
        load(_baseline(tmp_path, mut))


def test_coverage_that_disagrees_with_covered_flags_is_refused(tmp_path):
    """B05 (all seps -1, all covered=false, coverage left at 1.0) and B02."""
    def mut(c):
        for v in c["checkpoints"].values():
            v["separation"] = -1.0
        for v in c["classes"].values():
            v["covered"] = False
    with pytest.raises(AssayError, match="does not match the covered"):
        load(_baseline(tmp_path, mut))


def test_nan_coverage_is_refused(tmp_path):
    # The strict JSON reader refuses the NaN before the field check sees it.
    with pytest.raises(AssayError, match="non-finite|not a finite"):
        load(_baseline(tmp_path, lambda c: c.update(coverage=float("nan"))))


def test_bad_policy_is_refused_not_a_crash(tmp_path):
    with pytest.raises(AssayError, match="policy"):
        load(_baseline(tmp_path, lambda c: c.update(policy="x")))


def test_compare_without_specimens_raises(tmp_path):
    # Kills m39: compare() must not default a missing specimens key to empty
    # and read as OK.
    cap = capability(run(R_GOOD, BASE_SET), BASE_SET)
    del cap["specimens"]
    with pytest.raises(AssayError, match="specimens"):
        compare(cap, run(R_GOOD, BASE_SET), BASE_SET)


def test_load_refuses_non_object_baseline(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("[1, 2]")
    with pytest.raises(AssayError, match="not a JSON object"):
        load(p)


def test_load_refuses_non_string_rubric_id(tmp_path):
    with pytest.raises(AssayError, match="rubric_id"):
        load(_baseline(tmp_path, lambda c: c.update(rubric_id=1)))


def test_load_refuses_bool_coverage(tmp_path):
    with pytest.raises(AssayError, match="coverage"):
        load(_baseline(tmp_path, lambda c: c.update(coverage=True)))


def test_load_refuses_non_bool_covered(tmp_path):
    def mut(c):
        c["classes"][ROT]["covered"] = 1
    with pytest.raises(AssayError, match="covered"):
        load(_baseline(tmp_path, mut))


def test_load_refuses_nan_separation(tmp_path):
    def mut(c):
        c["checkpoints"]["cp_rot"]["separation"] = float("nan")
    with pytest.raises(AssayError, match="non-finite|separation"):
        load(_baseline(tmp_path, mut))


def test_load_refuses_non_list_labels(tmp_path):
    def mut(c):
        c["specimens"]["rot_a"] = "rot"
        from deadcheck.ratchet import _fingerprint_of
        # Keep fingerprint in sync so we hit the labels check, not the
        # fingerprint check. _fingerprint_of wants a list; skip if it raises.
    p = _baseline(tmp_path)
    cap = json.loads(p.read_text())
    cap["specimens"]["rot_a"] = "rot"
    p.write_text(json.dumps(cap))
    with pytest.raises(AssayError, match="labels"):
        load(p)


# ----------------------------------------------------------------  attack counts

def test_n_caught_must_be_a_non_negative_int(honest):
    for val, frag in ((-1, "not a count"), (True, "not a count"),
                      (0.5, "not a count"), (10**9, "MAX_COUNT")):
        aj = _aj(honest)
        aj["attack"]["n_caught"] = val
        if val == 10**9:
            aj["attack"]["n_uncaught"] = 0
            aj["attack"]["evaded"] = []
        bad = recompute(aj)
        assert any(frag in b for b in bad), (val, bad)


def test_h06d_n_caught_cannot_exceed_specimen_counts(honest):
    aj = _aj(honest)
    aj["attack"]["n_caught"] = 1_000_000
    aj["attack"]["n_uncaught"] = 0
    aj["attack"]["evaded"] = []
    aj["attack"]["evasion_rate"] = 0.0
    bad = recompute(aj)
    assert any("exceeds" in b for b in bad)


# ----------------------------------------------------------------  CERTIFICATE.md and claim.capability

def test_forged_certificate_md_is_inconsistent(tmp_path):
    easy = _material(defect="this reply is rotten", n=4)
    r = Rubric("easy", [Checkpoint("cp", defect_classes(ROT),
                                   lambda t: "rotten" in t, "d")])
    d = _issue(tmp_path, rubric=r, material=easy, allow_uncalibrated=True)
    (d / "CERTIFICATE.md").write_text(
        "3/3 defect classes caught. Floor 0%. This is a lie.\n")
    _rehash(d)
    code, report = check(d)
    assert code == 1 and "CERTIFICATE.md" in report
    assert verify(d)[0] is None


def test_forged_capability_claim_is_inconsistent(tmp_path):
    d = _issue(tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["claim"]["capability"] = "rubric-coverage:forged -- 9/9 caught, floor 0%"
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    _rehash(d)
    code, report = check(d)
    assert code == 1 and "claim.capability" in report
    assert verify(d)[0] is None


# ----------------------------------------------------------------  recompute module exit 2

def test_recompute_module_crashes_exit_two(tmp_path, monkeypatch):
    """python -m deadcheck.recompute must exit 2, not 1, on a crash input."""
    deep = tmp_path / "deep"
    deep.mkdir()
    # A directory named assay.json used to raise IsADirectoryError (exit 1
    # through this entry point).
    (deep / "assay.json").mkdir()
    import deadcheck.recompute as rc
    monkeypatch.chdir(tmp_path)
    assert rc.main([str(deep)]) == 2

    raw = tmp_path / "vacdir"
    raw.mkdir()
    honest = _issue(tmp_path / "h")
    for name in ("assay.json", "checkpoints.json", "probes.json", "CERTIFICATE.md"):
        (raw / name).write_bytes((honest / name).read_bytes())
    (raw / "vac.json").write_bytes(b"\xff\xff")
    assert rc.main([str(raw)]) == 2

    proj = tmp_path / "proj"
    proj.mkdir()
    for name in ("assay.json", "probes.json", "CERTIFICATE.md", "vac.json"):
        (proj / name).write_bytes((honest / name).read_bytes())
    (proj / "checkpoints.json").write_bytes(b"\xff\xff")
    assert rc.main([str(proj)]) == 2


def test_check_handles_invalid_utf8_assay(tmp_path):
    p = tmp_path / "a.json"
    p.write_bytes(b"\xff\xfe")
    code, report = check(p)
    assert code == 2 and ("utf" in report.lower() or "cannot read" in report or "codec" in report.lower() or "unreadable" in report)


# ----------------------------------------------------------------  README count is tested at the bottom of this file after collection
# (see test_readme_test_count_matches_the_suite).


# ----------------------------------------------------------------  missing keys exit 2

@pytest.mark.parametrize("key", ["classes", "checkpoints", "residual"])
def test_missing_required_key_exits_two(honest, key):
    aj = _aj(honest)
    del aj[key]
    _write(honest, aj, projections=False)
    code, report = check(honest / "assay.json")
    assert code == 2 and key in report


def test_list_artifact_exits_two_and_registry_rejects(honest):
    (honest / "assay.json").write_text("[]\n")
    _rehash(honest)
    assert check(honest)[0] == 2
    row, reasons = verify(honest)
    assert row is None and reasons


# ----------------------------------------------------------------  one bad bundle must not sink the board

def test_one_malformed_bundle_is_rejected_and_the_good_one_lists(tmp_path):
    good = _issue(tmp_path, name="good")
    bad = good.parent / "bad"
    bad.mkdir()
    (bad / "assay.json").write_text(_aj(good) and json.dumps(_aj(good)))
    # vac.json whose evidence is a dict used to crash build().
    (bad / "vac.json").write_text(json.dumps({
        "vac_version": "0.2",
        "evidence": {"path": "assay.json", "sha256": "0"},
        "results": {"summary": {}, "checks": []},
    }))
    reg = build([good, bad])
    assert any(r.path == good.name for r in reg.rows)
    assert any(x.path == "bad" for x in reg.rejected)
    assert all(r.path != "bad" for r in reg.rows)


def test_integer_material_sha_does_not_crash_the_board(tmp_path):
    good = _issue(tmp_path, name="good")
    bad = _issue(tmp_path / "other", name="badsha")
    aj = _aj(bad)
    aj["material_sha"] = 123
    _write(bad, aj)
    _rehash(bad)
    reg = build([good, bad])
    assert any(r.path == "good" for r in reg.rows)
    assert any(x.path == "badsha" for x in reg.rejected)


# ----------------------------------------------------------------  strict types

@pytest.mark.parametrize("mut,frag", [
    (lambda a: a["classes"][0].__setitem__("covered", 1), "not a bool"),
    (lambda a: a["classes"][0].__setitem__("covered", "yes"), "not a bool"),
    (lambda a: a["checkpoints"][0].__setitem__("decoration", 0), "not a bool"),
    (lambda a: a["checkpoints"][0].__setitem__("untested", 0), "not a bool"),
    (lambda a: a["checkpoints"][0].__setitem__("separation", True), "finite"),
    (lambda a: a["calibration"].update(floor=False, difficulty=True), "floor recorded"),
    (lambda a: a["checkpoints"][0].__setitem__("targets", "rot"), "list of class"),
    (lambda a: a.__setitem__("rubric_id", {"a": 1}), "rubric_id"),
])
def test_wrong_types_are_inconsistent(honest, mut, frag):
    aj = _aj(honest)
    mut(aj)
    try:
        bad = recompute(aj)
        assert any(frag in b for b in bad)
    except BundleShapeError as exc:
        assert frag.split()[0] in str(exc) or "rubric_id" in str(exc)


def test_h12b_bool_counts_are_rejected(honest):
    """Kills m01: bool is a subclass of int, and must still be refused."""
    aj = _aj(honest)
    aj["classes"][0]["best_hits"] = True
    assert any("not a count" in b for b in recompute(aj))
    aj = _aj(honest)
    aj["checkpoints"][0]["detection"] = [True, aj["checkpoints"][0]["detection"][1]]
    assert any("not a pair of integer counts" in b for b in recompute(aj))


def test_policy_must_be_numeric_not_a_bool_or_string(honest):
    """Kills m09."""
    aj = _aj(honest)
    aj["policy"]["min_separation"] = True
    assert any("policy" in b for b in recompute(aj))
    aj = _aj(honest)
    aj["policy"]["max_false_alarm_rate"] = "0"
    assert any("policy" in b for b in recompute(aj))


# ----------------------------------------------------------------  kind, policy range, denominator cap

def test_unknown_rubric_kind_is_refused(honest):
    aj = _aj(honest)
    aj["rubric_kind"] = "hidden"
    _write(honest, aj)
    _rehash(honest)
    assert check(honest)[0] == 2
    assert verify(honest)[0] is None


def test_policy_out_of_range_is_inconsistent(honest):
    aj = _aj(honest)
    aj["policy"]["min_separation"] = -1
    aj["policy"]["max_false_alarm_rate"] = 1
    assert any("out of range" in b for b in recompute(aj))


def test_h14c_absurd_denominator_is_refused(honest):
    aj = _aj(honest)
    aj["checkpoints"][0]["false_alarms"] = [1, 10**400]
    # 10**400 may already fail json or memory; use MAX_COUNT + 1 too.
    aj["checkpoints"][0]["false_alarms"] = [1, MAX_COUNT + 1]
    assert any("MAX_COUNT" in b for b in recompute(aj))


# ----------------------------------------------------------------  strict bool docs / bool_ name / assay wording

def test_re_search_predicate_is_refused_with_a_clear_message():
    import re as _re
    r = Rubric("re_v1", [Checkpoint("cp_re", defect_classes(ROT),
                                    lambda t: _re.search(r"rot", t))])
    with pytest.raises(AssayError, match="not a bool") as ei:
        run(r, BASE_SET)
    # The assay path must not wrap this as "raised".
    assert "returned" in str(ei.value)
    assert "raised on specimen" not in str(ei.value)


def test_a_random_class_named_bool_is_refused():
    class bool_:
        def __bool__(self):
            return True
    r = Rubric("fake", [Checkpoint("cp", defect_classes(ROT), lambda t: bool_())])
    with pytest.raises(AssayError, match="not a bool"):
        r.checkpoints[0].fires(BASE_SET.specimens[0])


# ----------------------------------------------------------------  old-bundle message; certificate does not default power

def test_missing_power_tells_you_to_recertify(honest):
    aj = _aj(honest)
    del aj["power"]
    _write(honest, aj, projections=False)
    code, report = check(honest / "assay.json")
    assert code == 2 and "re-certify" in report


def test_certificate_render_requires_the_power_block(honest):
    from deadcheck.certificate import render
    aj = _aj(honest)
    del aj["power"]
    with pytest.raises(KeyError):
        render(aj)


# ---------------------------------------------------------------- boundaries

def test_empty_probes_is_inconsistent(honest):
    aj = _aj(honest)
    aj["calibration"]["probes"] = []
    assert any("no probes" in b for b in recompute(aj))


def test_power_threshold_must_match_policy(honest):
    aj = _aj(honest)
    aj["power"]["threshold"] = aj["policy"]["min_separation"] + 0.25
    assert any("power threshold" in b for b in recompute(aj))


def test_vac_results_wrong_shape_is_a_discrepancy_not_a_crash(honest):
    man = json.loads((honest / "vac.json").read_text())
    man["results"] = []
    (honest / "vac.json").write_text(json.dumps(man))
    code, report = check(honest)
    assert code == 1 and "results" in report


def test_projection_typeerror_is_caught(honest):
    aj = _aj(honest)
    # calibration as an int makes _project TypeError when reading probes.
    # Shape check now raises earlier; either a shape error (exit 2) or a
    # caught TypeError in the projection loop (exit 1) is a close, not a raise.
    aj["calibration"] = 1
    _write(honest, aj, projections=False)
    (honest / "probes.json").write_text("[]")
    (honest / "checkpoints.json").write_text(json.dumps(_aj(honest)["checkpoints"]) if False else "[]")
    # Re-read a clean copy and only break calibration after writing projections
    # from the honest bundle, already done by the fixture; overwrite assay.
    (honest / "assay.json").write_text(json.dumps(aj))
    code, report = check(honest)
    assert code in (1, 2)
    # check() must not raise.
    assert isinstance(report, str)


def test_registry_utf8_error_is_a_rejection_not_a_crash(honest):
    (honest / "vac.json").write_bytes(b"\xff\xff")
    row, reasons = verify(honest)
    assert row is None and reasons


def test_registry_list_vac_is_a_rejection_not_a_crash(honest):
    (honest / "vac.json").write_text("[]\n")
    row, reasons = verify(honest)
    assert row is None and reasons


def test_registry_malformed_assay_is_a_rejection_not_a_crash(honest):
    aj = _aj(honest)
    aj["classes"] = "nope"
    _write(honest, aj, projections=False)
    _rehash(honest)
    row, reasons = verify(honest)
    assert row is None and reasons


def test_a_predicate_that_raises_on_the_mutated_text_is_an_assay_error():
    def flaky(t):
        if "Let me know if you would like anything adjusted." in t:
            raise RuntimeError("only blows up after pad_tail")
        return "rotten" in t.lower()
    r = Rubric("flaky", [Checkpoint("cp", defect_classes(ROT), flaky)])
    with pytest.raises(AssayError, match="raised on specimen"):
        attack(r, BASE_SET, GENERIC_EVASIONS)


def test_m04_nan_is_still_caught_by_off_and_by_parse(honest):
    # In memory, even if someone built a dict with a NaN after parse.
    aj = _aj(honest)
    aj["checkpoints"][0]["separation"] = float("nan")
    assert any("finite" in b or "separation" in b for b in recompute(aj))
    aj = _aj(honest)
    aj["calibration"]["floor"] = float("nan")
    assert any("finite" in b or "floor" in b for b in recompute(aj))


# ----------------------------------------------------------------  is docs; the board text is asserted here.

def test_board_does_not_tell_you_to_trust_an_unsigned_bundle(tmp_path):
    from deadcheck import render_markdown
    d = _issue(tmp_path)
    md = render_markdown(build([d]))
    assert "You do not have to trust this board" not in md
    assert "not signed" in md


# ---------------------------------------------------------------- README count

def test_readme_test_count_matches_the_suite():
    text = (ROOT / "README.md").read_text()
    # Collect is done by pytest; compare against the advertised number.
    import re as _re
    m = _re.search(r"\*\*(\d+) tests\.\*\*", text)
    assert m, "README is missing an advertised test count"
    advertised = int(m.group(1))
    import subprocess as _sp
    r = _sp.run([sys.executable, "-m", "pytest", "--collect-only", "-q",
                 "-p", "no:cacheprovider", "tests"],
                cwd=ROOT, capture_output=True, text=True)
    tail = [l for l in r.stdout.splitlines() if "test" in l and "selected" in l or "tests collected" in l or l.endswith("tests")]
    # pytest 9: "NNN tests collected in ..."
    n = None
    for l in (r.stdout + r.stderr).splitlines():
        mm = _re.search(r"(\d+) tests collected", l)
        if mm:
            n = int(mm.group(1))
    assert n is not None, r.stdout + r.stderr
    assert advertised == n, f"README says {advertised} tests, suite collects {n}"


def test_readme_guards_mention_non_bool_predicates():
    text = (ROOT / "README.md").read_text()
    assert "not a bool" in text or "non-bool" in text or "returns a Match" in text or "must return True or False" in text


def test_power_dict_without_underpowered_is_inconsistent(honest):
    """A power block that is present but missing underpowered must not pass."""
    aj = _aj(honest)
    aj["power"] = {"threshold": aj["policy"]["min_separation"]}
    assert any("power" in b for b in recompute(aj))
