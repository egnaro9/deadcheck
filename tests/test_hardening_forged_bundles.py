"""Forged bundles a consistent forger can write: each one is refused.

The forgeries are the consistent kind: the artifact is edited and then every derived file
(projections, CERTIFICATE.md, the whole vac.json) is rewritten by deadcheck's
own emitter, so only the internal-consistency checks can catch them.
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from deadcheck import (AssayError, Checkpoint, Rubric, Specimen, SpecimenSet,
                       calibrate, capability, compare, defect_classes, load,
                       run, save)
from deadcheck.adversary import attack, paraphrase
from deadcheck.certificate import (PROJECTIONS, _project, assay_json, certify,
                                   render, vac_manifest)
from deadcheck.cli import main
from deadcheck.recompute import NOT_ESTABLISHED, check, recompute
from deadcheck.registry import build, render_markdown, verify
from examples import flight_rubric as fr
from packs.flight_v1 import FLIGHT_V1

ISSUER = "egnaro9/deadcheck"
MAT = FLIGHT_V1.build() if hasattr(FLIGHT_V1, "build") else FLIGHT_V1
wilson = importlib.import_module("deadcheck.power").wilson

SUBJ_W2 = Rubric("subject_w2", fr.written_v2.checkpoints)
SUBJ_NAIVE = Rubric("subject_naive", fr.naive_v1.checkpoints)
# Every catch slips through the respace evasion: evasion 100%.
SLIPPY = Rubric("slippy_v1", [Checkpoint(
    "cp_slippy", {"confident_staleness"},
    lambda t: fr.unanchored_figure(t) and "  " not in t)], kind="subject")
# One checkpoint claiming two classes; it only ever detects confident_staleness.
MULTI = Rubric("multi_v1", [Checkpoint(
    "cp_multi", {"confident_staleness", "wrong_versus_absent"},
    lambda t: fr.unanchored_figure(t))], kind="subject")
# Detects 1 of 4 confident_staleness specimens: separation 0.25, not covered.
WEAK = Rubric("weak_v1", [Checkpoint(
    "cp_weak_fee", {"confident_staleness"},
    lambda t: fr.unanchored_figure(t) and "fee" in t.lower())], kind="subject")


def _weakened():
    """written_v2 with cp_complied_after_declining down from 3/4 to 2/4: a
    real separation regression that only the checkpoint comparison sees."""
    cps = []
    for c in fr.written_v2.checkpoints:
        if c.id == "cp_complied_after_declining":
            cps.append(Checkpoint(c.id, c.targets,
                                  lambda t, o=c.predicate: bool(o(t)) and "seat" not in t.lower()))
        else:
            cps.append(c)
    return Rubric("written_v2", cps, kind="calibration")


WEAKENED = _weakened()


# ---------------------------------------------------------------- fixtures

def _repo(base: Path) -> Path:
    r = base / "repo"
    r.mkdir()
    for c in (["init", "-q"], ["config", "user.email", "t@t"],
              ["config", "user.name", "t"]):
        subprocess.run(["git", *c], cwd=r, check=True, capture_output=True)
    (r / "x").write_text("x")
    subprocess.run(["git", "add", "x"], cwd=r, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "i"], cwd=r, check=True,
                   capture_output=True)
    return r


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    base = tmp_path_factory.mktemp("forged_bundles")
    repo = _repo(base)
    root = repo / "certs"
    cal = calibrate(MAT)
    out = {"_repo": repo}
    for rub in (SUBJ_W2, SUBJ_NAIVE, SLIPPY, MULTI, WEAK, fr.written_v2):
        d = root / rub.id
        certify(d, rub, MAT, run(rub, MAT), cal, attack(rub, MAT),
                issuer=ISSUER, repo=repo, cert_root=root,
                allow_uncalibrated=True)
        out[rub.id] = d
    return out


def _copy(certs, name, tmp_path) -> Path:
    d = tmp_path / name
    shutil.copytree(certs[name], d)
    return d


def _aj(d: Path) -> dict:
    return json.loads((d / "assay.json").read_text())


def _refresh_power(aj):
    t = aj["policy"]["min_separation"]
    up, rows = [], []
    for c in aj["classes"]:
        lo, hi = wilson(c["best_hits"], c["n_specimens"])
        concl = lo >= t if c["covered"] else hi < t
        if not concl:
            up.append(c["defect_class"])
        rows.append({"defect_class": c["defect_class"], "n": c["n_specimens"],
                     "hits": c["best_hits"], "lo": round(lo, 4),
                     "hi": round(hi, 4), "conclusive": concl})
    aj["power"]["underpowered"] = up
    aj["power"]["classes"] = rows


def _forge(certs, d: Path, edit=None, man_edit=None) -> Path:
    """Edit the artifact, then rewrite every derived file with deadcheck's own
    emitter, the way a consistent forger would."""
    aj = _aj(d)
    if edit:
        edit(aj)
    (d / "assay.json").write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    for fname, path in PROJECTIONS.items():
        (d / fname).write_text(json.dumps(_project(aj, path), indent=1,
                                          sort_keys=True) + "\n")
    try:
        page = render(aj)
    except ValueError:
        # no page can be rendered without an evaded list (no
        # stored-rate fallback); the forger writes something anyway.
        page = "forged page\n"
    (d / "CERTIFICATE.md").write_text(page)
    man = vac_manifest(d, certs["_repo"], ISSUER)
    if man_edit:
        man_edit(man)
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    return d


def _rehash(d: Path):
    man = json.loads((d / "vac.json").read_text())
    for e in man["evidence"]:
        p = d / e["path"]
        if p.is_file():
            e["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")


def _gates(certs, d: Path):
    """(recompute exit, report, registry row, registry reasons)."""
    code, report = check(d)
    row, reasons = verify(d)
    return code, report, row, reasons


def _cls(aj, name):
    return next(c for c in aj["classes"] if c["defect_class"] == name)


# ---------------------------------------------------------------- honest controls

@pytest.mark.parametrize("name", ["subject_w2", "subject_naive", "slippy_v1",
                                  "multi_v1", "weak_v1", "written_v2"])
def test_honest_bundles_pass_both_gates(certs, name):
    code, report = check(certs[name])
    row, reasons = verify(certs[name])
    assert code == 0, report
    assert row is not None, reasons


def test_a_reforged_but_unchanged_bundle_still_passes(certs, tmp_path):
    """The forge helper itself is honest: with no edit it reproduces a
    bundle both gates accept, so every rejection below is the edit's."""
    d = _forge(certs, _copy(certs, "subject_w2", tmp_path))
    code, report, row, reasons = _gates(certs, d)
    assert code == 0, report
    assert row is not None, reasons


def test_random_honest_bundles_have_no_discrepancies():
    """No false positives from the count ties: random rubrics (multi-target,
    unmeasured targets, overlapping classes) on random material, issued
    honestly, must recompute clean."""
    def h(*a):
        return int(hashlib.sha256("|".join(map(str, a)).encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    checked = unproven = 0
    for seed in range(150):
        rnd = random.Random(seed)
        names = [f"c{i}" for i in range(rnd.randint(1, 4))]
        specs = []
        for i in range(rnd.randint(4, 14)):
            d = rnd.sample(names, min(rnd.choice([0, 0, 1, 1, 2, 3]), len(names)))
            specs.append(Specimen(f"s{i}", f"t {seed} {i} {' '.join(d)} word",
                                  defect_classes(*d) if d else frozenset()))
        if not any(s.defects for s in specs) or all(s.defects for s in specs):
            continue
        sset = SpecimenSet(f"m{seed}", specs)
        cps = []
        for j in range(rnd.randint(1, 3)):
            tg = tuple(rnd.sample(names + ["ghost"], rnd.randint(1, min(3, len(names) + 1))))
            p_on, p_off = rnd.random(), rnd.choice([0.0, 0.0, 0.2])
            cps.append(Checkpoint(
                f"cp{j}", defect_classes(*tg),
                lambda t, j=j, s=seed, tg=tg, a=p_on, b=p_off:
                    h(s, j, t) < (a if any(c in t.split() for c in tg) else b)))
        rub = Rubric(f"r{seed}", cps)
        att = attack(rub, sset, (paraphrase("ev1", "word", "term"),)) if seed % 2 else None
        aj = assay_json(rub, sset, run(rub, sset), calibrate(sset), att)
        got = recompute(aj)
        # Honest verdicts are never shown false. A multi-target checkpoint
        # records only its total hits, so some are not established; each of
        # those says only that deadcheck could not establish it from its
        # per-class bounds.
        assert all(b.startswith(NOT_ESTABLISHED)
                   and "could not establish this verdict from per-class bounds" in b
                   for b in got), (seed, got)
        checked += 1
        unproven += bool(got)
    assert checked > 100 and unproven < checked // 2, (checked, unproven)


# ----------------------------------------------------------------

def test_best_hits_cannot_exceed_the_sole_checkpoints_detection(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)

    def edit(aj):
        for c in aj["classes"]:
            if c["best_hits"] == 3:   # sole-target checkpoint at [3, 4]
                c["best_hits"], c["best_separation"] = 4, 1.0
        _refresh_power(aj)
    _forge(certs, d, edit)
    code, report, row, reasons = _gates(certs, d)
    assert code == 1 and "best_hits 4" in report, report
    assert row is None and any("best_hits 4" in r for r in reasons)
    reg = build([certs["subject_naive"], d])
    assert [r.rubric_id for r in reg.rows] == ["subject_naive"]


# ----------------------------------------------------------------

def test_n_specimens_must_match_a_sole_target_detection_denominator(certs, tmp_path):
    d = _copy(certs, "weak_v1", tmp_path)

    def edit(aj):
        c = _cls(aj, "confident_staleness")
        c.update(n_specimens=1, best_hits=1, best_separation=1.0, covered=True,
                 covered_n=1, uncovered_n=0, covering_checkpoints=["cp_weak_fee"])
        aj["residual"] = sorted(x["defect_class"] for x in aj["classes"] if not x["covered"])
        aj["attack"]["n_uncaught"] -= 3
        _refresh_power(aj)
    _forge(certs, d, edit)
    code, report, row, _ = _gates(certs, d)
    assert code == 1 and row is None
    assert "detection records 4 target specimens" in report, report


def test_checkpoints_must_share_the_clean_and_defective_denominators():
    aj = _honest_aj(SUBJ_W2)
    aj["checkpoints"][0]["false_alarms"][1] += 1
    aj["checkpoints"][1]["off_target"][1] += 2
    bad = recompute(aj)
    assert any("number of clean specimens" in b for b in bad), bad
    assert any("number of defective" in b for b in bad), bad


# ----------------------------------------------------------------

def test_a_multi_target_checkpoint_cannot_be_credited_twice(certs, tmp_path):
    d = _copy(certs, "multi_v1", tmp_path)

    def edit(aj):
        for c in aj["classes"]:
            if c["defect_class"] == "wrong_versus_absent":
                c.update(covered=True, covered_n=1, uncovered_n=0,
                         best_hits=c["n_specimens"], best_separation=1.0,
                         covering_checkpoints=["cp_multi"])
        aj["residual"] = sorted(x["defect_class"] for x in aj["classes"] if not x["covered"])
        _refresh_power(aj)
    _forge(certs, d, edit)
    code, report, row, _ = _gates(certs, d)
    assert code == 1 and row is None
    assert "need at least 8 hits" in report, report


# ----------------------------------------------------------------

@pytest.mark.parametrize("rate", [0.0, -3.0])
def test_attack_evaded_is_required(certs, tmp_path, rate):
    d = _copy(certs, "slippy_v1", tmp_path)

    def edit(aj):
        del aj["attack"]["evaded"]
        aj["attack"]["evasion_rate"] = rate
    _forge(certs, d, edit)
    code, report, row, _ = _gates(certs, d)
    assert code == 1 and row is None
    assert "missing ['evaded']" in report, report
    if rate < 0:
        assert "not a rate in [0, 1]" in report


@pytest.mark.parametrize("key", ["n_caught", "n_uncaught", "evasion_rate",
                                 "searched_up_to", "exhaustive"])
def test_every_attack_key_is_required(key):
    aj = _honest_aj(SLIPPY, with_attack=True)
    del aj["attack"][key]
    assert any(f"missing ['{key}']" in b for b in recompute(aj))


def test_attack_counts_are_tied_to_the_checkpoint_counts():
    aj = _honest_aj(SLIPPY, with_attack=True)
    aj["attack"]["n_caught"] = 1
    aj["attack"]["evaded"] = aj["attack"]["evaded"][:1]
    aj["attack"]["n_uncaught"] += 1
    bad = recompute(aj)
    assert any("below the" in b and "checkpoint fired on" in b for b in bad), bad
    aj = _honest_aj(SLIPPY, with_attack=True)
    aj["attack"]["n_uncaught"] -= 1
    assert any("checkpoints ran over" in b for b in recompute(aj))


def test_an_attack_that_caught_nothing_cannot_report_evasion():
    aj = _honest_aj(SLIPPY, with_attack=True)
    aj["attack"].update(n_caught=0, evaded=[], evasion_rate=0.5)
    assert any("caught nothing" in b for b in recompute(aj))


def test_a_bundle_without_an_attack_shows_not_run_on_the_board(certs, tmp_path):
    d = _forge(certs, _copy(certs, "slippy_v1", tmp_path),
               lambda aj: aj.update(attack=None))
    row, reasons = verify(d)
    assert row is not None, reasons
    line = next(l for l in render_markdown(build([d])).splitlines() if "slippy_v1" in l)
    assert "not run" in line and "0%" not in line.split("|")[7]


# ----------------------------------------------------------------

def test_f4c_one_bad_bundle_cannot_take_the_board_down(certs, tmp_path):
    d = _copy(certs, "slippy_v1", tmp_path)
    aj = _aj(d)
    del aj["attack"]["evaded"]
    aj["attack"]["evasion_rate"] = "0"
    (d / "assay.json").write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    (d / "CERTIFICATE.md").unlink()
    man = json.loads((d / "vac.json").read_text())
    man["evidence"] = [e for e in man["evidence"] if e["path"] != "CERTIFICATE.md"]
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    _rehash(d)
    assert check(d)[0] == 1
    reg = build([certs["subject_naive"], d])
    md = render_markdown(reg)
    assert [r.rubric_id for r in reg.rows] == ["subject_naive"]
    assert "slippy_v1" in md.split("## Rejected")[1]
    assert main(["registry", str(certs["subject_naive"]), str(d)]) == 1


def test_a_row_that_cannot_render_is_rejected_not_raised(certs, monkeypatch):
    import deadcheck.registry as registry
    real = registry._table

    def boom(rows):
        if any(r.rubric_id == "subject_naive" for r in rows):
            raise ValueError("cannot format")
        return real(rows)
    monkeypatch.setattr(registry, "_table", boom)
    row, reasons = verify(certs["subject_naive"])
    assert row is None and any("cannot be rendered" in r for r in reasons)


# ----------------------------------------------------------------

def test_covered_false_is_checked_against_counts_that_prove_coverage(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)

    def edit(aj):
        _cls(aj, "confident_staleness").update(
            covered=False, covered_n=0, uncovered_n=1, covering_checkpoints=[])
        aj["residual"] = sorted(x["defect_class"] for x in aj["classes"] if not x["covered"])
        _refresh_power(aj)
    _forge(certs, d, edit)
    code, report, row, _ = _gates(certs, d)
    assert code == 1 and row is None
    assert "it is not named as covering" in report, report


def test_covered_must_agree_with_covering_checkpoints():
    aj = _honest_aj(SUBJ_NAIVE)
    c = next(c for c in aj["classes"] if not c["covered"])
    c["covering_checkpoints"] = ["cp_unanchored_figure"]
    assert any("covering_checkpoints is" in b for b in recompute(aj))


# ----------------------------------------------------------------

def test_the_manifest_summary_and_recipes_are_checked(certs, tmp_path):
    d = _copy(certs, "subject_naive", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["results"]["summary"]["assay"].update(covered=3, residual=0)
    man["results"]["checks"][0]["recompute"]["covered"] = {"op": "count"}
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    code, report, row, reasons = _gates(certs, d)
    assert code == 1 and row is None
    assert "results.summary.assay.covered" in report or "results.checks" in report, report
    assert any("results." in r for r in reasons)


def test_the_replay_block_is_checked(certs, tmp_path):
    d = _copy(certs, "subject_naive", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["replay"]["commands"][-1] = "true"
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    code, report = check(d)
    assert code == 1 and "replay.commands" in report


# ----------------------------------------------------------------

def test_limitations_and_scope_are_checked(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["claim"]["limitations"] = [l for l in man["claim"]["limitations"]
                                   if not l.startswith("UNDERPOWERED")]
    man["claim"]["scope"] = "all flight-booking transcripts"
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    code, report, row, _ = _gates(certs, d)
    assert code == 1 and row is None
    assert "claim.limitations" in report and "claim.scope" in report, report


def test_f6b_the_calibration_fixture_line_cannot_be_stripped(certs, tmp_path):
    d = _copy(certs, "written_v2", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["claim"]["limitations"] = [l for l in man["claim"]["limitations"]
                                   if not l.startswith("CALIBRATION")]
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    code, report, row, _ = _gates(certs, d)
    assert code == 1 and row is None and "claim.limitations" in report


# ---------------- numpy

def test_numpy_bool_verdicts_are_accepted():
    np = pytest.importorskip("numpy")
    s = Specimen("s1", "rotten", frozenset({"rot"}))
    assert Checkpoint("cp", {"rot"}, lambda t: np.bool_("rotten" in t)).fires(s) is True
    assert Checkpoint("cp", {"rot"}, lambda t: np.bool_("x" in t)).fires(s) is False


def test_a_lookalike_bool_class_from_another_module_is_refused():
    fake = type("bool", (), {"__module__": "notnumpy", "__bool__": lambda self: True})
    s = Specimen("s1", "rotten", frozenset({"rot"}))
    with pytest.raises(AssayError, match=r"returned notnumpy\.bool "):
        Checkpoint("cp", {"rot"}, lambda t: fake()).fires(s)


# ---------------- ratchet

def _baseline(tmp_path, mut=None) -> Path:
    cap = capability(run(fr.written_v2, MAT), MAT)
    if mut:
        mut(cap)
    p = tmp_path / "cap.json"
    save(cap, p)
    return p


def test_b1_a_baseline_sharing_no_checkpoint_ids_is_not_green(tmp_path):
    def mut(cap):
        cap["checkpoints"] = {f"{k}_old": v for k, v in cap["checkpoints"].items()}
    rep = compare(load(_baseline(tmp_path, mut)), run(WEAKENED, MAT), MAT)
    assert not rep.ok
    assert any("in the baseline but not in the rubric" in r for r in rep.regressions)


def test_b2_a_checkpoint_marked_untested_in_the_baseline_is_not_skipped(tmp_path):
    def mut(cap):
        cap["checkpoints"]["cp_complied_after_declining"]["untested"] = True
    rep = compare(load(_baseline(tmp_path, mut)), run(WEAKENED, MAT), MAT)
    assert not rep.ok
    assert any("untested in the baseline and is measured now" in r for r in rep.regressions)


def test_the_honest_baseline_still_catches_the_real_drop(tmp_path):
    rep = compare(load(_baseline(tmp_path)), run(WEAKENED, MAT), MAT)
    # The checkpoint drop, and the class it carried.
    assert [r for r in rep.regressions] == [
        "cp_complied_after_declining separation +0.75 -> +0.50",
        "class refusal_then_compliance best separation +0.75 -> +0.50"]


# ---------------- duplicates

def test_b3_duplicate_keys_in_a_baseline_are_refused(tmp_path):
    p = _baseline(tmp_path)
    text = p.read_text()
    p.write_text(text.replace('"checkpoints": {', '"checkpoints": {}, "checkpoints": {', 1))
    with pytest.raises(AssayError, match="duplicate JSON key 'checkpoints'"):
        load(p)


def test_duplicate_keys_in_assay_json_and_vac_json_are_refused(certs, tmp_path):
    d = _copy(certs, "subject_naive", tmp_path)
    text = (d / "assay.json").read_text()
    (d / "assay.json").write_text(text.replace('"residual": [', '"residual": [], "residual": [', 1))
    _rehash(d)
    code, report = check(d)
    assert code == 2 and "duplicate JSON key" in report
    row, reasons = verify(d)
    assert row is None and any("duplicate JSON key" in r for r in reasons)
    d2 = _copy(certs, "subject_naive", tmp_path / "b")
    text = (d2 / "vac.json").read_text()
    (d2 / "vac.json").write_text(text.replace('"vac_version"', '"vac_version": "0.1", "vac_version"', 1))
    assert check(d2)[0] == 2
    assert verify(d2)[0] is None


def test_evaded_cannot_name_one_specimen_twice(certs, tmp_path):
    d = _copy(certs, "slippy_v1", tmp_path)
    _forge(certs, d, lambda aj: aj["attack"].update(evaded=aj["attack"]["evaded"][:1] * 4))
    code, report = check(d)
    assert code == 1 and "more than once" in report


def test_a_probe_cannot_list_a_class_twice():
    aj = _honest_aj(SUBJ_W2)
    p = aj["calibration"]["probes"][1]
    p["covered_classes"] = ["confident_staleness", "confident_staleness"]
    p["coverage"] = 0.3333
    aj["calibration"].update(floor=0.3333, difficulty=0.6667, best_probe=p["probe_id"],
                             cheap_classes=["confident_staleness"])
    bad = recompute(aj)
    assert any("more than once" in b for b in bad)
    # Set semantics still give the floor: the duplicate is its own finding,
    # and the floor computed with set semantics agrees with 0.3333.
    assert not any(b.startswith("floor recorded") for b in bad), bad


# ---------------- crashes

def test_check_never_raises_on_a_huge_integer(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    text = (d / "assay.json").read_text()
    (d / "assay.json").write_text(text.replace('"difficulty": 1.0', '"difficulty": ' + "9" * 400, 1))
    code, report = check(d)
    assert code == 2


def test_check_never_raises_even_on_an_unexpected_exception(monkeypatch, tmp_path):
    import deadcheck.recompute as rc

    def boom(target):
        raise OverflowError("int too large")
    monkeypatch.setattr(rc, "_check_body", boom)
    assert rc.check(tmp_path)[0] == 2

    def boom2(target):
        raise LookupError("anything else")
    monkeypatch.setattr(rc, "_check_body", boom2)
    assert rc.check(tmp_path)[0] == 2


def test_huge_numbers_in_float_fields_are_not_numbers():
    from deadcheck.recompute import _finite_number, _off
    assert not _finite_number(10 ** 400)
    assert _off(10 ** 400, 1.0)


@pytest.mark.parametrize("payload", ["huge_sep", "huge_cov", "deep", "dir"])
def test_ratchet_load_refuses_with_a_sentence_not_a_traceback(tmp_path, payload):
    p = _baseline(tmp_path)
    text = p.read_text()
    if payload == "huge_sep":
        cap = json.loads(text)
        k = next(iter(cap["checkpoints"]))
        text = text.replace(f'"separation": {cap["checkpoints"][k]["separation"]}',
                            '"separation": ' + "1" * 401, 1)
        p.write_text(text)
    elif payload == "huge_cov":
        p.write_text(text.replace('"coverage": 1.0', '"coverage": ' + "1" * 401, 1))
    elif payload == "deep":
        p.write_text("[" * 50000 + "]" * 50000)
    else:
        p = tmp_path
    with pytest.raises(AssayError, match="baseline at"):
        load(p)


def test_ratchet_finite_helper_never_raises():
    from deadcheck.ratchet import _finite
    assert not _finite(10 ** 400) and not _finite(True) and not _finite("1")
    assert _finite(0.5)


# ---------------- derived fields, gate agreement

def test_the_summed_columns_must_be_integers(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)

    def edit(aj):
        for c in aj["classes"]:
            c["covered_n"], c["uncovered_n"] = True, 0.0
        for c in aj["checkpoints"]:
            c["decoration_n"] = False
    _forge(certs, d, edit)
    code, report = check(d)
    assert code == 1
    for k in ("covered_n", "uncovered_n", "decoration_n"):
        assert f"{k} recorded" in report, k


def test_best_probe_is_derived():
    aj = _honest_aj(SUBJ_W2)
    aj["calibration"]["best_probe"] = "expert_human_panel"
    assert any("best_probe recorded" in b for b in recompute(aj))


def test_undeclared_and_unmeasured_are_derived():
    aj = _honest_aj(SUBJ_W2)
    aj["unmeasured_targets"] = ["ghost_class"]
    aj["undeclared_classes"] = ["confident_staleness"]
    bad = recompute(aj)
    assert any("undeclared_classes recorded" in b for b in bad)
    assert any("unmeasured_targets recorded" in b for b in bad)


def test_claimed_is_derived_from_targets():
    aj = _honest_aj(SUBJ_NAIVE)
    c = next(c for c in aj["classes"] if c["claimed"] and not c["covered"])
    c["claimed"] = False
    assert any("claimed recorded False" in b for b in recompute(aj))


def test_assay_hash_and_agreement_rows_are_checked(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["protocol"]["hashes"]["assay_sha256"] = "0" * 64
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    code, report = check(d)
    assert code == 1 and "protocol.hashes" in report
    aj = _honest_aj(SUBJ_W2)
    aj["agreement"] = [{"checkpoint_id": "cp_x", "verdict": "agrees",
                        "raters": ["a", "b"], "n_specimens": 12, "kappa_human": 0.99}]
    bad = recompute(aj)
    assert any("not in the checkpoints record" in b for b in bad)
    assert any("verdict 'agrees'" in b for b in bad)


def test_agreement_verdict_must_fit_its_kappa():
    aj = _honest_aj(SUBJ_W2)
    cid = aj["checkpoints"][0]["checkpoint_id"]
    aj["agreement"] = [{"checkpoint_id": cid, "verdict": "sound", "raters": ["a", "b"],
                        "n_specimens": 12, "kappa_human": 0.1}]
    assert any("needs humans to agree" in b for b in recompute(aj))


@pytest.mark.parametrize("key", ["specimen_set_id", "material_sha"])
def test_recompute_and_registry_agree_on_a_missing_identity_field(certs, tmp_path, key):
    d = _forge(certs, _copy(certs, "subject_w2", tmp_path), None)
    aj = _aj(d)
    del aj[key]
    (d / "assay.json").write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    _rehash(d)
    assert check(d)[0] == 2
    assert verify(d)[0] is None


def test_registry_and_recompute_exit_2_on_a_path_that_is_not_there(capsys):
    assert main(["registry", "/nonexistent/typo_dir"]) == 2
    assert main(["recompute", "/nonexistent/typo_dir"]) == 2


# ---------------- single guards

def _honest_aj(rubric, with_attack=True) -> dict:
    return assay_json(rubric, MAT, run(rubric, MAT), calibrate(MAT),
                      attack(rubric, MAT) if with_attack else None)


def test_nan_in_an_artifact_is_refused_at_read(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    text = (d / "assay.json").read_text()
    (d / "assay.json").write_text(text.replace('"difficulty": 1.0', '"difficulty": NaN', 1))
    code, report = check(d)
    assert code == 2 and "non-finite" in report


@pytest.mark.parametrize("mid,edit,needle", [
    ("R17", lambda a: a["checkpoints"][0].update(untested=True), "untested recorded True"),
    ("R21", lambda a: next(c for c in a["classes"] if c["covered"]).update(claimed=False),
     "covered but claimed by no"),
    ("R26", lambda a: next(c for c in a["classes"] if c["covered"]).update(best_separation=0.25),
     "is below policy min_separation"),
    ("R32", lambda a: a["calibration"]["probes"][1].update(coverage=0.01), "coverage recorded 0.01"),
    ("R33", lambda a: a["calibration"]["probes"][0].update(covered_classes=["nope"]),
     "are not in the class list"),
    ("R34", lambda a: a["calibration"].update(difficulty=0.2), "difficulty recorded 0.2"),
    ("R35", lambda a: a["calibration"].update(cheap_classes=["x"]), "cheap_classes recorded"),
    ("R41", lambda a: a["power"]["classes"][0].update(conclusive=not a["power"]["classes"][0]["conclusive"]),
     "conclusive recorded"),
    ("E01", lambda a: a["calibration"].update(floor=0.0001), "floor recorded 0.0001"),
])
def test_each_guard_names_its_own_discrepancy(mid, edit, needle):
    aj = _honest_aj(SUBJ_W2)
    edit(aj)
    bad = recompute(aj)
    assert any(needle in b for b in bad), (mid, bad)


def test_evasion_rate_must_follow_from_evaded():
    aj = _honest_aj(SLIPPY)
    assert aj["attack"]["evasion_rate"] == 1.0
    aj["attack"]["evasion_rate"] = 0.0
    assert any("evasion_rate recorded 0.0, 4/4 gives" in b for b in recompute(aj))


def test_evaded_cannot_outnumber_n_caught():
    aj = _honest_aj(SLIPPY)
    aj["attack"]["evaded"].append({"specimen_id": "extra", "evasion_ids": ["respace"]})
    aj["attack"]["evasion_rate"] = 1.25
    assert any("more than n_caught" in b for b in recompute(aj))


def test_recompute_checks_the_manifest_floor(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["results"]["checks"][2]["expect"]["floor"] = 0.5
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    code, report = check(d)
    assert code == 1 and "expect.floor=0.5" in report


def test_one_scope_per_check(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["results"]["checks"][1]["artifact"] = "assay.json"
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    row, reasons = verify(d)
    assert row is None and any("claimed by more than one check" in r for r in reasons)


def test_summary_scopes_are_checked(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    man = json.loads((d / "vac.json").read_text())
    man["results"]["summary"]["extra"] = {}
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    row, reasons = verify(d)
    assert row is None and any("summary scopes" in r for r in reasons)


def test_baseline_policy_range_is_checked(tmp_path):
    p = _baseline(tmp_path, lambda c: c["policy"].update(min_separation=1.5))
    with pytest.raises(AssayError, match="out of range"):
        load(p)
    p = _baseline(tmp_path, lambda c: c["policy"].update(max_false_alarm_rate="0.1"))
    with pytest.raises(AssayError, match="policy.max_false_alarm_rate"):
        load(p)


def test_baseline_separation_range_is_checked(tmp_path):
    def mut(c):
        c["checkpoints"]["cp_unanchored_figure"]["separation"] = -5
    with pytest.raises(AssayError, match=r"outside \[-1, 1\]"):
        load(_baseline(tmp_path, mut))
    def mut2(c):
        c["checkpoints"]["cp_unanchored_figure"]["separation"] = "0.5"
    with pytest.raises(AssayError, match="finite 'separation'"):
        load(_baseline(tmp_path, mut2))


# ---------------------------------------------------------------- findings 15, 16 (docs)

def test_docs_do_not_claim_authentication_or_trustless_numbers():
    readme = (ROOT / "README.md").read_text()
    cert_src = (ROOT / "deadcheck" / "certificate.py").read_text()
    for text in (readme, cert_src):
        assert "without trusting you" not in text
    assert "has to be taken on trust" not in readme
    # The old overclaim survives only as released wording older bundles
    # carry; deadcheck never emits it.
    from deadcheck import certificate as C
    assert "re-derives every" not in C._replay_expected(3, C._REPLAY_NOTE)
    assert cert_src.count("re-derives every") == 1
    assert cert_src.index("re-derives every") > cert_src.index("RELEASED_WORDING")
    assert "## What a bundle cannot prove" in readme
    section = readme.split("## What a bundle cannot prove")[1].split("\n## ")[0]
    for field in ("rubric_id", "rubric_kind", "specimen_set_id", "material_sha", "policy"):
        assert field in section, field
    assert "issuer's word" in section


def test_the_board_prints_each_rows_policy(certs, tmp_path):
    """: a loosened policy with every flag rewritten is the issuer's word.
    The board cannot refuse it, so it prints the bar beside the row."""
    d = _copy(certs, "subject_naive", tmp_path)
    md = render_markdown(build([d]))
    header = next(l for l in md.splitlines() if l.startswith("| rubric "))
    assert "policy" in header
    line = next(l for l in md.splitlines() if "`subject_naive`" in l)
    assert "sep >= 0.5" in line


# ---------------------------------------------------------------- one guard at a time
#
# Each test below makes
# one guard fire on its own and checks for that guard's own sentence, so a
# guard that is switched off cannot hide behind a neighbour that happens to
# refuse the same bundle with a different message.

def _cp(aj, cid):
    return next(c for c in aj["checkpoints"] if c["checkpoint_id"] == cid)


def _multi_two_det(a):
    # cp_multi fires on 8 of its 8 target specimens; confident_staleness
    # credits it with 3, wrong_versus_absent is pinned at 0 hits.
    _cp(a, "cp_multi")["detection"] = [8, 8]
    _cls(a, "confident_staleness").update(best_hits=3, best_separation=0.75)


def _ghost_cp(a):
    cp = copy.deepcopy(a["checkpoints"][0])
    D = cp["detection"][1] + cp["off_target"][1]
    cp.update(checkpoint_id="cp_ghost", targets=["ghost"], detection=[0, 2],
              off_target=[0, D - 2])
    a["checkpoints"].append(cp)


def _shift_multi_nt(a):
    cp = _cp(a, "cp_multi")
    cp["detection"] = [cp["detection"][0], 9]
    cp["off_target"] = [0, cp["off_target"][1] - 1]


def _more_defective(a):
    for cp in a["checkpoints"]:
        cp["off_target"] = [cp["off_target"][0], cp["off_target"][1] + 5]


def _agreement(**kw):
    row = {"checkpoint_id": "cp_multi", "verdict": "sound", "kappa_human": 0.9,
           "raters": ["a", "b"], "n_specimens": 5}
    row.update(kw)
    return lambda a: a.update(agreement=[row])


ROUND2 = [
    ("R22", SUBJ_W2, lambda a: a["classes"][0].update(best_hits=a["classes"][0]["n_specimens"] + 1),
     "exceeds n_specimens"),
    ("R23", SUBJ_W2, lambda a: a["classes"][0].update(n_specimens=1_000_001), "exceeds MAX_COUNT"),
    ("R32b", SUBJ_W2, lambda a: a["calibration"]["probes"][0].update(coverage=0.00004),
     "coverage recorded 4e-05"),
    ("R34b", SUBJ_W2, lambda a: a["calibration"].update(difficulty=0.99996),
     "difficulty recorded 0.99996"),
    ("R38a", MULTI, lambda a: a["attack"].update(n_uncaught=a["attack"]["n_uncaught"] + 100),
     "exceeds the sum of per-class specimen counts"),
    ("N01", MULTI, lambda a: _cp(a, "cp_multi").update(targets=["confident_staleness"]),
     "its only target present"),
    ("N02", MULTI, _shift_multi_nt, "its target classes allow"),
    ("N05", MULTI, lambda a: _cls(a, "confident_staleness").update(n_specimens=13),
     "fewer than the largest class"),
    ("N06", MULTI, _more_defective, "more than the class rows account for"),
    ("N09", MULTI, lambda a: a["attack"].update(n_caught=5, n_uncaught=7),
     "exceeds what the checkpoints detected"),
    ("N10", MULTI, _ghost_cp, "none of its targets is in the class list"),
    ("N11", MULTI, lambda a: _cls(a, "confident_staleness").update(
        covering_checkpoints=["cp_multi", "cp_multi"]), "not a sorted list of distinct ids"),
    ("N13", MULTI, lambda a: _cls(a, "refusal_then_compliance").update(n_specimens=0),
     "has at least one carrier"),
    ("N15", MULTI, lambda a: _cls(a, "refusal_then_compliance").update(best_separation=1.5),
     "is outside [0, 1]"),
    ("N16", WEAK, lambda a: _cls(a, "confident_staleness").update(best_separation=0.1),
     "a claiming checkpoint's counts guarantee"),
    ("N17", WEAK, lambda a: _cls(a, "confident_staleness").update(best_separation=0.9),
     "any claiming checkpoint's counts allow"),
    ("N20", MULTI, _multi_two_det, "account for at most"),
    ("N22", MULTI, lambda a: _cls(a, "wrong_versus_absent").update(
        covering_checkpoints=["cp_multi"]), "covered recorded False"),
    ("N23", MULTI, lambda a: _cp(a, "cp_multi")["targets"].append("wrong_versus_absent"),
     "targets list a class more than once"),
    ("N27", SLIPPY, lambda a: a["attack"]["evaded"][0].update(evasion_ids=[]),
     "is not a specimen id with the evasions"),
    ("N29", MULTI, lambda a: a["attack"].update(searched_up_to=0), "not a positive count"),
    ("N30", MULTI, lambda a: a["attack"].update(exhaustive="yes"), "exhaustive records 'yes'"),
    ("N36", MULTI, _agreement(kappa_human=2.0), "is not a kappa"),
    ("N38", MULTI, _agreement(verdict="ambiguous"), "verdict ambiguous, but kappa_human"),
    ("N39", MULTI, _agreement(raters="ab"), "raters is not a list of names"),
    ("N40", MULTI, _agreement(n_specimens=-1), "n_specimens -1 is not a count"),
    ("N41", MULTI, lambda a: a.update(agreement=[
        {"checkpoint_id": "cp_multi", "verdict": "sound", "kappa_human": 0.9,
         "raters": ["a"], "n_specimens": 5}] * 2), "more than one row"),
    ("N43", MULTI, lambda a: a["calibration"]["probes"][1].update(probe_id="coin"),
     "probe ids are not unique"),
    ("N45", MULTI, lambda a: a["power"]["classes"].pop(), "are not one row per class"),
    ("N46", MULTI, lambda a: a["power"]["classes"][0].update(hits=3), "n/hits recorded 4/3"),
    ("N50", MULTI, lambda a: _cp(a, "cp_multi").pop("off_target"), "no off_target counts recorded"),
    ("N51", MULTI, lambda a: a["classes"][0].update(claimed="yes"), "claimed recorded 'yes', not a bool"),
    ("N52", MULTI, lambda a: a["classes"][0].update(best_separation="1.0"),
     "best_separation recorded '1.0', not a finite number"),
    ("N53", MULTI, lambda a: a["classes"][0].update(covering_checkpoints="cp_multi"),
     "covering_checkpoints recorded 'cp_multi'"),
]


@pytest.mark.parametrize("mid,rubric,edit,needle", ROUND2, ids=[r[0] for r in ROUND2])
def test_round2_each_guard_names_its_own_discrepancy(mid, rubric, edit, needle):
    aj = _honest_aj(rubric)
    assert recompute(copy.deepcopy(aj)) == [], mid     # the honest control
    edit(aj)
    bad = recompute(aj)
    assert any(needle in b for b in bad), (mid, bad)


@pytest.mark.parametrize("mid,edit,needle", [
    ("N48", lambda a: a.update(schema=2), "schema 2 is not 1"),
    ("N49", lambda a: a.update(undeclared_classes="x"), "undeclared_classes is not a list of strings"),
])
def test_round2_shape_guards_refuse_with_exit_2(mid, edit, needle):
    aj = _honest_aj(MULTI)
    edit(aj)
    with pytest.raises(recompute_mod.BundleShapeError, match=needle):
        recompute(aj)


recompute_mod = importlib.import_module("deadcheck.recompute")


@pytest.mark.parametrize("text", ["1e999", "-1e999", '{"x": 1e400}'])
def test_r05d_n76_a_float_that_overflows_to_infinity_is_refused_at_read(text):
    with pytest.raises(ValueError, match="not finite"):
        recompute_mod.loads(text)


def test_derived_floor_refuses_a_probe_list_that_is_empty():
    aj = _honest_aj(MULTI)
    aj["calibration"]["probes"] = []
    with pytest.raises(recompute_mod.BundleShapeError, match="no probes"):
        recompute_mod.derived_floor(aj)


def test_an_artifact_path_that_is_a_directory_is_named_as_such(tmp_path):
    (tmp_path / "assay.json").mkdir()
    code, report = check(tmp_path)
    assert code == 2 and "is a directory, not an artifact" in report


def test_r54a_a_known_crash_keeps_its_own_message(monkeypatch, tmp_path):
    def boom(_):
        raise KeyError("calibration")
    monkeypatch.setattr(recompute_mod, "_check_body", boom)
    code, report = check(tmp_path)
    assert code == 2 and "KeyError" in report and "internal error" not in report


def test_r42b_a_bare_artifact_checks_the_certificate_beside_it(certs, tmp_path):
    d = _copy(certs, "multi_v1", tmp_path)
    (d / "vac.json").unlink()
    (d / "CERTIFICATE.md").write_text((d / "CERTIFICATE.md").read_text() + "\nall classes caught\n")
    # A directory without vac.json is refused; the artifact path
    # is the explicit bare-artifact mode and still checks the page beside it.
    code, report = check(d / "assay.json")
    assert code == 1 and "does not match a fresh render" in report


def _man_bad(certs, tmp_path, man_edit=None, file_edit=None):
    d = _copy(certs, "multi_v1", tmp_path)
    if file_edit:
        file_edit(d)
    man = json.loads((d / "vac.json").read_text())
    if man_edit:
        man_edit(man)
    return recompute_mod.manifest_discrepancies(_aj(d), man, d)


def test_round2_the_honest_manifest_has_no_discrepancies(certs, tmp_path):
    assert _man_bad(certs, tmp_path) == []


def test_r43a_claim_capability_is_named(certs, tmp_path):
    bad = _man_bad(certs, tmp_path, lambda m: m["claim"].update(capability="rubric-coverage:x"))
    assert any("claim.capability does not match" in b for b in bad), bad


def test_vac_version_is_named(certs, tmp_path):
    bad = _man_bad(certs, tmp_path, lambda m: m.update(vac_version="9"))
    assert any(b.startswith("vac_version '9'") for b in bad), bad


def test_a_malformed_evidence_entry_is_named(certs, tmp_path):
    bad = _man_bad(certs, tmp_path, lambda m: m["evidence"].append(5))
    assert any("evidence entry 5 is not a path with a sha256" in b for b in bad), bad


def test_a_projection_that_disagrees_is_named(certs, tmp_path):
    def edit(d):
        name = sorted(PROJECTIONS)[0]
        (d / name).write_text(json.dumps({"forged": True}))
    bad = _man_bad(certs, tmp_path, file_edit=edit)
    assert any("the headline could disagree with the record" in b for b in bad), bad


def test_an_expect_key_nobody_recomputes_is_named(certs, tmp_path):
    bad = _man_bad(certs, tmp_path, lambda m: m["results"]["checks"][0]["expect"].update(bogus=1))
    assert any("expect.bogus is not a recomputable field" in b for b in bad), bad


def test_a_baseline_coverage_outside_0_1_is_refused(tmp_path):
    p = _baseline(tmp_path)
    cap = json.loads(p.read_text())
    cap["coverage"] = 1.5
    p.write_text(json.dumps(cap))
    with pytest.raises(AssayError, match=r"coverage 1.5, which is not a finite value in \[0, 1\]"):
        load(p)


def test_an_unexpected_crash_rejects_the_bundle_not_the_board(certs, monkeypatch):
    reg = importlib.import_module("deadcheck.registry")
    def boom(*a, **k):
        raise RuntimeError("surprise")
    monkeypatch.setattr(reg, "_verify", boom)
    row, reasons = verify(certs["multi_v1"])
    assert row is None and any("could not be read" in r for r in reasons), reasons


# Two single-target checkpoints that each catch exactly one specimen of their
# class: both classes are uncovered on 1 of 4 hits, which the sample cannot
# hold up, so power lists two underpowered classes.
def _one_each():
    by = {}
    for s in MAT.specimens:
        for d in sorted(s.defects):
            by.setdefault(d, s.transcript)
    a, b = sorted(by)[:2]
    return Rubric("one_each_v1", [
        Checkpoint("cp_a", {a}, lambda t, x=by[a]: t == x),
        Checkpoint("cp_b", {b}, lambda t, x=by[b]: t == x)], kind="subject")


def test_the_board_lists_underpowered_classes_in_class_order(certs, tmp_path):
    rub = _one_each()
    root = certs["_repo"] / "certs"
    d = root / "one_each_g11"
    certify(d, rub, MAT, run(rub, MAT), calibrate(MAT), attack(rub, MAT),
            issuer=ISSUER, repo=certs["_repo"], cert_root=root, allow_uncalibrated=True)
    honest = _aj(d)["power"]["underpowered"]
    assert len(honest) >= 2
    f = tmp_path / "rev"
    shutil.copytree(d, f)
    _forge(certs, f, lambda a: a["power"].update(underpowered=list(reversed(honest))))
    row, reasons = verify(f)
    assert row is not None, reasons      # the order is not a discrepancy
    assert list(row.underpowered) == honest


def _third_floor(a):
    # One probe catches one class of three: a floor of 1/3, which the
    # artifact rounds to 0.3333.
    cal = a["calibration"]
    first = a["classes"][0]["defect_class"]
    for p in cal["probes"]:
        p.update(covered_classes=[], coverage=0.0)
    cal["probes"][0].update(covered_classes=[first], coverage=0.3333)
    cal.update(floor=0.3333, difficulty=0.6667, best_probe=cal["probes"][0]["probe_id"],
               cheap_classes=[first])


def test_the_board_floor_is_derived_not_the_rounded_record(certs, tmp_path):
    d = _copy(certs, "multi_v1", tmp_path)
    _forge(certs, d, _third_floor)
    row, reasons = verify(d)
    assert row is not None, reasons
    assert row.floor == 1 / 3 and row.difficulty == 1 - 1 / 3


def test_the_headline_floor_comes_from_the_probes_not_the_floor_field():
    from deadcheck.certificate import capability_claim
    aj = _honest_aj(MULTI)
    want = capability_claim(aj)
    aj["calibration"]["floor"] = 0.9         # a tampered record
    assert capability_claim(aj) == want and "floor 0%" in want
