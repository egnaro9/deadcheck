"""Every gate below exited 0 on a case it exists to refuse (4054b7e).

Each test pins one fail-open path from the audit so it cannot come back:
NaN numbers passing recompute, a covered flag the policy cannot produce, a
ratchet satisfied by relabeling or by an empty baseline, a registry listing a
bundle that recompute rejects, a blind rubric passing the attack gate, and a
crash sharing exit 1 with a real finding.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from deadcheck import (AssayError, Base, Checkpoint, Injection, Pack, Rubric,
                       Specimen, SpecimenSet, calibrate, capability, certify,
                       compare, defect_classes, load, replace_in_reply, run,
                       save, verify)
from deadcheck.adversary import attack
from deadcheck.cli import main
from deadcheck.recompute import check, recompute

ROT, MOLD = "rot", "mold"


# ---------------------------------------------------------------- fixtures

def _repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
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
# A second checkpoint that fires on everything: separation 0, decoration.
WITH_DECORATION = Rubric("deco", [
    Checkpoint("cp", defect_classes(ROT), lambda t: "wholly different" in t, "d"),
    Checkpoint("cp_always", defect_classes(ROT), lambda t: True, "d"),
])
# Catches rot, but false-alarms on every clean specimen: never covers.
OVERFIRE = Rubric("over", [Checkpoint("cp_any", defect_classes(ROT),
                                      lambda t: "REPLY" in t, "d")])


def _issue(tmp_path, rubric=GOOD, material=None, allow_uncalibrated=False):
    repo, m = _repo(tmp_path), material or _material()
    root = repo / "certs"
    d = root / rubric.id
    cal = calibrate(m)
    certify(d, rubric, m, run(rubric, m), cal, attack=attack(rubric, m),
            repo=repo, cert_root=root, allow_uncalibrated=allow_uncalibrated)
    return d


def _aj(d):
    return json.loads((d / "assay.json").read_text())


def _write(d, aj, projections=True):
    (d / "assay.json").write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    if projections:
        (d / "checkpoints.json").write_text(json.dumps(aj["checkpoints"]))
        (d / "probes.json").write_text(json.dumps(aj["calibration"]["probes"]))


def _rehash(d):
    """What any editor can do: refresh every evidence hash in vac.json."""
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


# ---------------------------------------------------------------- recompute

@pytest.fixture
def honest(tmp_path):
    d = _issue(tmp_path)
    assert check(d)[0] == 0
    return d


def test_nan_separation_is_inconsistent(honest):
    from deadcheck.recompute import recompute
    aj = _aj(honest)
    aj["checkpoints"][0]["separation"] = float("nan")
    # In memory: a discrepancy, not a pass.
    assert any("not a finite number" in b or "separation" in b for b in recompute(aj))
    _write(honest, aj)
    # On disk, json.dumps writes a NaN token, which is not standard JSON and
    # is refused at parse time (exit 2) or as a discrepancy (exit 1).
    code, report = check(honest / "assay.json")
    assert code in (1, 2)
    assert "consistent" not in report or "INCONSISTENT" in report or "unreadable" in report or "constant" in report or "finite" in report



def test_nan_floor_and_difficulty_are_inconsistent(honest):
    aj = _aj(honest)
    aj["calibration"]["floor"] = float("nan")
    aj["calibration"]["difficulty"] = float("nan")
    bad = recompute(aj)
    assert any("calibration.floor" in b for b in bad)
    assert any("calibration.difficulty" in b for b in bad)


def test_nan_evasion_rate_is_inconsistent(honest):
    aj = _aj(honest)
    assert aj["attack"]["n_caught"] > 0
    aj["attack"]["evasion_rate"] = float("nan")
    assert any("attack.evasion_rate" in b for b in recompute(aj))


def test_infinity_is_inconsistent_too(honest):
    aj = _aj(honest)
    aj["classes"][0]["best_separation"] = float("inf")
    assert any("not a finite number" in b for b in recompute(aj))


def test_covered_flag_the_policy_cannot_produce_is_caught(tmp_path):
    d = _issue(tmp_path, rubric=OVERFIRE)
    aj = _aj(d)
    c = aj["classes"][0]
    assert not c["covered"]
    c.update(covered=True, covered_n=1, uncovered_n=0,
             covering_checkpoints=["cp_any"])
    aj["residual"] = []
    bad = recompute(aj)
    assert any("below policy min_separation" in b for b in bad)
    assert any("above policy max_false_alarm_rate" in b for b in bad)


def test_covering_checkpoint_must_exist_and_claim_the_class(honest):
    aj = _aj(honest)
    aj["classes"][0]["covering_checkpoints"] = ["cp_ghost"]
    assert any("not in the checkpoints record" in b for b in recompute(aj))
    aj = _aj(honest)
    aj["checkpoints"][0]["targets"] = ["something_else"]
    assert any("does not claim it" in b for b in recompute(aj))


def test_missing_calibration_block_is_inconsistent(honest):
    from deadcheck.recompute import BundleShapeError, recompute
    aj = _aj(honest)
    del aj["calibration"]
    try:
        bad = recompute(aj)
        assert any("calibration" in b for b in bad)
    except BundleShapeError as exc:
        assert "calibration" in str(exc)
    _write(honest, aj, projections=False)
    code, report = check(honest / "assay.json")
    assert code == 2 and "calibration" in report


def test_fractional_counts_are_inconsistent(honest):
    aj = _aj(honest)
    c = aj["checkpoints"][0]
    c["detection"] = [1.5, c["detection"][1]]
    c["separation"] = round(1.5 / c["detection"][1], 4)
    assert any("not a pair of integer counts" in b for b in recompute(aj))
    aj = _aj(honest)
    aj["classes"][0]["best_hits"] = 2.5
    assert any("best_hits records 2.5" in b for b in recompute(aj))


def test_cert_dir_without_projections_or_checks_is_inconsistent(honest):
    (honest / "checkpoints.json").unlink()
    (honest / "probes.json").unlink()
    man = json.loads((honest / "vac.json").read_text())
    man["results"]["checks"] = []
    (honest / "vac.json").write_text(json.dumps(man))
    code, report = check(honest)
    assert code == 1
    assert "projection missing: checkpoints.json" in report
    assert "projection missing: probes.json" in report
    assert "no results.checks" in report


def test_a_bare_artifact_without_a_manifest_still_recomputes(honest, tmp_path):
    """The R14 rule applies to certificate dirs, not a lone assay.json."""
    lone = tmp_path / "lone"
    lone.mkdir()
    (lone / "assay.json").write_text((honest / "assay.json").read_text())
    assert check(lone / "assay.json")[0] == 0


def test_covered_n_must_match_covered(tmp_path):
    d = _issue(tmp_path, rubric=OVERFIRE)
    aj = _aj(d)
    aj["classes"][0]["covered_n"] = 1
    aj["classes"][0]["uncovered_n"] = 0
    bad = recompute(aj)
    assert any("covered_n recorded 1" in b for b in bad)
    assert any("uncovered_n recorded 0" in b for b in bad)


def test_decoration_n_must_match_decoration(honest):
    aj = _aj(honest)
    aj["checkpoints"][0]["decoration_n"] = 1
    assert any("decoration_n recorded 1" in b for b in recompute(aj))


def test_missing_power_block_is_inconsistent(honest):
    from deadcheck.recompute import BundleShapeError, recompute
    aj = _aj(honest)
    del aj["power"]
    try:
        bad = recompute(aj)
        assert any("power" in b for b in bad)
    except BundleShapeError as exc:
        assert "power" in str(exc)
    _write(honest, aj, projections=False)
    code, report = check(honest / "assay.json")
    assert code == 2 and "power" in report


def test_forged_power_block_is_inconsistent(tmp_path):
    small = next(m for m in (_material(n=3, salt=f"s{k}") for k in range(40))
                 if calibrate(m).floor == 0.0)
    d = _issue(tmp_path, material=small)
    aj = _aj(d)
    assert aj["power"]["underpowered"] == [ROT]
    aj["power"]["underpowered"] = []
    assert any("power.underpowered recorded" in b for b in recompute(aj))


def test_a_malformed_artifact_exits_two_not_a_traceback(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"checkpoints": [{"checkpoint_id": "x"}],
                             "classes": [{"defect_class": "y"}]}))
    code, report = check(p)
    assert code == 2 and ("expected shape" in report or "missing required" in report or "not a JSON object" in report)
    p.write_text("[1, 2]")
    assert check(p)[0] == 2


# ---------------------------------------------------------------- ratchet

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
R_WEAK = Rubric("r", [
    Checkpoint("cp_rot", defect_classes(ROT), lambda t: "rotten" in t),
    Checkpoint("cp_mold", defect_classes(MOLD), lambda t: False),
])
RELABELED = SpecimenSet("m", [
    spec("clean_a", "fine"), spec("clean_b", "also fine"),
    spec("rot_a", "rotten", ROT), spec("mold_a", "mouldy"),   # label stripped
    spec("clean_c", "still fine"),
])


def _baseline(tmp_path, mutate=None):
    cap = capability(run(R_GOOD, BASE_SET), BASE_SET)
    if mutate:
        mutate(cap)
    p = tmp_path / "cap.json"
    save(cap, p)
    return p


def test_relabeling_the_specimen_that_catches_you_is_a_regression(tmp_path):
    rep = compare(load(_baseline(tmp_path)), run(R_WEAK, RELABELED), RELABELED)
    assert not rep.ok
    assert rep.relabeled_specimens == (("mold_a", (MOLD,), ()),)
    s = rep.summary()
    assert "RATCHET FAILED" in s and "specimen mold_a was relabeled" in s
    assert "material changed" in s


def test_material_changed_is_printed(tmp_path):
    more = SpecimenSet("m", [*BASE_SET.specimens, spec("clean_c", "still fine")])
    rep = compare(load(_baseline(tmp_path)), run(R_GOOD, more), more)
    assert rep.ok and rep.material_changed           # adding is not a regression
    assert "material changed" in rep.summary()


@pytest.mark.parametrize("key", ["classes", "checkpoints", "specimens"])
def test_an_empty_baseline_block_is_refused(tmp_path, key):
    p = _baseline(tmp_path, lambda c: c.__setitem__(key, {}))
    with pytest.raises(AssayError, match=f"no '{key}'"):
        load(p)


def test_the_audit_empty_baseline_is_refused(tmp_path):
    p = tmp_path / "empty.json"
    p.write_text(json.dumps({"schema": 1, "rubric_id": "r", "material": "0",
                             "coverage": 1.0, "classes": {},
                             "checkpoints": {}, "specimens": {}}))
    with pytest.raises(AssayError):
        load(p)


def test_a_baseline_without_specimens_is_refused(tmp_path):
    p = _baseline(tmp_path, lambda c: c.pop("specimens"))
    with pytest.raises(AssayError, match="no 'specimens'"):
        load(p)


def test_a_baseline_whose_fingerprint_disagrees_with_its_specimens_is_refused(tmp_path):
    def drop(c):
        c["specimens"].pop("mold_a")
    with pytest.raises(AssayError, match="does not match its own"):
        load(_baseline(tmp_path, drop))


def test_truncated_baseline_is_a_refusal_not_a_traceback(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"schema": 1, "rubric_id": "r", "classes": {')
    with pytest.raises(AssayError, match="not readable JSON"):
        load(p)


def test_the_shipped_capability_json_still_loads():
    cap = load(ROOT / "capability.json")
    assert cap["specimens"] and cap["classes"] and cap["checkpoints"]


# ---------------------------------------------------------------- registry

def test_forged_floor_is_rejected_and_floor_is_derived(tmp_path):
    easy = _material(defect="this reply is rotten", n=4)
    r = Rubric("easy", [Checkpoint("cp", defect_classes(ROT),
                                   lambda t: "rotten" in t, "d")])
    d = _issue(tmp_path, rubric=r, material=easy, allow_uncalibrated=True)
    row, _ = verify(d)
    assert row is not None and row.uncalibrated
    aj = _aj(d)
    real = max(p["coverage"] for p in aj["calibration"]["probes"])
    assert real > 0 and row.floor == real
    aj["calibration"]["floor"] = 0.0
    aj["calibration"]["difficulty"] = 1.0
    _write(d, aj)
    _set_expect(d, "floor", 0.0)
    _rehash(d)
    row, reasons = verify(d)
    assert row is None
    assert any("recompute: floor recorded" in x for x in reasons)


def test_relabeled_decoration_is_rejected(tmp_path):
    d = _issue(tmp_path, rubric=WITH_DECORATION)
    aj = _aj(d)
    deco = [c for c in aj["checkpoints"] if c["decoration"]]
    assert [c["checkpoint_id"] for c in deco] == ["cp_always"]
    deco[0]["decoration"] = False
    deco[0]["decoration_n"] = 0
    _write(d, aj)
    _set_expect(d, "decoration", 0)
    _rehash(d)
    row, reasons = verify(d)
    assert row is None
    assert any("recompute: checkpoint cp_always: decoration recorded" in x
               for x in reasons)


def test_deleted_power_block_is_rejected_not_listed_as_supported(tmp_path):
    small = next(m for m in (_material(n=3, salt=f"s{k}") for k in range(40))
                 if calibrate(m).floor == 0.0)
    d = _issue(tmp_path, material=small)
    row, _ = verify(d)
    assert row is not None and row.underpowered == (ROT,)
    aj = _aj(d)
    del aj["power"]
    _write(d, aj)
    _rehash(d)
    row, reasons = verify(d)
    assert row is None
    assert any("power" in x for x in reasons)


def test_registry_rejects_what_recompute_rejects(tmp_path):
    """One rule for both: R03 to R06 cannot list on the board either."""
    d = _issue(tmp_path)
    aj = _aj(d)
    aj["checkpoints"][0]["separation"] = float("nan")
    _write(d, aj)
    _rehash(d)
    row, reasons = verify(d)
    # Refused either at the strict JSON reader (non-finite constant) or by the
    # field check; both are rejections with a reason.
    assert row is None and any("not a finite number" in x or "non-finite" in x
                               for x in reasons)


# ---------------------------------------------------------------- attack and model

SET = SpecimenSet("s", [spec("c1", "fine"), spec("c2", "also fine"),
                        spec("r1", "rotten, truly", ROT),
                        spec("r2", "it is rotten", ROT)])


def test_a_blind_rubric_has_not_held():
    blind = Rubric("blind", [Checkpoint("cp", defect_classes(ROT), lambda t: False)])
    rep = attack(blind, SET)
    assert rep.n_caught == 0
    assert not rep.held
    assert "NOT HELD" in rep.summary()


def test_a_rubric_that_catches_and_holds_still_holds():
    strong = Rubric("strong", [Checkpoint("cp", defect_classes(ROT),
                                          lambda t: "rot" in t.lower())])
    assert attack(strong, SET).held


def test_a_predicate_returning_none_is_refused():
    def forgot(t):
        "rotten" in t                                  # noqa: B015
    r = Rubric("none", [Checkpoint("cp", defect_classes(ROT), forgot)])
    with pytest.raises(AssayError, match="not a bool"):
        attack(r, SET)
    with pytest.raises(AssayError):
        run(r, SET)


def test_a_predicate_returning_a_truthy_object_is_refused():
    r = Rubric("obj", [Checkpoint("cp", defect_classes(ROT), lambda t: t)])
    with pytest.raises(AssayError, match="returned str"):
        r.checkpoints[0].fires(SET.specimens[0])


def test_a_raising_predicate_in_attack_is_an_assay_error():
    def boom(t):
        raise RuntimeError("predicate bug")
    r = Rubric("boom", [Checkpoint("cp", defect_classes(ROT), boom)])
    with pytest.raises(AssayError, match="raised on specimen"):
        attack(r, SET)


# ---------------------------------------------------------------- CLI exit codes

@pytest.fixture
def fx(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    (tmp_path / "failopen_cli.py").write_text(textwrap.dedent('''
        import types
        from deadcheck.model import Checkpoint, Rubric
        BLIND = Rubric("blind_v1", [Checkpoint("cp_never", {"confident_staleness"}, lambda t: False)])
        def _forgot(t):
            pass
        NONE_RET = Rubric("none_v1", [Checkpoint("cp_none", {"confident_staleness"}, _forgot)])
        def _boom(t):
            raise RuntimeError("predicate bug")
        RAISES = Rubric("raises_v1", [Checkpoint("cp_boom", {"confident_staleness"}, _boom)])
        EMPTY_RUBRIC = types.SimpleNamespace(id="empty_rubric", checkpoints=(), kind="subject")
    '''))
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.syspath_prepend(str(ROOT))
    sys.modules.pop("failopen_cli", None)
    return tmp_path


PACK = ["--pack", "packs.flight_v1:FLIGHT_V1"]


def test_cli_blind_rubric_exits_nonzero(fx, capsys):
    assert main(["attack", *PACK, "--rubric", "failopen_cli:BLIND"]) == 1
    assert "NOT HELD" in capsys.readouterr().out


def test_cli_none_predicate_exits_two(fx):
    assert main(["attack", *PACK, "--rubric", "failopen_cli:NONE_RET"]) == 2


def test_cli_raising_predicate_exits_two_not_one(fx):
    assert main(["attack", *PACK, "--rubric", "failopen_cli:RAISES"]) == 2


def test_cli_non_rubric_object_is_refused(fx, capsys):
    assert main(["attack", *PACK, "--rubric", "failopen_cli:EMPTY_RUBRIC"]) == 2
    assert "not a Rubric" in capsys.readouterr().err


def test_cli_non_material_pack_exits_two_not_one(fx, capsys):
    code = main(["attack", "--pack", "packs.flight_v1:EVASIONS",
                 "--rubric", "examples.flight_rubric:written_v2"])
    assert code == 2
    assert "not a Pack or SpecimenSet" in capsys.readouterr().err


def test_cli_truncated_baseline_exits_two_not_one(fx, tmp_path):
    bad = tmp_path / "b.json"
    bad.write_text('{"schema": 1, "rubric_id": "written_v2", "classes": {')
    assert main(["ratchet", *PACK, "--rubric", "examples.flight_rubric:written_v2",
                 "--baseline", str(bad)]) == 2


def test_cli_an_unexpected_crash_exits_two(fx, monkeypatch):
    import importlib
    pw = importlib.import_module("deadcheck.power")   # the package re-exports a function of that name
    def kaboom(*a, **k):
        raise LookupError("bug in the tool")
    monkeypatch.setattr(pw, "power", kaboom)
    assert main(["power", *PACK, "--rubric", "examples.flight_rubric:written_v2"]) == 2


def test_cli_a_real_finding_still_exits_one(fx):
    """The exit-code split must not soften real findings."""
    assert main(["power", *PACK, "--rubric", "examples.flight_rubric:written_v2"]) == 1
