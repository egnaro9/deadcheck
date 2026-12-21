"""The stated policy decided in exact arithmetic, verdicts that only binary64
grants, the duplicate rule, null evasion records and v0.1.0 compatibility."""
from __future__ import annotations

import copy
import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bundles import REL, fix_power, flip, from_rubric, full_aj, issued, restamp, seal, synth  # noqa: E402
from deadcheck import exact  # noqa: E402
from deadcheck.certificate import (_evasion, _floor, capability_claim,  # noqa: E402
                                   capability_claim_4054b7e, legacy_capability_ok)
from deadcheck.model import CoveragePolicy  # noqa: E402
from deadcheck.power import ClassPower, wilson  # noqa: E402
from deadcheck.recompute import (_best_bound, _hits_range,  # noqa: E402
                                 check, recompute, uncaught_under_stated_policy,
                                 verdicts_not_established)
from deadcheck.registry import build, index_json, render_markdown, verify  # noqa: E402

UP = 0.30000000000000004                   # one ulp above 0.3 = 4/5 - 1/2 in binary64
NAMED = "verdict not established from the recorded counts under the stated policy"


def _cp(src: Path, tmp_path: Path) -> Path:
    d = tmp_path / src.name
    shutil.copytree(src, d)
    return d


# ------------------------------------------------------------- exact rules

def test_stated_value_is_the_printed_decimal():
    assert exact.stated(0.1) == exact.Fraction(1, 10)
    assert exact.stated(-0.0) == 0 and exact.stated(1) == 1
    assert exact.sep_ok(1, 10, 0, 1, 0.1) and exact.fa_ok(1, 10, 0.1)
    assert not exact.fa_ok(2, 6, 0.3333333333333333)
    assert exact.fa_ok(2, 6, 0.33333333333333337)
    assert not exact.sep_ok(4, 5, 1, 2, UP) and exact.sep_ok(4, 5, 1, 2, 0.3)
    assert exact.sep_ok(7, 10, 4, 10, 0.3) and exact.fa_ok(0, 0, 0.0)


def test_wilson_bounds_are_exact_at_the_boundary():
    # wilson(3,3) lo in binary64 sits above the exact bound; (2,2) does not.
    assert not exact.wilson_lo_at_least(3, 3, wilson(3, 3)[0])
    assert exact.wilson_lo_at_least(2, 2, wilson(2, 2)[0])
    t = wilson(0, 3)[1]                    # exact hi is below its binary64 value
    assert exact.wilson_hi_below(0, 3, t) and not wilson(0, 3)[1] < t
    assert not exact.wilson_hi_below(1, 3, wilson(1, 3)[1] - 1e-9)
    assert not exact.wilson_lo_at_least(0, 3, 0.0001) and exact.wilson_lo_at_least(0, 3, 0.0)
    assert not exact.wilson_lo_at_least(1, 10, 0.99)      # far below: the sign decides
    assert not exact.wilson_hi_below(10, 10, 0.01)
    lo, hi = wilson(2, 2)
    assert ClassPower("c", 2, 2, lo, hi, True, lo).conclusive
    lo, hi = wilson(0, 3)
    assert not ClassPower("c", 3, 0, lo, hi, False, hi).conclusive
    lo, hi = wilson(3, 3)
    assert not ClassPower("c", 3, 3, lo, hi, True, lo).conclusive


@pytest.mark.parametrize("pol,covered", [((0.1, 0.3333333333333333), False), ((0.1, 0.34), True)])
def test_assay_applies_the_stated_false_alarm_cap(pol, covered):
    assert issued({"c0": (5, 5)}, 6, 2, pol)["classes"][0]["covered"] is covered


@pytest.mark.parametrize("pol,covered", [((UP, 0.5), False), ((0.3, 0.5), True)])
def test_assay_applies_the_stated_bar(pol, covered):
    assert issued({"c0": (5, 4)}, 2, 1, pol)["classes"][0]["covered"] is covered


# ----------------------------------------- verdicts binary64 alone grants

def _b64_caught(kind):
    if kind == "sep bar":
        return restamp(issued({"c0": (5, 4)}, 2, 1, (0.3, 0.5)), sep=UP)
    if kind == "fa cap":
        return restamp(issued({"c0": (5, 5)}, 6, 2, (0.1, 0.34)), fa=0.3333333333333333)
    return restamp(issued({"c0": (5, 4), "c1": (5, 5)}, 2, 1, (0.3, 0.5), multi=True), sep=UP)


@pytest.mark.parametrize("kind", ["sep bar", "fa cap", "multi-target"])
def test_a_caught_verdict_only_binary64_grants_is_refused_by_name(tmp_path, kind):
    aj = _b64_caught(kind)
    assert uncaught_under_stated_policy(aj) == ["c0"]
    d = seal(tmp_path, "b", aj)
    code, report = check(d)
    assert code == 1 and f"{NAMED}: c0 is recorded as caught" in report, report
    assert report.startswith("NOT ESTABLISHED: 1 recorded verdict")
    assert "the counts are consistent, but they do not establish" in report
    row, reasons = verify(d)
    assert row is None and any(NAMED in r for r in reasons), reasons


@pytest.mark.parametrize("multi", [False, True])
def test_the_same_counts_under_an_honest_policy_pass(tmp_path, multi):
    aj = issued({"c0": (5, 4), "c1": (5, 5)}, 2, 1, (0.3, 0.5), multi=multi)
    assert uncaught_under_stated_policy(aj) == []
    code, report = check(seal(tmp_path, "ok", aj))
    assert code == 0 and NAMED not in report, report


def test_a_supported_verdict_only_binary64_grants_is_refused_by_name(tmp_path):
    t = wilson(3, 3)[0]
    good = restamp(synth(1, n=3, covered=(0,)), sep=t)
    assert good["power"]["underpowered"] == ["c000"]
    d = seal(tmp_path, "exact", good)
    assert check(d)[0] == 0
    row = build([d]).rows[0]                 # binary64 alone would call it supported
    assert row.underpowered == ("c000",)
    code, report = check(seal(tmp_path, "b64", restamp(copy.deepcopy(good), exact=False)))
    assert code == 1 and f"{NAMED}: c000 recorded as supported" in report, report
    mixed = copy.deepcopy(good)
    mixed["power"]["classes"][0]["conclusive"] = True       # list exact, row binary64
    code, report = check(seal(tmp_path, "mixed", mixed))
    assert code == 1 and "binary64 alone gives True" in report, report


@pytest.mark.parametrize("n,hits,covered,bar_of", [(2, 2, True, 0), (3, 0, False, 1)])
def test_a_bar_on_the_wilson_bound_follows_the_exact_rule(tmp_path, n, hits, covered, bar_of):
    t = wilson(hits, n)[bar_of]
    aj = restamp(synth(1, n=n, covered=(0,) if covered else ()), sep=t)
    assert (aj["power"]["underpowered"] == []) is covered
    assert check(seal(tmp_path, "ok", aj))[0] == 0
    flipped = copy.deepcopy(aj)
    flipped["power"]["underpowered"] = [] if not covered else ["c000"]
    flipped["power"]["classes"][0]["conclusive"] = not covered
    assert check(seal(tmp_path, "bad", flipped))[0] == 1


def test_the_hit_range_is_exact_for_a_sole_claimer_and_a_bound_otherwise():
    aj = issued({"c0": (5, 4), "c1": (5, 3)}, 2, 1, (0.3, 0.5), multi=True)
    cp = aj["checkpoints"][0]
    c0 = aj["classes"][0]
    det, nt = cp["detection"]
    assert _hits_range(aj["checkpoints"], cp, c0) == (4, 4)
    other = dict(copy.deepcopy(cp), checkpoint_id="cp_other")
    aj["checkpoints"].append(other)
    lo, hi = _hits_range(aj["checkpoints"], cp, c0)
    assert lo == max(0, det - (nt - 5)) < 4 <= hi


def test_the_best_bound_counts_only_claimers_that_can_produce_best_hits():
    def cp(cid, fa, det=(4, 5)):
        return {"checkpoint_id": cid, "targets": ["c0"], "detection": list(det),
                "false_alarms": fa, "off_target": [0, 0]}
    c = {"defect_class": "c0", "n_specimens": 5, "best_hits": 4, "best_separation": 0.3}
    # 4/5 - 1/2 and 4/5 - 49999/100000 both round to 0.3; the bound is the larger.
    both = [cp("a", [1, 2]), cp("b", [49999, 100000])]
    assert _best_bound(both, c) == 4 / 5 - 49999 / 100000
    # A claimer whose counts cannot reach best_hits is not a candidate.
    short = [cp("a", [0, 2], det=(2, 5)), cp("b", [1, 2])]
    assert _best_bound(short, c) == 4 / 5 - 1 / 2


# ----------------------------------------------------------------- duplicates

def _variants():
    base = full_aj()
    v = {"same record reformatted": dict(copy.deepcopy(base))}
    del v["same record reformatted"]["schema"]
    same_counts = {"rubric_id": ("rubric_id", "other"), "specimen_set_id": ("specimen_set_id", "other"),
                   "material_sha": ("material_sha", "fedcba9876543210"),
                   "rubric_kind": ("rubric_kind", "calibration")}
    for name, (k, val) in same_counts.items():
        v[name] = dict(copy.deepcopy(base), **{k: val})
    other = {}
    a = copy.deepcopy(base)
    a["attack"]["evaded"] = []
    a["attack"]["evasion_rate"] = 0.0
    other["attack outcome"] = a
    other["class renamed"] = json.loads(json.dumps(base).replace('"c002"', '"c009"'))
    p = copy.deepcopy(base)
    p["policy"]["min_separation"] = 0.6
    other["policy"] = restamp(p)
    for name, target in (("extra checkpoint on c000", "c000"), ("extra checkpoint on c001", "c001")):
        t = copy.deepcopy(base)
        t["checkpoints"].append({
            "checkpoint_id": "cp_extra", "targets": [target], "detection": [0, 10],
            "false_alarms": [0, 10], "off_target": [0, 20], "separation": 0.0,
            "decoration": True, "decoration_n": 1, "untested": False})
        other[name] = t
    for name, cls in (("unclaimed c002", "c002"), ("unclaimed c009", "c009")):
        u = copy.deepcopy(base)
        u["checkpoints"] = u["checkpoints"][:2]
        u["classes"][2].update(defect_class=cls, claimed=False)
        u["residual"] = sorted(["c001", cls])
        u["undeclared_classes"] = [cls]
        other[name] = restamp(u)
    pr = synth(3, n=10, covered=(0,), probe_cover=(1,))
    pr["attack"], pr["agreement"] = base["attack"], base["agreement"]
    other["probe outcome"] = pr
    return base, v, other


def test_duplicates_are_the_same_record_and_equal_counts_are_only_noted(tmp_path):
    base, same, other = _variants()
    ds = [seal(tmp_path, "a_base", base)]
    for name, aj in {**same, **other}.items():
        ds.append(seal(tmp_path, name.replace(" ", "_"), aj))
    for d in ds:
        assert check(d)[0] == 0, (d.name, check(d)[1])
    reg = build(ds)
    rows = {r.path: r for r in reg.rows}
    assert rows["same_record_reformatted"].duplicate_of == "a_base"
    for n in ("rubric_id", "specimen_set_id", "material_sha", "rubric_kind"):
        assert rows[n].duplicate_of == "" and rows[n].same_counts_as == "a_base", n
    for n in other:
        r = rows[n.replace(" ", "_")]
        assert r.duplicate_of == "" and r.same_counts_as in (
            "", "extra_checkpoint_on_c000", "unclaimed_c002"), n
    assert rows["extra_checkpoint_on_c001"].same_counts_as == ""
    assert rows["unclaimed_c009"].same_counts_as == ""
    md = render_markdown(reg)
    assert md.count("DUPLICATE of `a_base`") == 1
    assert md.count("same counts as `a_base`: another record, so not marked as a copy") == 4
    ij = {r["path"]: r for r in index_json(reg)["rows"]}
    assert ij["material_sha"]["same_counts_as"] == "a_base"
    assert ij["material_sha"]["duplicate_of"] is None


# ------------------------------------------------------------ null evasion

@pytest.mark.parametrize("bad", [None, 3, "x", {}])
def test_evasion_never_falls_back_to_the_stored_rate(tmp_path, bad):
    aj = full_aj()
    aj["attack"]["evaded"], aj["attack"]["evasion_rate"] = bad, 0.0
    with pytest.raises(ValueError):
        _evasion(aj)
    d = seal(tmp_path, "nul", aj, page="placeholder\n")
    code, report = check(d)
    assert code == 1 and f"attack.evaded records {type(bad).__name__}, not a list" in report
    row, reasons = verify(d)
    assert row is None and not any(r.startswith("bundle could not be read") for r in reasons)


def test_floor_never_falls_back_to_the_stored_floor():
    aj = synth(3)
    aj["calibration"]["probes"] = []
    with pytest.raises(Exception):
        _floor(aj)
    with pytest.raises(Exception):
        capability_claim(aj)


# --------------------------------------------------------------- v0.1.0

def test_the_v0_1_0_minus_zero_headline_verifies(tmp_path):
    d = _cp(REL / "negzero_floor_2_3", tmp_path)
    assert json.loads((d / "vac.json").read_text())["claim"]["capability"].endswith("earned -0%")
    assert check(d)[0] == 0 and verify(d)[0] is not None
    aj = json.loads((d / "assay.json").read_text())
    old = capability_claim_4054b7e(aj)
    assert legacy_capability_ok(aj, old) and not legacy_capability_ok(aj, None)
    for a, b in (("-0%", "-1%"), ("floor 67%", "floor 66%")):
        assert not legacy_capability_ok(aj, old.replace(a, b))
    man = json.loads((d / "vac.json").read_text())
    man["claim"]["capability"] = old.replace("floor 67%", "floor 50%")
    (d / "vac.json").write_text(json.dumps(man, indent=1, ensure_ascii=False) + "\n")
    assert check(d)[0] == 1


@pytest.mark.parametrize("case", ["minus zero on a plain zero", "tiny floor"])
def test_other_v0_1_0_headlines_are_refused(tmp_path, case):
    if case == "tiny floor":       # v0.1.0 printed floor 1/201 as "floor 0%"
        aj = synth(201, n=2, probe_cover=(0,))
        forged = capability_claim_4054b7e(aj)
        assert "floor 0%" in forged
    else:
        aj = synth(3, probe_cover=(0,), covered=(0,))
        assert capability_claim_4054b7e(aj).endswith("earned 0%")
        forged = capability_claim(aj).replace("earned 0%", "earned -0%")
    assert not legacy_capability_ok(aj, forged)

    def edit(man):
        man["claim"]["capability"] = forged
    code, report = check(seal(tmp_path, "h", aj, man_edit=edit))
    assert code == 1 and "capability" in report, report


def test_the_v0_1_0_control_policy_on_a_nonzero_floor_is_labelled(tmp_path):
    u, n = _cp(REL / "uncal_overfire_v1", tmp_path), _cp(REL / "naive_v1", tmp_path)
    (cu, ru), (cn, rn) = check(u), check(n)
    assert cu == 0 and "control_policy predates allow_uncalibrated" in ru
    assert cn == 0 and "control_policy predates" not in rn
    reg = build([u, n])
    rows = {r.path: r for r in reg.rows}
    assert rows["uncal_overfire_v1"].old_control_policy and not rows["naive_v1"].old_control_policy
    assert render_markdown(reg).count("OLD CONTROL POLICY") == 1
    assert index_json(reg)["rows"][0]["control_policy_predates_allow_uncalibrated"] in (True, False)
    code, report = check(seal(tmp_path, "uncal_now", synth(3, probe_cover=(0,))))
    assert code == 0 and "control_policy predates" not in report


# ---------------------------------------------------------- agreement kappa

@pytest.mark.parametrize("verdict,kappa,ok", [
    ("sound", 0.8, True), ("sound", 0.79, False), ("sound", 0.7999999, False),
    ("misimplemented", 0.76, False), ("misimplemented", 0.7999999, False)])
def test_a_rated_verdict_needs_substantial_agreement(tmp_path, verdict, kappa, ok):
    aj = full_aj()
    aj["agreement"] = [{"checkpoint_id": "cp_c000", "verdict": verdict,
                        "raters": ["a", "b"], "n_specimens": 5, "kappa_human": kappa}]
    code, report = check(seal(tmp_path, "k", aj))
    assert (code == 0) is ok and (ok or "needs humans to agree" in report), report


def _reasons(aj):
    return [why for _, why in verdicts_not_established(aj)]


def test_a_verdict_must_hold_on_every_hit_count_the_record_allows():
    # cp_m claims c0 and c1 and fired on 6 of their 10, so it has 1 to 5
    # hits on c0. Named as covering, it must meet the bar on 1; it does not,
    # though on 5 it would, so the verdict is not established.
    pol = {"min_separation": UP, "max_false_alarm_rate": 0.5}
    aj = {"policy": pol, "classes": [
        {"defect_class": "c0", "n_specimens": 5, "best_hits": 5, "best_separation": 1.0,
         "covered": True, "covering_checkpoints": ["cp_c0", "cp_m"]},
        {"defect_class": "c1", "n_specimens": 5, "best_hits": 1, "best_separation": 0.0,
         "covered": False, "covering_checkpoints": []}],
        "checkpoints": [
        {"checkpoint_id": "cp_m", "targets": ["c0", "c1"], "detection": [6, 10],
         "false_alarms": [1, 2], "off_target": [0, 0]},
        {"checkpoint_id": "cp_c0", "targets": ["c0"], "detection": [5, 5],
         "false_alarms": [0, 2], "off_target": [0, 0]}]}
    why = _reasons(aj)
    assert uncaught_under_stated_policy(aj) == ["c0"]
    assert len(why) == 1 and "caught by cp_m" in why[0], why
    assert "per-class bound on its hits is 1 to 5 of 5" in why[0], why
    assert "not met at the lower end" in why[0]
    # Not naming it does not help: on 5 hits it would cover, so "not
    # covered by cp_m" is not established either.
    aj["classes"][0]["covering_checkpoints"] = ["cp_c0"]
    why = _reasons(aj)
    assert len(why) == 1 and "not covered by cp_m" in why[0], why
    assert "met at the upper end" in why[0] and "refused because it was not established" in why[0], why
    # With false alarms over the cap cp_m covers on no hit count: established.
    aj["checkpoints"][0]["false_alarms"] = [2, 2]
    assert _reasons(aj) == []


# ------------------------------------------- hits the record pins exactly

def _f3(bar):
    """cp_m is the only claimer of ca and cb and fires on 4 of ca's 10."""
    specs = [(f"k{i}", "clean", ()) for i in range(5)]
    specs += [(f"a{i}", "def" + (" M" if i < 4 else ""), ("ca", "cb") if i < 5 else ("ca",))
              for i in range(10)]
    specs += [(f"b{i}", "def M", ("cb",)) for i in range(5)]
    return from_rubric(specs, [("cp_m", ("ca", "cb"), " M")], (bar, 0.0))


@pytest.mark.parametrize("bar", [0.40004, 0.40001, 0.5])
def test_a_forged_caught_on_a_sole_multi_target_claimer_is_refused(tmp_path, bar):
    aj = _f3(bar)
    assert check(seal(tmp_path, "honest", aj))[0] == 0
    code, report = check(seal(tmp_path, "forged", flip(aj, "ca", ["cp_m"])))
    assert code == 1 and "so it fired on exactly 4 of 10" in report, report


def test_a_forged_not_caught_on_a_sole_multi_target_claimer_is_refused(tmp_path):
    aj = issued({"x": (3, 2), "y": (3, 1)}, 3, 1, (0.3, 0.34), multi=True)
    assert check(seal(tmp_path, "honest", aj))[0] == 0
    code, report = check(seal(tmp_path, "forged", flip(aj, "x", [])))
    assert code == 1 and "cp_all's own counts give at least separation" in report, report


def _two_claimers(same):
    """x (8 specimens, 5 hit) is claimed by cp_m (targets x and y) and by a
    second checkpoint: cp_x on x alone with 3 false alarms in 10, or cp_n on
    x and z firing exactly like cp_m (same=True)."""
    specs = [(f"k{i}", "clean" + (" X" if i < 3 else ""), ()) for i in range(10)]
    specs += [(f"x{i}", "def" + (" M X" if i < 5 else ""), ("x",)) for i in range(8)]
    specs += [(f"y{i}", "def" + (" M" if i < 4 else ""), ("y",)) for i in range(9)]
    specs += [(f"z{i}", "def" + (" M" if i < 4 else ""), ("z",)) for i in range(9)]
    second = ("cp_n", ("x", "z"), " M") if same else ("cp_x", ("x",), " X")
    return from_rubric(specs, [("cp_m", ("x", "y"), " M"), second], (0.625, 0.0))


@pytest.mark.parametrize("same", [False, True])
def test_not_caught_is_refused_when_best_hits_can_only_mean_covering(tmp_path, same):
    aj = _two_claimers(same)
    code, report = check(seal(tmp_path, "honest", aj))
    if same:
        # Both claimers record only their total hits over two classes, so
        # their hits on x (0 to 5) do not establish the true verdict.
        assert code == 1 and report.startswith("NOT ESTABLISHED"), report
        assert "x is recorded as caught by cp_m" in report, report
    else:
        assert aj["classes"][0]["covered"] and code == 0, report
    code, report = check(seal(tmp_path, "forged", flip(aj, "x", [])))
    assert code == 1, report
    assert ("covers this class on every claimer" in report if same
            else "not named as covering" in report), report


def test_certify_never_issues_a_record_recompute_cannot_establish(tmp_path):
    from deadcheck import calibrate, run
    from deadcheck.adversary import attack
    from deadcheck.certificate import certify
    from deadcheck.model import AssayError, Checkpoint, Rubric, Specimen, SpecimenSet
    from test_hardening_forged_bundles import _repo
    specs = [Specimen("k0", "clean M A"), Specimen("k1", "clean A"), Specimen("k2", "clean")]
    specs += [Specimen(f"a{i}", "def A" + (" M" if i < 6 else ""), frozenset({"ca"}))
              for i in range(10)]
    specs += [Specimen(f"b{i}", "def" + (" M" if i < 3 else ""), frozenset({"cb"}))
              for i in range(10)]
    ss = SpecimenSet("set_f1", tuple(specs))
    pol = CoveragePolicy(0.5 - 1 / 3, 0.34)
    rub = Rubric("rub_f1", (Checkpoint("cp_a", frozenset({"ca"}), lambda t: " A" in t),
                            Checkpoint("cp_m", frozenset({"ca", "cb"}), lambda t: " M" in t)),
                 kind="subject")
    a = run(rub, ss, pol)
    assert a.classes[0].covered          # true: cp_m fires on 6 of ca's 10
    # cp_m's hits on ca are only bounded (4 to 10); the 5 that clear the
    # bar in binary64 miss it exactly, so recompute cannot verify the record
    # and certify refuses it rather than issue it.
    repo = _repo(tmp_path)
    with pytest.raises(AssayError, match="could not verify this record: " + NAMED):
        certify(tmp_path / "out", rub, ss, a, calibrate(ss, pol), attack(rub, ss),
                repo=repo, allow_uncalibrated=True)
    assert not (tmp_path / "out" / "vac.json").exists()


def _capped(bar, fa_m, bh, n, det_m, nt_m):
    """cp_a targets only c0 and fired on bh of its n; cp_m also targets c1
    and zz, so its hits on c0 are only bounded. best_separation is the
    larger of the two, which caps cp_m too."""
    sep = round(bh / n - 0.0, 4)
    return {"policy": {"min_separation": bar, "max_false_alarm_rate": 0.5}, "classes": [
        {"defect_class": "c0", "n_specimens": n, "best_hits": bh, "best_separation": sep,
         "covered": True, "covering_checkpoints": ["cpm"]},
        {"defect_class": "c1", "n_specimens": nt_m - n, "best_hits": 0, "best_separation": 0.0,
         "covered": False, "covering_checkpoints": []}],
        "checkpoints": [
        {"checkpoint_id": "cpa", "targets": ["c0"], "detection": [bh, n],
         "false_alarms": [0, 3], "off_target": [0, 0]},
        {"checkpoint_id": "cpm", "targets": ["c0", "c1", "zz"], "detection": [det_m, nt_m],
         "false_alarms": fa_m, "off_target": [0, 0]}]}


@pytest.mark.parametrize("bar,bh,n,det_m,nt_m", [
    (0.750049, 6, 8, 9, 16),     # 6/8 = 0.75 and cp_m can have at most 6
    (0.68185, 15, 22, 20, 30),   # 15/22 = 0.6818..., cp_m at most 15
])
def test_a_caught_verdict_the_best_separation_caps_below_the_bar_is_refused(bar, bh, n, det_m, nt_m):
    aj = _capped(bar, [0, 3], bh, n, det_m, nt_m)
    why = _reasons(aj)
    assert uncaught_under_stated_policy(aj) == ["c0"]
    # Capped at best_hits, cp_m misses the bar on every count: shown false.
    assert len(why) == 1 and "not met at the upper end" in why[0], why
    # With best_separation 1.0 cp_m could have fired on all of c0, but its
    # fewest hits still miss the bar, so the verdict is not established.
    aj["classes"][0]["best_separation"] = 1.0
    aj["classes"][0]["best_hits"] = n
    aj["checkpoints"][0]["detection"] = [n, n]
    aj["classes"][0]["covering_checkpoints"] = ["cpa", "cpm"]    # cpa covers on n of n
    why = _reasons(aj)
    assert len(why) == 1 and "caught by cpm" in why[0] and "not met at the lower end" in why[0], why


def test_a_claimer_cannot_have_more_hits_than_the_best_separation_allows():
    from deadcheck.recompute import _hits_range
    w = _capped(0.750049, [0, 3], 6, 8, 9, 16)
    # cp_m's counts allow 1 to 8 hits on c0; with the same false alarms, 7
    # would beat best_separation 0.75 and 6 ties it (a tie goes to more hits,
    # so more than best_hits at a tie is excluded too).
    assert _hits_range(w["checkpoints"], w["checkpoints"][1], w["classes"][0]) == (1, 6)
    # A worse false-alarm rate leaves room: 8/8 - 1/3 is below 0.75.
    w["checkpoints"][1]["false_alarms"] = [1, 3]
    assert _hits_range(w["checkpoints"], w["checkpoints"][1], w["classes"][0]) == (1, 8)


def test_a_tie_at_more_hits_than_best_hits_is_excluded():
    # cpa fired on 6 of 8 with no false alarms (0.75). cpm on 7 of 8 with 1
    # false alarm in 8 would tie it exactly, and assay keeps the tie with
    # more hits, so cpm cannot have had 7.
    from deadcheck.recompute import _hits_range
    w = _capped(0.7, [1, 8], 6, 8, 9, 16)
    w["checkpoints"][0]["false_alarms"] = [0, 8]
    assert _hits_range(w["checkpoints"], w["checkpoints"][1], w["classes"][0]) == (1, 6)


def test_a_claimer_whose_fewest_hits_beat_the_best_is_refused(tmp_path):
    # cpm fired on all 16 of its target specimens, so at least 8 of c0's 8:
    # separation 1.0, above the recorded best 0.75.
    aj = _capped(0.7, [0, 3], 6, 8, 16, 16)
    for c in aj["classes"]:
        c["claimed"] = True
    aj["checkpoints"][0]["off_target"] = [0, 8]
    bad = []
    from deadcheck.recompute import _count_ties
    _count_ties(aj, aj["policy"], bad)
    assert any("counts give it at least 8 hits" in b for b in bad), bad


def test_a_named_covering_checkpoint_that_fails_the_stated_rule_is_refused():
    # cp1 is a sole-present-target claimer with false alarms 2/6 = 1/3,
    # above the stated 0.3333333333333333 in exact arithmetic; cp0 covers.
    pol = {"min_separation": 0.6666666666666666, "max_false_alarm_rate": 0.3333333333333333}
    aj = {"policy": pol, "classes": [
        {"defect_class": "c0", "n_specimens": 5, "best_hits": 5, "best_separation": 1.0,
         "covered": True, "covering_checkpoints": ["cp0"]}],
        "checkpoints": [
        {"checkpoint_id": "cp0", "targets": ["c0"], "detection": [5, 5],
         "false_alarms": [0, 6], "off_target": [0, 0]},
        {"checkpoint_id": "cp1", "targets": ["c0", "zz"], "detection": [5, 5],
         "false_alarms": [2, 6], "off_target": [0, 0]}]}
    assert uncaught_under_stated_policy(aj) == []
    aj["classes"][0]["covering_checkpoints"] = ["cp0", "cp1"]
    assert uncaught_under_stated_policy(aj) == ["c0"]
    # 1/6 against a stated 0.16666666666666666
    aj["policy"] = {"min_separation": 0.5, "max_false_alarm_rate": 0.16666666666666666}
    aj["checkpoints"][1]["false_alarms"] = [1, 6]
    assert uncaught_under_stated_policy(aj) == ["c0"]
    aj["checkpoints"][1]["false_alarms"] = [0, 6]
    assert uncaught_under_stated_policy(aj) == []


def test_a_copy_without_the_agreement_key_is_a_duplicate(tmp_path):
    a = synth(3, n=10, covered=(0,))
    b = copy.deepcopy(a)
    del b["agreement"], b["schema"]
    rows = build([seal(tmp_path, "a", a), seal(tmp_path, "b", b)]).rows
    assert rows[1].duplicate_of == "a"


def test_a_probe_listing_a_class_twice_is_refused(tmp_path):
    aj = synth(3, probe_cover=(0,))
    aj["calibration"]["probes"][0]["covered_classes"] = ["c000", "c000"]
    code, report = check(seal(tmp_path, "p", aj))
    assert code == 1 and "lists a class more than once" in report, report


def test_a_class_is_forced_caught_only_when_every_possible_producer_covers():
    # x: cp_s (x only) fired on 6 of 10 with 33334 false alarms in 100000,
    # over the cap; cp_m (x and y) may also have 6 hits on x, and at 33333
    # would cover. Both round to best_separation 0.2667, so either could have
    # produced it, and not caught is a possible honest record.
    from deadcheck.recompute import _count_ties
    pol = {"min_separation": 0.2, "max_false_alarm_rate": 0.33333}
    aj = {"classes": [
        {"defect_class": "x", "n_specimens": 10, "best_hits": 6, "best_separation": 0.2667,
         "covered": False, "claimed": True, "covering_checkpoints": []},
        {"defect_class": "y", "n_specimens": 10, "best_hits": 7, "best_separation": 0.3667,
         "covered": True, "claimed": True, "covering_checkpoints": ["cp_m"]}],
        "checkpoints": [
        {"checkpoint_id": "cp_m", "targets": ["x", "y"], "detection": [12, 20],
         "false_alarms": [33333, 100000], "off_target": [0, 0]},
        {"checkpoint_id": "cp_s", "targets": ["x"], "detection": [6, 10],
         "false_alarms": [33334, 100000], "off_target": [0, 10]}]}
    bad = []
    _count_ties(aj, pol, bad)
    assert not any(b.startswith("class x") for b in bad), bad
    aj["checkpoints"][1]["false_alarms"] = [33333, 100000]     # now both cover
    bad = []
    _count_ties(aj, pol, bad)
    assert any("covers this class on every claimer" in b for b in bad), bad


def test_best_hits_outside_its_only_claimers_counts_is_refused(tmp_path):
    aj = synth(1, n=10, covered=(0,))
    aj["classes"][0].update(best_hits=9, best_separation=0.9)
    code, report = check(seal(tmp_path, "b", restamp(aj)))
    assert code == 1 and "best_hits 9 is the hits of cp_c000, whose counts allow 10 to 10" in report, report


def test_a_verdict_provable_only_jointly_is_refused_with_a_truthful_message(tmp_path):
    # Two checkpoints each targeting c0 and c1, disjoint classes of 2. Jointly
    # the counts pin every hit (c0's best_hits 2 can only be cp1's, and the
    # classes are disjoint), and the stated verdicts are true. deadcheck bounds
    # each checkpoint and class pair separately, so it refuses; the message
    # must say only that it could not establish the verdict from those bounds.
    specs = [(f"k{j}", "clean", ()) for j in range(4)] + [
        ("s0", "FB", ("c0",)), ("s1", "FB", ("c0",)),
        ("s2", "FA", ("c1",)), ("s3", "zz", ("c1",))]
    aj = from_rubric(specs, [("cp0", ("c0", "c1"), "FA"), ("cp1", ("c0", "c1"), "FB")],
                     (0.5, 0.0))
    code, report = check(seal(tmp_path, "joint", aj))
    assert code == 1 and report.startswith("NOT ESTABLISHED"), report
    lines = [l.strip() for l in report.splitlines()[1:] if "recorded as" in l]
    assert lines and all("deadcheck could not establish this verdict from "
                         "per-class bounds" in l for l in lines), report
    assert any("(checkpoint cp0, class c1)" in l for l in lines), report
    for phrase in ("may hold", "cannot be checked", "may meet", "which allow"):
        assert phrase not in report, report


def _disjoint_pair(policy, hits_c0, hits_c1):
    """One checkpoint over two disjoint classes of 10, no false alarms (clean
    specimens never fire): c0 fires on hits_c0 of its 10, c1 on hits_c1."""
    specs = [(f"k{j}", "z", ()) for j in range(10)]
    specs += [(f"a{j}", "FX" if j < hits_c0 else "z", ("c0",)) for j in range(10)]
    specs += [(f"b{j}", "FX" if j < hits_c1 else "z", ("c1",)) for j in range(10)]
    return from_rubric(specs, [("cp0", ("c0", "c1"), "FX")], policy)


def _zero_row(aj, cls):
    f = copy.deepcopy(aj)
    c = next(x for x in f["classes"] if x["defect_class"] == cls)
    c.update(best_hits=0, best_separation=0.0, covered=False, covering_checkpoints=[],
             covered_n=0, uncovered_n=1)
    f["residual"] = sorted(x["defect_class"] for x in f["classes"] if not x["covered"])
    fix_power(f)
    return f


def test_a_zero_hit_row_cannot_hide_a_caught_class(tmp_path):
    # cp0 fired on 10 of 20 target specimens; c0 is pinned at 2, the classes
    # are disjoint, so its hits on c1 are exactly 8 and c1 is caught. Editing
    # c1 to 0 hits at 0.0 and "not caught" leaves the checkpoint with 2 hits
    # in its class rows against 10 fired.
    aj = _disjoint_pair((0.5, 0.0), 2, 8)
    assert recompute(aj) == []
    forged = _zero_row(aj, "c1")
    code, report = check(seal(tmp_path, "forged", forged))
    assert code == 1 and "its class rows account for at most 2" in report, report


def test_a_zero_hit_row_cannot_flip_a_supported_verdict(tmp_path):
    aj = _disjoint_pair((0.5, 0.3), 4, 6)
    assert recompute(aj) == []
    code, report = check(seal(tmp_path, "forged", _zero_row(aj, "c1")))
    assert code == 1 and "its class rows account for at most 4" in report, report


def test_an_honest_zero_hit_row_is_still_accepted(tmp_path):
    # Both rows really are 0 hits at 0.0 (nothing fires on either class).
    aj = _disjoint_pair((0.5, 0.0), 0, 0)
    assert [c["best_hits"] for c in aj["classes"]] == [0, 0]
    assert check(seal(tmp_path, "zero", aj))[0] == 0


def test_the_tie_message_says_equal_not_above():
    # cp1 targets a alone and fired on 1 of 2 (separation 0.5); cp2 targets a
    # and b and fired on 4 of 4 with 2 false alarms in 4, so on class a it has
    # at least 2 hits, separation exactly 0.5, with more hits than the
    # recorded best_hits 1. That is a tie, not a higher separation.
    specs = [("k0", "QX", ()), ("k1", "QX", ()), ("k2", "z", ()), ("k3", "z", ()),
             ("a0", "PX QX", ("a",)), ("a1", "QX", ("a",)),
             ("b0", "QX", ("b",)), ("b1", "QX", ("b",))]
    aj = from_rubric(specs, [("cp1", ("a",), "PX"), ("cp2", ("a", "b"), "QX")], (0.5, 0.0))
    assert recompute(aj) == []
    aj["classes"][0]["best_hits"] = 1
    fix_power(aj)
    msgs = [m for m in recompute(aj) if "at least 2 hits" in m]
    assert len(msgs) == 1, recompute(aj)
    assert "separation equal to the highest" in msgs[0] and "with more hits than best_hits 1" in msgs[0], msgs
    assert "separation above" not in msgs[0], msgs


def test_a_strictly_higher_separation_message_says_above():
    specs = [("k0", "QX", ()), ("k1", "QX", ()), ("k2", "z", ()), ("k3", "z", ()),
             ("a0", "PX QX", ("a",)), ("a1", "QX", ("a",)),
             ("b0", "QX", ("b",)), ("b1", "QX", ("b",))]
    aj = from_rubric(specs, [("cp1", ("a",), "PX"), ("cp2", ("a", "b"), "QX")], (0.5, 0.0))
    # best_hits 0 at 0.0 for a, yet cp1 fired on 1 of its 2 with no false alarms
    aj["classes"][0].update(best_hits=0, best_separation=0.0)
    fix_power(aj)
    msgs = [m for m in recompute(aj) if "at least" in m and "hits," in m]
    assert msgs and all("a separation above the highest" in m for m in msgs), recompute(aj)


def test_the_hit_search_starts_high_enough_for_float_rounding():
    # 2/3 - 1/7 + 1/7 is just under 2 in binary64, so a search that starts at
    # floor((top + fa) * n) would drop the 2 hits that tie the best.
    import math
    n, h0, fa = 3, 2, [1, 7]
    top = h0 / n - fa[0] / fa[1]
    assert math.floor((top + fa[0] / fa[1]) * n) < h0
    cps = [{"checkpoint_id": "cp_best", "targets": ["c0"], "detection": [2, 3],
            "false_alarms": fa, "off_target": [0, 0]},
           {"checkpoint_id": "cp_m", "targets": ["c0", "d"], "detection": [3, 6],
            "false_alarms": fa, "off_target": [0, 0]}]
    c = {"defect_class": "c0", "n_specimens": n, "best_hits": h0,
         "best_separation": round(top, 4)}
    assert _hits_range(cps, cps[1], c) == (0, 2)
