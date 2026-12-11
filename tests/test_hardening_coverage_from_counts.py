"""Coverage decided from the integer counts
with assay.py's comparison and no tolerance, the legacy page judged by what
it prints (double rounding), index.json carries unrounded and exact
values, the board policy column prints exact values, duplicates keyed
on canonical assay.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_hardening_rounding_notices_duplicates import seal, synth  # noqa: E402
from deadcheck.certificate import ARTIFACT, _legacy_ok, _render_v1, render  # noqa: E402
from deadcheck.power import wilson  # noqa: E402
from deadcheck.recompute import check  # noqa: E402
from deadcheck.registry import build, index_json, render_markdown  # noqa: E402


def fix_power(aj):
    t = aj["policy"]["min_separation"]
    rows, up = [], []
    for c in aj["classes"]:
        lo, hi = wilson(c["best_hits"], c["n_specimens"])
        conc = lo >= t if c["covered"] else hi < t
        rows.append({"defect_class": c["defect_class"], "n": c["n_specimens"],
                     "hits": c["best_hits"], "lo": round(lo, 4), "hi": round(hi, 4),
                     "conclusive": conc})
        if not conc:
            up.append(c["defect_class"])
    aj["power"] = {"threshold": t, "underpowered": up, "classes": rows}
    return aj


def _ok(tmp_path, name, aj):
    d = seal(tmp_path, name, aj)
    return check(d)


# ------------------------------------------------------------------

def fa_tol_aj():
    """c000 covered by a checkpoint that false-alarms 1/20000 under fa <= 0.
    Every rounded field rounds the same as the honest bundle."""
    aj = synth(3, n=10)
    for cp in aj["checkpoints"]:
        cp["false_alarms"] = [0, 20000]
    aj["checkpoints"][0]["false_alarms"] = [1, 20000]
    aj["checkpoints"][0]["separation"] = round(1 - 1 / 20000, 4)
    aj["classes"][0]["best_separation"] = round(1 - 1 / 20000, 4)
    return aj


def test_a_covering_checkpoint_over_the_false_alarm_policy_is_refused(tmp_path):
    code, report = _ok(tmp_path, "fa", fa_tol_aj())
    assert code == 1, report
    assert "above policy max_false_alarm_rate" in report, report


def test_the_same_bundle_with_zero_false_alarms_passes(tmp_path):
    aj = synth(3, n=10)
    for cp in aj["checkpoints"]:
        cp["false_alarms"] = [0, 20000]
    code, report = _ok(tmp_path, "fa0", aj)
    assert code == 0, report


def sep_tol_aj(hits=9999, n=20000):
    """c000 covered with hits / n just under min_separation 0.5."""
    aj = synth(3, n=10)
    c, cp = aj["classes"][0], aj["checkpoints"][0]
    D = n + 20
    c["n_specimens"], c["best_hits"] = n, hits
    c["best_separation"] = round(hits / n, 4)
    cp["detection"] = [hits, n]
    cp["separation"] = round(hits / n, 4)
    for k in aj["checkpoints"]:
        k["off_target"] = [0, D - k["detection"][1]]
    caught = sum(x["best_hits"] for x in aj["classes"])
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = caught, D - caught
    return fix_power(aj)


def test_a_covered_class_with_separation_under_the_policy_is_refused(tmp_path):
    code, report = _ok(tmp_path, "sep", sep_tol_aj())
    assert code == 1, report
    assert "min_separation" in report, report


def test_exactly_at_the_policy_is_covered_and_passes(tmp_path):
    code, report = _ok(tmp_path, "sep_ok", sep_tol_aj(hits=10000))
    assert code == 0, report


def test_best_separation_inside_the_old_tolerance_is_refused(tmp_path):
    aj = synth(3, n=10)
    aj["classes"][0]["best_separation"] = 0.99992    # counts give 1.0
    code, report = _ok(tmp_path, "bs", aj)
    assert code == 1 and "best_separation" in report, report


def test_a_covered_class_with_best_separation_under_the_rounded_policy_is_refused(tmp_path):
    # The covering checkpoint (exactly 0.5) is real; a second claimer is
    # recorded as best at 0.4999, which the counts can produce, but a covered
    # class cannot have a best below round(min_separation, 4).
    aj = sep_tol_aj(hits=10000)
    n = 20000
    cp2 = dict(aj["checkpoints"][0], checkpoint_id="cp_second",
               detection=[9998, n], separation=round(9998 / n, 4))
    aj["checkpoints"].append(cp2)
    aj["classes"][0]["best_hits"] = 9998
    aj["classes"][0]["best_separation"] = round(9998 / n, 4)
    code, report = _ok(tmp_path, "bs2", fix_power(aj))
    assert code == 1, report
    assert "below policy min_separation" in report or "best_separation" in report, report


def test_checkpoint_separation_is_the_exact_rounded_value(tmp_path):
    aj = synth(3, n=10)
    aj["checkpoints"][0]["separation"] = 0.99995
    code, report = _ok(tmp_path, "cps", aj)
    assert code == 1 and "separation recorded" in report, report


def test_power_threshold_and_interval_are_exact(tmp_path):
    aj = synth(3, n=10)
    aj["power"]["threshold"] = 0.50005
    code, report = _ok(tmp_path, "thr", aj)
    assert code == 1 and "power threshold" in report, report
    aj = synth(3, n=10)
    aj["power"]["classes"][0]["lo"] = round(aj["power"]["classes"][0]["lo"] + 5e-5, 5)
    code, report = _ok(tmp_path, "lo", aj)
    assert code == 1 and "lo/hi" in report, report


# ------------------------------------------------------------------

def test_a_one_in_199_evasion_on_the_old_page_is_refused(tmp_path):
    aj = synth(1, n=199)
    aj["attack"]["evaded"] = [{"specimen_id": "s1", "evasion_ids": ["x"]}]
    aj["attack"]["evasion_rate"] = round(1 / 199, 4)
    assert f"{aj['attack']['evasion_rate']:.0%}" == "0%"
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "old_ev199", aj, page=_render_v1(aj))
    assert "**0%** can be hidden" in (d / "CERTIFICATE.md").read_text()
    code, report = check(d)
    assert code == 1 and "CERTIFICATE.md does not match" in report, report
    # the current page says 1% and passes
    d2 = seal(tmp_path, "cur_ev199", aj)
    assert "**1%**" in (d2 / "CERTIFICATE.md").read_text()
    assert check(d2)[0] == 0


def test_a_floor_the_old_page_prints_one_point_off_is_refused(tmp_path):
    aj = synth(103, n=2, probe_cover=range(17))     # 17/103 -> 0.165 -> 16%
    assert f"{aj['calibration']['floor']:.0%}" != f"{17 / 103:.0%}"
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "old_floor", aj, page=_render_v1(aj))
    assert check(d)[0] == 1


def test_an_earned_figure_the_old_page_prints_one_point_off_is_refused(tmp_path):
    aj = synth(9, n=10, probe_cover=(0,), covered=(0, 1))   # old 13%, derived 12%
    old = _render_v1(aj)
    assert "earned figure is 13%" in old
    assert "earned figure is 12%" in render(aj)
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "old_earned", aj, page=old)
    assert check(d)[0] == 1


def test_an_old_page_that_prints_the_derived_figures_is_still_accepted(tmp_path):
    aj = synth(3, n=10)
    assert _legacy_ok(aj)
    d = seal(tmp_path, "old_ok", aj, page=_render_v1(aj))
    assert check(d)[0] == 0
    # -0% for an earned 0 is the same reading as 0%, not a mismatch
    aj = synth(3, n=10, probe_cover=(0, 1), covered=(0, 1))
    assert "earned figure is -0%" in _render_v1(aj)
    assert _legacy_ok(aj)


# ------------------------------------------------------------------

def test_index_json_never_writes_a_real_evasion_as_zero(tmp_path):
    aj = synth(1, n=20001)
    aj["attack"]["evaded"] = [{"specimen_id": "s1", "evasion_ids": ["x"]}]
    aj["attack"]["evasion_rate"] = round(1 / 20001, 4)
    assert aj["attack"]["evasion_rate"] == 0.0
    d = seal(tmp_path, "ev", fix_power(aj))
    row = index_json(build([d]))["rows"][0]
    assert row["evasion_rate"] == 1 / 20001 and row["evasion_rate"] > 0
    assert (row["evaded"], row["n_caught"]) == (1, 20001)


def test_index_json_floor_and_coverage_are_unrounded_with_exact_fractions(tmp_path):
    aj = synth(20001, n=1, probe_cover=(0,), covered=(0,))
    d = seal(tmp_path, "fl", aj)
    row = index_json(build([d]))["rows"][0]
    assert row["floor"] == 1 / 20001 and row["floor_exact"] == [1, 20001]
    assert row["coverage"] == 1 / 20001 and (row["covered"], row["classes"]) == (1, 20001)
    assert row["earned"] == 0.0
    json.dumps(row, allow_nan=False)


# ------------------------------------------------------------------

def test_the_policy_column_prints_the_exact_policy(tmp_path):
    aj = synth(3, n=10)
    aj["policy"]["min_separation"] = 0.49999951
    d = seal(tmp_path, "pol", fix_power(aj))
    md = render_markdown(build([d]))
    assert "sep >= 0.49999951, fa <= 0.0" in md, md
    assert "sep >= 0.5," not in md


# ------------------------------------------------------------------

def test_reformatted_bytes_differ_but_the_canonical_key_matches(tmp_path):
    from test_hardening_rounding_notices_duplicates import _sha, PROJECTIONS, _project, manifest_for  # noqa: 
    aj = synth(3, n=10)
    a = seal(tmp_path, "a_orig", aj)
    d = tmp_path / "b_reformat"
    d.mkdir()
    (d / ARTIFACT).write_text(json.dumps(aj, indent=3) + "\n")
    for f, p in PROJECTIONS.items():
        (d / f).write_text(json.dumps(_project(aj, p), indent=1, sort_keys=True) + "\n")
    (d / "CERTIFICATE.md").write_text(render(aj, True))
    ev = [{"path": p.name, "sha256": _sha(p)} for p in sorted(d.iterdir())]
    man = manifest_for(aj, commit="1234567", pinned=True, issuer="egnaro9/deadcheck",
                       assay_sha256=_sha(d / ARTIFACT), evidence=ev)
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    assert check(d)[0] == 0
    reg = build([a, d])
    rows = {r.path: r for r in reg.rows}
    assert rows["a_orig"].assay_sha256 != rows["b_reformat"].assay_sha256
    assert rows["a_orig"].canonical_sha256 == rows["b_reformat"].canonical_sha256
    assert rows["b_reformat"].duplicate_of == "a_orig"
    ij = {r["path"]: r for r in index_json(reg)["rows"]}
    assert ij["b_reformat"]["assay_canonical_sha256"] == rows["a_orig"].canonical_sha256


def test_different_measurements_are_not_duplicates(tmp_path):
    a = seal(tmp_path, "a", synth(3, n=10))
    b = seal(tmp_path, "b", synth(3, n=11))
    reg = build([a, b])
    assert all(not r.duplicate_of for r in reg.rows)


# ---------------------------------------------------------------- boundaries

def _multi_aj(bh, bs):
    """cp_c000 claims c000 and c001 with detection 15/20, so c000's hits are
    only bounded (5..10), not pinned."""
    aj = synth(3, n=10)
    cp = aj["checkpoints"][0]
    cp["targets"] = ["c000", "c001"]
    cp["detection"] = [15, 20]
    cp["separation"] = round(15 / 20, 4)
    D = 30
    cp["off_target"] = [0, D - 20]
    c0, c1 = aj["classes"][0], aj["classes"][1]
    c0["best_hits"], c0["best_separation"] = bh, bs
    c1["covering_checkpoints"] = sorted(["cp_c000", "cp_c001"])
    caught = sum(c["best_hits"] for c in aj["classes"])
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = caught, D - caught
    return fix_power(aj)


def test_a_bounded_claimer_with_its_honest_rounded_best_passes(tmp_path):
    code, report = _ok(tmp_path, "multi_ok", _multi_aj(8, 0.8))
    assert code == 0, report


def test_best_separation_must_be_the_rounded_value_of_best_hits(tmp_path):
    # 0.805 lies inside every bound, but 8 hits of 10 give 0.8, not 0.805.
    code, report = _ok(tmp_path, "multi_bad", _multi_aj(8, 0.805))
    assert code == 1 and "best_hits 8 with best_separation" in report, report


def test_power_hi_is_exact(tmp_path):
    aj = synth(3, n=10)
    aj["power"]["classes"][0]["hi"] = round(aj["power"]["classes"][0]["hi"] - 5e-5, 5)
    code, report = _ok(tmp_path, "hi", aj)
    assert code == 1 and "lo/hi" in report, report


def test_a_claimer_just_under_the_separation_policy_is_not_required_to_cover(tmp_path):
    aj = synth(3, n=200, covered=(1, 2))
    c, cp = aj["classes"][0], aj["checkpoints"][0]
    c["best_hits"], c["best_separation"] = 99, round(99 / 200, 4)
    cp["detection"], cp["separation"] = [99, 200], round(99 / 200, 4)
    cp["decoration"], cp["decoration_n"] = False, 0
    caught = sum(x["best_hits"] for x in aj["classes"])
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = caught, 600 - caught
    code, report = _ok(tmp_path, "under", fix_power(aj))
    assert code == 0, report


def test_a_claimer_just_over_the_false_alarm_policy_is_not_required_to_cover(tmp_path):
    aj = synth(3, n=10, covered=(1, 2))
    c, cp = aj["classes"][0], aj["checkpoints"][0]
    for k in aj["checkpoints"]:
        k["false_alarms"] = [0, 200]
    cp["detection"], cp["false_alarms"] = [10, 10], [1, 200]
    cp["decoration"], cp["decoration_n"] = False, 0
    cp["separation"] = round(1 - 1 / 200, 4)
    c["best_hits"], c["best_separation"] = 10, round(1 - 1 / 200, 4)
    caught = sum(x["best_hits"] for x in aj["classes"])
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = caught, 30 - caught
    code, report = _ok(tmp_path, "overfa", fix_power(aj))
    assert code == 0, report


def test_a_covered_class_cannot_record_a_best_below_the_rounded_policy(tmp_path):
    # cp_wide (c000 and c001, 240/400) is named covering c000, which the
    # counts allow; cp_c000 (99/200) is recorded as the best at 0.495. assay
    # picks the max, so a covered class has best >= min_separation, and 0.495
    # (inside 0.01 of the policy) is refused.
    aj = synth(3, n=200)
    cpb = aj["checkpoints"][0]
    cpb["detection"], cpb["separation"] = [99, 200], 0.495
    wide = dict(cpb, checkpoint_id="cp_wide", targets=["c000", "c001"],
                detection=[240, 400], separation=0.6, off_target=[0, 200])
    aj["checkpoints"].append(wide)
    c0 = aj["classes"][0]
    c0["best_hits"], c0["best_separation"] = 99, 0.495
    c0["covering_checkpoints"] = ["cp_wide"]
    caught = sum(c["best_hits"] for c in aj["classes"])
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = caught, 600 - caught
    code, report = _ok(tmp_path, "below", fix_power(aj))
    assert code == 1, report
    assert "below policy min_separation" in report, report
