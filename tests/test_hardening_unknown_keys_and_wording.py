"""Unknown keys refused at every nesting level, the legacy note and
control_policy say only what is true, and hostile bundles at the edge of
each guard."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from bundles import full_aj, seal, synth  # noqa: E402
from test_hardening_coverage_from_counts import fix_power  # noqa: E402
from deadcheck.certificate import ARTIFACT, render  # noqa: E402
from deadcheck.power import wilson  # noqa: E402
from deadcheck.recompute import KNOWN_KEYS, check, unknown_keys  # noqa: E402
from deadcheck.registry import _canonical_sha256, build, index_json, render_markdown  # noqa: E402

REL = ROOT / "tests" / "fixtures" / "release_v0_1_0"


def test_the_base_bundle_with_every_level_passes(tmp_path):
    aj = full_aj()
    assert unknown_keys(aj) == []
    code, report = check(seal(tmp_path, "base", aj))
    assert code == 0, report


PLACES = {
    "top": lambda a: a,
    "classes": lambda a: a["classes"][0],
    "checkpoints": lambda a: a["checkpoints"][0],
    "calibration": lambda a: a["calibration"],
    "probes": lambda a: a["calibration"]["probes"][0],
    "attack": lambda a: a["attack"],
    "evaded": lambda a: a["attack"]["evaded"][0],
    "agreement": lambda a: a["agreement"][0],
    "policy": lambda a: a["policy"],
    "power": lambda a: a["power"],
    "power.classes": lambda a: a["power"]["classes"][0],
}


@pytest.mark.parametrize("where", sorted(PLACES))
def test_an_unknown_key_at_any_level_is_refused(tmp_path, where):
    aj = full_aj()
    PLACES[where](aj)["note"] = "independent replication"
    code, report = check(seal(tmp_path, "extra", aj))
    assert code == 1 and "note is a key deadcheck does not write" in report, report
    assert unknown_keys(aj) and unknown_keys(aj)[0].endswith("note")


def test_the_known_key_table_covers_every_level_deadcheck_writes():
    seen = set()
    aj = full_aj()

    def walk(x, path):
        if isinstance(x, dict):
            seen.add(path)
            for k, v in x.items():
                walk(v, f"{path}.{k}" if path else k)
        elif isinstance(x, list):
            for v in x:
                walk(v, path + "[]")
    walk(aj, "")
    assert seen <= set(KNOWN_KEYS), seen - set(KNOWN_KEYS)
    for d in sorted(p for p in REL.iterdir() if p.is_dir()):
        assert unknown_keys(json.loads((d / ARTIFACT).read_text())) == [], d


def test_the_duplicate_key_ignores_unknown_keys_at_every_level():
    # defence in depth: even if recompute is bypassed, the key is the same
    a = full_aj()
    for where in PLACES:
        b = copy.deepcopy(a)
        PLACES[where](b)["note"] = "x"
        assert _canonical_sha256(a) == _canonical_sha256(b), where


def test_reordered_evasion_ids_and_agreement_rows_are_one_measurement():
    a = full_aj()
    b = copy.deepcopy(a)
    b["attack"]["evaded"][0]["evasion_ids"].reverse()
    assert _canonical_sha256(a) == _canonical_sha256(b)


def _renamed_pair(tmp_path, edit):
    base = synth(3, n=10, covered=(0,))
    a = seal(tmp_path, "a_orig", base)
    b = copy.deepcopy(base)
    edit(b)
    d = seal(tmp_path, "b_renamed", b)
    assert check(d)[0] == 0
    reg = build([a, d])
    assert not reg.rejected
    return reg, {r.path: r for r in reg.rows}


def test_a_renamed_copy_with_one_changed_count_is_not_a_duplicate(tmp_path):
    def edit(a):
        a["rubric_id"] = "other_rubric"
        a["classes"][0]["best_hits"] = 9
        a["classes"][0]["best_separation"] = 0.9
        a["checkpoints"][0]["detection"] = [9, 10]
        a["checkpoints"][0]["separation"] = 0.9
        a["attack"]["n_caught"] -= 1
        a["attack"]["n_uncaught"] += 1
        fix_power(a)
    reg, rows = _renamed_pair(tmp_path, edit)
    assert not rows["b_renamed"].duplicate_of


# ------------------------------------------------------------------

def uncal_lax_aj():
    aj = synth(3, n=10, probe_cover=(0,))
    aj["policy"] = {"min_separation": 0.3, "max_false_alarm_rate": 0.25}
    return fix_power(aj)


def test_the_legacy_note_names_where_each_missing_notice_is_carried(tmp_path):
    aj = uncal_lax_aj()
    aj["rubric_kind"] = "calibration"
    from deadcheck.certificate import _render_v1
    d = seal(tmp_path, "v1", aj, page=_render_v1(aj))
    code, report = check(d)
    assert code == 0, report
    note = report[report.index("legacy page"):]
    assert "vac.json and the board do" not in report
    assert "fixture: a vac.json limitation, and the board" in note
    assert "uncalibrated: the board and index.json; vac.json shows only the floor" in note
    assert "non-default-policy: the board, index.json and assay.json; vac.json does not state it" in note


def test_what_the_note_says_vac_json_carries_is_what_it_carries(tmp_path):
    aj = uncal_lax_aj()
    aj["rubric_kind"] = "calibration"
    d = seal(tmp_path, "cal", aj)
    man = json.loads((d / "vac.json").read_text())
    lims = " ".join(man["claim"]["limitations"])
    assert "CALIBRATION FIXTURE" in lims                      # fixture: carried
    assert "UNCALIBRATED" not in json.dumps(man)              # uncalibrated: not carried
    assert "0.25" not in json.dumps(man) and "0.3" not in man["claim"]["capability"]
    assert "floor 33%" in man["claim"]["capability"]          # only the floor is


def test_a_new_vac_json_does_not_claim_a_refusal_that_did_not_happen(tmp_path):
    d = seal(tmp_path, "uncal", uncal_lax_aj())
    man = json.loads((d / "vac.json").read_text())
    text = man["protocol"]["control_policy"]
    assert "this certificate is refused when the floor is nonzero" not in text
    assert "unless the issuer passes allow_uncalibrated" in text
    assert "was not refused" in text
    assert check(d)[0] == 0


def test_an_issued_manifest_with_the_old_control_policy_wording_still_verifies():
    old = "this certificate is refused when the floor is nonzero"
    n = 0
    for d in sorted(p for p in REL.iterdir() if p.is_dir()):
        man = json.loads((d / "vac.json").read_text())
        assert old in man["protocol"]["control_policy"]
        assert check(d)[0] == 0, d
        n += 1
    assert n >= 4


def test_unknown_control_policy_wording_is_still_a_discrepancy(tmp_path):
    def edit(man):
        man["protocol"]["control_policy"] += " Trust me."
    d = seal(tmp_path, "cp", synth(3, n=10), man_edit=edit)
    code, report = check(d)
    assert code == 1, report


# ------------------------------------------------------------------
# Hostile bundles at the edge of each guard; each must be refused.

def bundle(name, classes, cps, pol):
    aj = {"schema": 1, "rubric_id": "r_" + name, "rubric_kind": "subject",
          "specimen_set_id": "s_" + name, "material_sha": "0123456789abcdef",
          "policy": pol, "classes": [], "checkpoints": [], "agreement": [],
          "attack": None}
    for cid, t, det, fa, off in cps:
        s = (det[0] / det[1] if det[1] else 0.0) - fa[0] / fa[1]
        aj["checkpoints"].append({
            "checkpoint_id": cid, "targets": t, "detection": det, "false_alarms": fa,
            "off_target": off, "separation": round(s, 4), "decoration": s <= 0,
            "decoration_n": int(s <= 0), "untested": det[1] == 0})
    for nm, n, cov, covering, bh, bs in classes:
        aj["classes"].append({
            "defect_class": nm, "n_specimens": n, "covered": cov, "covered_n": int(cov),
            "uncovered_n": int(not cov), "claimed": True, "best_separation": bs,
            "best_hits": bh, "covering_checkpoints": covering})
    aj["residual"] = [c["defect_class"] for c in aj["classes"] if not c["covered"]]
    aj["undeclared_classes"], aj["unmeasured_targets"] = [], []
    aj["calibration"] = {"floor": 0.0, "difficulty": 1.0, "best_probe": "coin",
                         "cheap_classes": [],
                         "probes": [{"probe_id": "coin", "coverage": 0.0,
                                     "covered_classes": []}]}
    t = pol["min_separation"]
    up, rows = [], []
    for c in aj["classes"]:
        lo, hi = wilson(c["best_hits"], c["n_specimens"])
        conc = lo >= t if c["covered"] else hi < t
        if not conc:
            up.append(c["defect_class"])
        rows.append({"defect_class": c["defect_class"], "n": c["n_specimens"],
                     "hits": c["best_hits"], "lo": round(lo, 4), "hi": round(hi, 4),
                     "conclusive": conc})
    aj["power"] = {"threshold": t, "underpowered": up, "classes": rows}
    return aj


def _bare(tmp_path, name, aj):
    p = tmp_path / f"{name}.json"
    p.write_text(json.dumps(aj))
    return check(p)


P5 = {"min_separation": 0.5, "max_false_alarm_rate": 0.0}


def test_a_float_separation_just_under_the_bar_is_not_covered(tmp_path):
    # 7/10 - 4/10 is 0.29999999999999993 in floats, under a 0.3 bar
    aj = bundle("m04", [("a", 10, True, ["cp"], 7, 0.3)],
                [("cp", ["a"], [7, 10], [4, 10], [0, 0])],
                {"min_separation": 0.3, "max_false_alarm_rate": 0.5})
    code, report = _bare(tmp_path, "m04", aj)
    assert code == 1 and "below policy min_separation" in report, report


def test_two_disjoint_classes_cannot_both_be_covered_by_too_few_detections(tmp_path):
    aj = bundle("m08", [("a", 2, True, ["cp"], 1, 0.5), ("b", 2, True, ["cp"], 1, 0.5)],
                [("cp", ["a", "b"], [1, 4], [0, 3], [0, 0])], P5)
    code, report = _bare(tmp_path, "m08", aj)
    assert code == 1, report


def test_min_hits_to_cover_is_not_relaxed_by_one(tmp_path):
    aj = bundle("m22", [("a", 4, True, ["cp1"], 2, 0.5), ("b", 4, True, ["cp1"], 2, 0.5)],
                [("cp1", ["a", "b"], [3, 8], [0, 3], [0, 0]),
                 ("cp2", ["a"], [0, 4], [0, 3], [0, 4])], P5)
    code, report = _bare(tmp_path, "m22", aj)
    assert code == 1, report


def test_best_separation_one_tenth_of_a_point_off_best_hits_is_refused(tmp_path):
    aj = bundle("m11", [("a", 10, False, [], 5, 0.4999), ("b", 10, False, [], 0, 0.0)],
                [("cp", ["a", "b"], [5, 20], [0, 3], [0, 0])],
                {"min_separation": 0.6, "max_false_alarm_rate": 0.0})
    code, report = _bare(tmp_path, "m11", aj)
    assert code == 1 and "best_hits 5 with best_separation" in report, report


def test_more_defective_specimens_than_the_class_rows_hold_is_refused(tmp_path):
    aj = bundle("m18", [("a", 10, True, ["cp"], 6, 0.6)],
                [("cp", ["a"], [6, 10], [0, 3], [0, 1])], P5)
    code, report = _bare(tmp_path, "m18", aj)
    assert code == 1 and "more than the class rows account for" in report, report


def test_a_covering_checkpoint_one_part_in_1e10_over_the_false_alarm_cap(tmp_path):
    aj = bundle("m24", [("a", 10, True, ["cp"], 10, 0.6667)],
                [("cp", ["a"], [10, 10], [1, 3], [0, 0])],
                {"min_separation": 0.5, "max_false_alarm_rate": 0.3333333333})
    code, report = _bare(tmp_path, "m24", aj)
    assert code == 1 and "above policy max_false_alarm_rate" in report, report
    ok = bundle("m24ok", [("a", 10, True, ["cp"], 10, 0.6667)],
                [("cp", ["a"], [10, 10], [1, 3], [0, 0])],
                {"min_separation": 0.5, "max_false_alarm_rate": 0.34})
    assert _bare(tmp_path, "m24ok", ok)[0] == 0


def test_n_caught_one_below_the_least_a_checkpoint_must_have_caught(tmp_path):
    aj = bundle("m26", [("a", 10, True, ["cp"], 6, 0.6)],
                [("cp", ["a"], [6, 10], [0, 3], [0, 0])], P5)
    aj["attack"] = {"n_caught": 5, "n_uncaught": 5, "evasion_rate": 0.2,
                    "evaded": [{"specimen_id": "s1", "evasion_ids": ["e"]}],
                    "searched_up_to": 2, "exhaustive": True}
    code, report = _bare(tmp_path, "m26", aj)
    assert code == 1 and "n_caught" in report, report


def test_a_zero_separation_bar_is_out_of_range(tmp_path):
    aj = bundle("m27", [("a", 10, True, ["cp"], 1, 0.1)],
                [("cp", ["a"], [1, 10], [0, 3], [0, 0])],
                {"min_separation": 0.0, "max_false_alarm_rate": 0.0})
    code, report = _bare(tmp_path, "m27", aj)
    assert code in (1, 2) and "min_separation" in report, report
    ok = bundle("m27ok", [("a", 10, True, ["cp"], 1, 0.1)],
                [("cp", ["a"], [1, 10], [0, 3], [0, 0])],
                {"min_separation": 0.1, "max_false_alarm_rate": 0.0})
    assert _bare(tmp_path, "m27ok", ok)[0] == 0
