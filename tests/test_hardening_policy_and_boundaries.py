"""Zero clean specimens refused, the page
states the coverage policy and marks a non-default one (v1 and pre-policy v2
pages still verify, labelled), duplicates on a normalized measurement,
the `>=` boundary of _assay_covers."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_hardening_rounding_notices_duplicates import seal, synth  # noqa: E402
from test_hardening_coverage_from_counts import fix_power  # noqa: E402
from deadcheck.certificate import (_render_v1, certificate_texts, legacy_missing,  # noqa: E402
                                   page_kind, render)
from deadcheck.recompute import _assay_covers, check  # noqa: E402
from deadcheck.registry import build, index_json, render_markdown, verify  # noqa: E402


# ------------------------------------------------------------------

def zero_clean_aj():
    aj = synth(3, n=10, covered=())          # honest: nothing covered
    for cp in aj["checkpoints"]:
        cp["false_alarms"] = [0, 0]
    return aj


def test_a_checkpoint_with_no_clean_specimens_is_refused(tmp_path):
    d = seal(tmp_path, "zc", zero_clean_aj())
    code, report = check(d)
    assert code == 1 and "no clean specimens" in report, report
    assert verify(d)[0] is None


def test_a_fire_on_everything_rubric_cannot_read_as_covering(tmp_path):
    aj = synth(3, n=10, covered=())
    for cp in aj["checkpoints"]:
        cp["false_alarms"] = [0, 0]
        cp["detection"] = [10, 10]
        cp["separation"] = 1.0
        cp["decoration"], cp["decoration_n"] = False, 0
    for c in aj["classes"]:
        c.update(covered=True, covered_n=1, uncovered_n=0, best_hits=10,
                 best_separation=1.0, covering_checkpoints=[f"cp_{c['defect_class']}"])
    aj["residual"] = []
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = 30, 0
    d = seal(tmp_path, "fire", fix_power(aj))
    assert check(d)[0] == 1
    assert build([d]).rows == ()


def test_one_clean_specimen_is_enough(tmp_path):
    aj = synth(3, n=10)
    for cp in aj["checkpoints"]:
        cp["false_alarms"] = [0, 1]
    assert check(seal(tmp_path, "one", aj))[0] == 0


# ------------------------------------------------------------------

def lax_aj():
    aj = synth(3, n=10)
    aj["policy"] = {"min_separation": 0.3, "max_false_alarm_rate": 0.25}
    return fix_power(aj)


def test_the_page_states_the_exact_policy():
    text = render(synth(3, n=10))
    assert "Coverage policy:" in text
    assert "at least `0.5`" in text and "at most `0.0`" in text
    assert "NON-DEFAULT POLICY" not in text


def test_a_non_default_policy_is_marked_on_the_page():
    text = render(lax_aj())
    assert "**NON-DEFAULT POLICY:**" in text
    assert "at least `0.3`" in text and "at most `0.25`" in text


def test_negative_zero_and_int_policy_print_as_one_bar():
    aj = synth(3, n=10)
    aj["policy"]["max_false_alarm_rate"] = -0.0
    assert "at most `0.0`" in render(aj) and "NON-DEFAULT" not in render(aj)


def test_the_current_page_with_a_loose_policy_verifies_and_is_marked_on_the_board(tmp_path):
    d = seal(tmp_path, "lax", lax_aj())
    assert check(d)[0] == 0
    reg = build([d])
    md = render_markdown(reg)
    assert "NON-DEFAULT POLICY" in md and "sep >= 0.3, fa <= 0.25" in md
    row = index_json(reg)["rows"][0]
    assert row["non_default_policy"] is True and row["legacy_page"] is False


def test_the_default_policy_is_not_marked(tmp_path):
    d = seal(tmp_path, "dflt", synth(3, n=10))
    md = render_markdown(build([d]))
    assert "NON-DEFAULT" not in md
    assert index_json(build([d]))["rows"][0]["non_default_policy"] is False


def test_an_issued_page_without_the_policy_line_still_verifies_labelled_legacy(tmp_path):
    aj = synth(3, n=10)
    v2 = render(aj, True, _policy=False)
    assert "Coverage policy" not in v2 and v2 != render(aj, True)
    d = seal(tmp_path, "v2", aj, page=v2)
    code, report = check(d)
    assert code == 0, report
    assert page_kind(v2, aj, True) == "legacy"
    assert legacy_missing(v2, aj, True) == []       # default policy: nothing omitted
    row = build([d]).rows[0]
    assert row.page == "legacy" and row.page_missing == ()
    assert "LEGACY PAGE" not in render_markdown(build([d]))


def test_an_issued_page_without_the_policy_line_under_a_loose_bar_is_labelled(tmp_path):
    aj = lax_aj()
    v2 = render(aj, True, _policy=False)
    d = seal(tmp_path, "v2lax", aj, page=v2)
    code, report = check(d)
    assert code == 0 and "non-default-policy" in report, report
    md = render_markdown(build([d]))
    assert "LEGACY PAGE, no policy notice" in md and "NON-DEFAULT POLICY" in md


def test_a_v1_page_under_a_loose_bar_names_every_missing_notice(tmp_path):
    aj = lax_aj()
    aj["rubric_kind"] = "calibration"
    v1 = _render_v1(aj)
    assert page_kind(v1, aj, True) == "legacy"
    assert legacy_missing(v1, aj, True) == ["fixture", "policy"]
    assert v1 in certificate_texts(aj, True)


def test_a_page_that_is_neither_is_still_refused(tmp_path):
    aj = synth(3, n=10)
    d = seal(tmp_path, "bad", aj, page=render(aj, True).replace("`0.5`", "`0.4`"))
    assert check(d)[0] == 1


# ------------------------------------------------------------------

def _sealed_pair(tmp_path, edit, name):
    base = synth(3, n=10, covered=(0,))
    a = seal(tmp_path, "a_orig", base)
    aj = copy.deepcopy(base)
    edit(aj)
    d = seal(tmp_path, name, aj)
    assert check(d)[0] == 0, check(d)[1]
    reg = build([a, d])
    assert not reg.rejected
    return {r.path: r for r in reg.rows}


def _dup(tmp_path, edit, name):
    rows = _sealed_pair(tmp_path, edit, name)
    assert rows[name].duplicate_of == "a_orig", name
    assert rows[name].assay_sha256 != rows["a_orig"].assay_sha256


def test_reversed_residual_is_a_duplicate(tmp_path):
    _dup(tmp_path, lambda a: a.__setitem__("residual", a["residual"][::-1]), "r")


def test_int_and_negative_zero_encodings_are_a_duplicate(tmp_path):
    def edit(a):
        a["classes"][0]["best_separation"] = 1
        a["classes"][1]["best_separation"] = -0.0
        a["calibration"]["floor"] = 0
    _dup(tmp_path, edit, "num")


def test_unknown_keys_are_refused(tmp_path):
    # they were once ignored for the duplicate key; a hidden
    # level slipped through, so recompute now refuses them everywhere.
    aj = synth(3, n=10, covered=(0,))
    aj["note"] = "independent replication"
    aj["classes"][0]["verified"] = True
    code, report = check(seal(tmp_path, "extra", aj))
    assert code == 1 and "is a key deadcheck does not write" in report, report


def test_reversed_class_rows_are_a_duplicate(tmp_path):
    _dup(tmp_path, lambda a: a.__setitem__("classes", a["classes"][::-1]), "cls")


def test_negative_zero_policy_is_a_duplicate_and_prints_zero(tmp_path):
    def edit(a):
        a["policy"]["max_false_alarm_rate"] = -0.0
    rows = _sealed_pair(tmp_path, edit, "pol")
    assert rows["pol"].duplicate_of == "a_orig"
    reg = build([tmp_path / "pol"])
    assert "fa <= 0.0" in render_markdown(reg) and "-0.0" not in render_markdown(reg)


def test_checkpoint_and_target_order_do_not_matter(tmp_path):
    _dup(tmp_path, lambda a: a.__setitem__("checkpoints", a["checkpoints"][::-1]), "cps")


def test_a_real_difference_is_not_a_duplicate(tmp_path):
    def edit(a):
        a["classes"][0]["best_hits"] = 9
        a["classes"][0]["best_separation"] = 0.9
        a["checkpoints"][0]["detection"] = [9, 10]
        a["checkpoints"][0]["separation"] = 0.9
        a["attack"]["n_caught"] -= 1
        a["attack"]["n_uncaught"] += 1
        fix_power(a)
    base = synth(3, n=10, covered=(0,))
    a = seal(tmp_path, "a_orig", base)
    b = copy.deepcopy(base)
    edit(b)
    d = seal(tmp_path, "diff", b)
    assert check(d)[0] == 0, check(d)[1]
    rows = {r.path: r for r in build([a, d]).rows}
    assert not rows["diff"].duplicate_of


# ------------------------------------------------------------------

def on_bar_aj(dropped):
    """c000: 2 of 4 specimens, 0 of 12 clean fired: separation exactly 0.5,
    the policy bar. Honest it is covered; `dropped` forges the flag off."""
    aj = synth(3, n=10, covered=(1, 2))
    c, cp = aj["classes"][0], aj["checkpoints"][0]
    D = 4 + 10 + 10
    c.update(n_specimens=4, best_hits=2, best_separation=0.5)
    cp["detection"], cp["separation"] = [2, 4], 0.5
    cp["decoration"], cp["decoration_n"] = False, 0
    for k in aj["checkpoints"]:
        k["false_alarms"] = [0, 12]
        k["off_target"] = [0, D - k["detection"][1]]
    if not dropped:
        c.update(covered=True, covered_n=1, uncovered_n=0,
                 covering_checkpoints=["cp_c000"])
        aj["residual"] = []
    else:
        c.update(covered=False, covered_n=0, uncovered_n=1, covering_checkpoints=[])
        aj["residual"] = ["c000"]
    caught = sum(x["best_hits"] for x in aj["classes"])
    aj["attack"]["n_caught"], aj["attack"]["n_uncaught"] = caught, D - caught
    return fix_power(aj)


def test_a_checkpoint_exactly_on_the_bar_covers(tmp_path):
    assert check(seal(tmp_path, "bar", on_bar_aj(False)))[0] == 0


def test_dropping_the_covered_flag_on_a_bar_checkpoint_is_refused(tmp_path):
    code, report = check(seal(tmp_path, "barx", on_bar_aj(True)))
    assert code == 1 and "covers this class" in report, report


def test_assay_covers_is_inclusive_at_the_bar():
    pol = {"min_separation": 0.5, "max_false_alarm_rate": 0.0}
    assert _assay_covers(2, 4, [0, 12], pol)
    assert not _assay_covers(1, 4, [0, 12], pol)
    assert _assay_covers(2, 4, [0, 12], {"min_separation": 0.5, "max_false_alarm_rate": 0.0})
    assert not _assay_covers(2, 4, [1, 12], pol)
    # the stated cap 0.08333333333333333 (repr of 1/12) is below
    # 1/12 exactly, so 1 false alarm in 12 does not meet it; the next float up does.
    assert not _assay_covers(2, 4, [1, 12], {"min_separation": 0.4, "max_false_alarm_rate": 1 / 12})
    assert _assay_covers(2, 4, [1, 12], {"min_separation": 0.4, "max_false_alarm_rate": 0.08333333333333334})


def test_a_pre_policy_page_under_a_loose_bar_for_a_fixture_lists_only_the_policy():
    aj = lax_aj()
    aj["rubric_kind"] = "calibration"
    v2 = render(aj, True, _policy=False)
    assert "CALIBRATION FIXTURE" in v2          # the v2 page already says so
    assert legacy_missing(v2, aj, True) == ["policy"]


def test_the_board_row_itself_carries_the_non_default_mark(tmp_path):
    d = seal(tmp_path, "lax2", lax_aj())
    rows = [ln for ln in render_markdown(build([d])).splitlines() if ln.startswith("| `")]
    assert len(rows) == 1 and "⚠ NON-DEFAULT POLICY" in rows[0]
    d2 = seal(tmp_path, "dflt2", synth(3, n=10))
    rows = [ln for ln in render_markdown(build([d2])).splitlines() if ln.startswith("| `")]
    assert "NON-DEFAULT" not in rows[0]


def test_probe_list_orders_are_a_duplicate(tmp_path):
    def mk():
        return synth(3, n=10, probe_cover=(0, 1))
    base = mk()
    a = seal(tmp_path, "a_orig", base)
    b = mk()
    b["calibration"]["probes"][0]["covered_classes"] = \
        b["calibration"]["probes"][0]["covered_classes"][::-1]
    b["calibration"]["probes"] = b["calibration"]["probes"][::-1]
    d = seal(tmp_path, "probes", b)
    code, rep = check(d)
    assert code == 0, rep
    rows = {r.path: r for r in build([a, d]).rows}
    assert rows["probes"].duplicate_of == "a_orig"
