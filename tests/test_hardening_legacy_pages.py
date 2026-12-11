"""The legacy page is accepted on any bundle
and nothing on the board or in recompute says so, the page printed the
stored floor, the evasion rate was the stored value within a tolerance,
and a symlinked duplicate stopped the whole board."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_hardening_forged_bundles import MAT, SUBJ_W2, ISSUER, certs, _copy  # noqa: E402,F401
from test_hardening_ids_and_board import _table_lines  # noqa: E402
from test_hardening_rounding_notices_duplicates import seal, synth  # noqa: E402
from deadcheck import AssayError, calibrate, run  # noqa: E402
from deadcheck.certificate import (_floor, _evasion, _legacy_ok, _render_v1,  # noqa: E402
                                   certificate_texts, certify, fmt_pct,
                                   missing_notices, page_kind, render)
from deadcheck.power import wilson  # noqa: E402
from deadcheck.recompute import check, legacy_note  # noqa: E402
from deadcheck.registry import build, index_json, render_markdown, verify  # noqa: E402

REL = ROOT / "tests" / "fixtures" / "release_v0_1_0"


def _cells(md, i=0):
    return [c.strip() for c in _table_lines(md)[i].split("|")]


def _rows(*dirs):
    reg = build(list(dirs))
    return reg, render_markdown(reg), index_json(reg)


# ------------------------------------------------------------------

def _fixture_aj():
    aj = synth(3)
    aj["rubric_kind"] = "calibration"
    return aj


def test_a_legacy_page_on_an_unpinned_fixture_passes_but_says_what_it_lacks(tmp_path):
    d = seal(tmp_path, "legacy_unpinned", _fixture_aj(), pinned=False, page=_render_v1(_fixture_aj()))
    code, report = check(d)
    assert code == 0, report
    assert "legacy page, no fixture or not-pinned notice" in report
    reg, md, js = _rows(d)
    line = _table_lines(md)[0]
    assert "NOT PINNED (`v0.1.0`)" in line, line
    assert "LEGACY PAGE, no fixture or not-pinned notice" in line, line
    row = js["rows"][0]
    assert row["pinned"] is False and row["issuer_commit"] == "v0.1.0"
    assert row["legacy_page"] is True
    assert row["legacy_page_missing_notices"] == ["fixture", "not-pinned"]
    assert "NOT PINNED" in md.splitlines()[2] and "legacy CERTIFICATE.md" in md.splitlines()[2]


def test_a_legacy_page_on_an_uncalibrated_bundle_says_so(tmp_path):
    aj = synth(3, probe_cover=(0,))
    d = seal(tmp_path, "legacy_uncalibrated", aj, page=_render_v1(aj))
    code, report = check(d)
    assert code == 0 and "legacy page, no uncalibrated notice" in report, report
    line = _table_lines(render_markdown(build([d])))[0]
    assert "UNCALIBRATED" in line and "LEGACY PAGE, no uncalibrated notice" in line


def test_the_current_page_on_an_unpinned_bundle_is_pinned_false_and_not_legacy(tmp_path):
    d = seal(tmp_path, "cur", synth(3), pinned=False)
    code, report = check(d)
    assert code == 0 and "legacy" not in report
    reg, md, js = _rows(d)
    line = _table_lines(md)[0]
    assert "NOT PINNED" in line and "LEGACY" not in line
    assert js["rows"][0]["pinned"] is False and js["rows"][0]["legacy_page"] is False
    assert js["rows"][0]["legacy_page_missing_notices"] == []


def test_a_pinned_bundle_with_the_current_page_carries_no_mark(tmp_path):
    d = seal(tmp_path, "plain", synth(3))
    reg, md, js = _rows(d)
    line = _table_lines(md)[0]
    assert "NOT PINNED" not in line and "LEGACY" not in line
    assert js["rows"][0]["pinned"] is True and js["rows"][0]["issuer_commit"] == "1234567"
    assert "NOT PINNED" not in md and "legacy CERTIFICATE.md" not in md


def test_an_honest_legacy_page_that_omits_nothing_is_labelled_in_the_index_only(tmp_path):
    aj = synth(3)
    d = seal(tmp_path, "honest_legacy", aj, page=_render_v1(aj))
    code, report = check(d)
    assert code == 0
    assert "legacy page: CERTIFICATE.md was written by an older release" in report
    assert "No fixture, not-pinned or uncalibrated notice applies" in report
    reg, md, js = _rows(d)
    assert "LEGACY PAGE" not in _table_lines(md)[0]
    assert js["rows"][0]["legacy_page"] is True
    assert js["rows"][0]["legacy_page_missing_notices"] == []


def test_every_4054b7e_bundle_is_legacy_and_reports_it_and_still_exits_0(tmp_path):
    names = sorted(p.name for p in REL.iterdir() if p.is_dir())
    dirs = []
    for n in names:
        shutil.copytree(REL / n, tmp_path / n)
        dirs.append(tmp_path / n)
        code, report = check(tmp_path / n)
        assert code == 0 and "legacy page" in report, (n, report)
    reg, md, js = _rows(*dirs)
    assert len(reg.rows) == len(names) and not reg.rejected
    assert all(r["legacy_page"] for r in js["rows"])


def test_an_installed_release_bundle_certified_now_is_marked_not_pinned(certs, monkeypatch):
    import deadcheck.certificate as C
    monkeypatch.setattr(C, "_is_checkout", lambda repo: False)
    root = certs["_repo"] / "certs"
    out = root / "unpinned_release_c7"
    certify(out, SUBJ_W2, MAT, run(SUBJ_W2, MAT), calibrate(MAT), None, issuer=ISSUER,
            repo=certs["_repo"], cert_root=root, allow_uncalibrated=True)
    reg, md, js = _rows(out)
    assert "NOT PINNED (`v" in _table_lines(md)[0]
    assert js["rows"][0]["pinned"] is False and js["rows"][0]["legacy_page"] is False


def test_the_legacy_page_cannot_be_refused_by_version_because_the_wording_does_not_say(tmp_path):
    # Honest evidence: a v0.1.0 install and an old checkout both wrote the old
    # page with today's replay wording, and the commit is the issuer's word.
    # So the manifest of a bundle with a legacy page is indistinguishable from
    # a current one, and the old page is accepted and labelled.
    aj = synth(3)
    old = seal(tmp_path, "old_page", aj, pinned=False, page=_render_v1(aj))
    new = seal(tmp_path, "new_page", aj, pinned=False)
    a = json.loads((old / "vac.json").read_text())
    b = json.loads((new / "vac.json").read_text())
    assert a["replay"]["expected"] == b["replay"]["expected"]
    assert check(old)[0] == 0 and check(new)[0] == 0


def test_page_kind_and_missing_notices_unit_cases():
    aj = _fixture_aj()
    assert page_kind(render(aj, True), aj, True) == "current"
    assert page_kind(_render_v1(aj), aj, True) == "legacy"
    assert page_kind("x", aj, True) is None
    bad = attack_aj(20001, 0.0)                      # the old page would say 0%
    assert page_kind(_render_v1(bad), bad, True) is None
    assert page_kind(render(aj, False), aj, True) is None
    assert page_kind(render(aj, False), aj, None) == "current"
    assert missing_notices(aj, False) == ["fixture", "not-pinned"]
    assert missing_notices(aj, None) == ["fixture"]
    assert missing_notices(synth(3), True) == []
    assert missing_notices(synth(3, probe_cover=(0,)), True) == ["uncalibrated"]
    assert "no fixture or not-pinned notice" in legacy_note(["fixture", "not-pinned"])
    assert "applies" in legacy_note([])


def test_a_bare_artifact_says_legacy_too(tmp_path):
    aj = synth(3, probe_cover=(0,))
    d = seal(tmp_path, "bare", aj, page=_render_v1(aj))
    (d / "vac.json").unlink()
    code, report = check(d / "assay.json")
    assert code == 0 and "legacy page, no uncalibrated notice" in report


# ------------------------------------------------------------------

@pytest.fixture(scope="module")
def big_floor(tmp_path_factory):
    """One 20001 class bundle, verified twice (recompute is quadratic in the
    class count, a few seconds a pass): the current page through the board
    (a row exists only if the full check passed) and the legacy page through
    recompute."""
    tmp = tmp_path_factory.mktemp("c7big")
    aj = synth(20001, n=1, probe_cover=(0,))
    assert aj["calibration"]["floor"] == 0.0            # 1/20001 recorded as 0.0
    cur, old = seal(tmp, "cur", aj), seal(tmp, "v1page", aj, page=_render_v1(aj))
    reg = build([cur])                # a row only exists if the full check passed
    assert len(reg.rows) == 1 and not reg.rejected
    return {"aj": aj, "cur": cur, "old": old, "old_check": check(old),
            "board": render_markdown(reg)}


def test_the_page_prints_the_derived_floor_and_the_uncalibrated_notice(big_floor):
    page = (big_floor["cur"] / "CERTIFICATE.md").read_text()
    assert "Floor <1%" in page and "Floor 0%" not in page
    assert "**UNCALIBRATED:**" in page
    cap = json.loads((big_floor["cur"] / "vac.json").read_text())["claim"]["capability"]
    assert "floor <1%" in cap                           # page and headline agree


def test_the_legacy_page_is_refused_when_only_the_derived_floor_is_nonzero(big_floor):
    assert "Floor 0%" in (big_floor["old"] / "CERTIFICATE.md").read_text()
    assert not _legacy_ok(big_floor["aj"])
    code, report = big_floor["old_check"]
    assert code == 1 and "CERTIFICATE.md does not match" in report, report


def test_the_board_and_the_page_and_the_headline_agree(big_floor):
    md = big_floor["board"]
    assert "UNCALIBRATED" in _table_lines(md)[0] and _cells(md)[5] == "<1%"


def test_render_and_legacy_check_use_the_derived_floor_without_any_io():
    aj = synth(20001, n=1, probe_cover=(0,))
    assert aj["calibration"]["floor"] == 0.0
    page = render(aj)
    assert "Floor <1%" in page and "**UNCALIBRATED:**" in page and "Floor 0%" not in page
    assert not _legacy_ok(aj)
    assert page_kind(_render_v1(aj), aj, True) is None
    assert missing_notices(aj, True) == ["uncalibrated"]
    assert _render_v1(aj) not in certificate_texts(aj, True)


def test_floor_helper_is_the_derived_value():
    aj = synth(3, probe_cover=(0,))
    aj["calibration"]["floor"] = 0.9999          # a stored value is not what is used
    assert _floor(aj) == pytest.approx(1 / 3)


def test_a_derived_floor_of_zero_still_has_no_notice():
    assert "UNCALIBRATED" not in render(synth(3))
    assert "Floor 0%" in render(synth(3))


# ------------------------------------------------------------------

def attack_aj(n, rate, evaded=1):
    lo, hi = wilson(n, n)
    return {"schema": 1, "rubric_id": "big_attack", "rubric_kind": "subject",
            "specimen_set_id": "big_set", "material_sha": "0123456789abcdef",
            "policy": {"min_separation": 0.5, "max_false_alarm_rate": 0.0},
            "classes": [{"defect_class": "a", "n_specimens": n, "covered": True,
                         "covered_n": 1, "uncovered_n": 0, "claimed": True,
                         "best_separation": 1.0, "best_hits": n,
                         "covering_checkpoints": ["cp"]}],
            "checkpoints": [{"checkpoint_id": "cp", "targets": ["a"],
                             "detection": [n, n], "false_alarms": [0, 5],
                             "off_target": [0, 0], "separation": 1.0,
                             "decoration": False, "decoration_n": 0, "untested": False}],
            "residual": [], "undeclared_classes": [], "unmeasured_targets": [],
            "calibration": {"floor": 0.0, "difficulty": 1.0, "best_probe": "coin",
                            "cheap_classes": [],
                            "probes": [{"probe_id": "coin", "coverage": 0.0,
                                        "covered_classes": []}]},
            "attack": {"n_caught": n, "n_uncaught": 0, "evasion_rate": rate,
                       "searched_up_to": 2, "exhaustive": True,
                       "evaded": [{"specimen_id": f"s{i}", "evasion_ids": ["paraphrase"]}
                                  for i in range(evaded)]},
            "power": {"threshold": 0.5,
                      "underpowered": [] if lo >= 0.5 else ["a"],
                      "classes": [{"defect_class": "a", "n": n, "hits": n,
                                   "lo": round(lo, 4), "hi": round(hi, 4),
                                   "conclusive": lo >= 0.5}]},
            "agreement": []}


def test_a_forged_zero_for_one_evasion_in_11112_is_refused(tmp_path):
    d = seal(tmp_path, "forged", attack_aj(11112, 0.0))
    code, report = check(d)
    assert code == 1 and "evasion_rate recorded 0.0" in report and "0.0001" in report, report
    assert verify(d)[0] is None


def test_the_honest_rounded_rate_for_the_same_bundle_passes_and_prints_less_than_1(tmp_path):
    d = seal(tmp_path, "honest", attack_aj(11112, 0.0001))
    assert check(d)[0] == 0
    assert "**<1%** can be hidden" in (d / "CERTIFICATE.md").read_text()
    md = render_markdown(build([d]))
    assert _cells(md)[7] == "<1%"


def test_an_honest_rate_that_rounds_to_zero_still_prints_less_than_1(tmp_path):
    # round(1/20001, 4) == 0.0 is what deadcheck itself writes here.
    d = seal(tmp_path, "honest0", attack_aj(20001, 0.0))
    assert check(d)[0] == 0
    assert "**<1%** can be hidden" in (d / "CERTIFICATE.md").read_text()
    reg, md, js = _rows(d)
    assert _cells(md)[7] == "<1%"
    row = js["rows"][0]
    assert row["evaded"] == 1 and row["n_caught"] == 20001
    assert row["evasion_rate"] == 1 / 20001             # derived, unrounded


def test_the_legacy_page_that_prints_zero_for_a_real_evasion_is_refused(tmp_path):
    aj = attack_aj(20001, 0.0)
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "v1", aj, page=_render_v1(aj))
    assert "**0%** can be hidden" in (d / "CERTIFICATE.md").read_text()
    assert check(d)[0] == 1


@pytest.mark.parametrize("rate", [0.3334, 0.3332, 0.33333, 0.3333000001, 0.3335])
def test_the_stored_rate_must_equal_the_rounded_one_exactly(tmp_path, rate):
    aj = attack_aj(3, rate)
    aj["attack"]["evaded"] = aj["attack"]["evaded"][:1]
    d = seal(tmp_path, "r", aj)
    code, report = check(d)
    assert code == 1 and "evasion_rate recorded" in report, (rate, report)
    assert verify(d)[0] is None


def test_exact_rate_passes(tmp_path):
    aj = attack_aj(3, 0.3333)
    assert check(seal(tmp_path, "ok", aj))[0] == 0


def test_evasion_helper_is_derived():
    aj = attack_aj(11112, 0.0)
    assert _evasion(aj) == pytest.approx(1 / 11112)
    assert fmt_pct(_evasion(aj)) == "<1%"


def test_every_attack_in_the_honest_bundles_on_this_repo_matches_the_exact_rule():
    for p in sorted(REL.iterdir()):
        if not p.is_dir():
            continue
        att = json.loads((p / "assay.json").read_text()).get("attack")
        if att and att["n_caught"]:
            assert att["evasion_rate"] == round(len(att["evaded"]) / att["n_caught"], 4), p.name


# ------------------------------------------------------------- symlink alias

def test_alias_one_symlinked_duplicate_does_not_stop_the_board(certs, tmp_path):
    real = _copy(certs, "subject_naive", tmp_path)
    alias = tmp_path / "zz_alias"
    os.symlink(real, alias)
    other = _copy(certs, "subject_w2", tmp_path)
    reg = build([real, alias, other])
    assert [r.path for r in reg.rows] == ["subject_naive", "subject_w2"]
    assert [x.path for x in reg.rejected] == ["zz_alias"]
    assert "alias of subject_naive" in reg.rejected[0].reasons[0]
    assert "zz_alias" in render_markdown(reg)


def test_alias_the_real_path_is_kept_even_when_the_alias_is_given_first(certs, tmp_path):
    real = _copy(certs, "subject_naive", tmp_path)
    alias = tmp_path / "aa_alias"
    os.symlink(real, alias)
    reg = build([alias, real])
    assert [r.path for r in reg.rows] == ["subject_naive"]
    assert [x.path for x in reg.rejected] == ["aa_alias"]


def test_alias_the_same_argument_twice_is_still_a_broken_invocation(certs, tmp_path):
    real = _copy(certs, "subject_naive", tmp_path)
    with pytest.raises(AssayError, match="passed twice"):
        build([real, real])
    with pytest.raises(AssayError, match="passed twice"):
        build([real, tmp_path / "." / "subject_naive"])


def test_alias_a_lone_symlink_to_a_bundle_is_not_an_alias(certs, tmp_path):
    real = _copy(certs, "subject_naive", tmp_path)
    alias = tmp_path / "solo_alias"
    os.symlink(real, alias)
    reg = build([alias])
    assert len(reg.rows) == 1 and not reg.rejected


def test_alias_the_cli_still_builds_the_board(certs, tmp_path, capsys):
    from deadcheck.cli import main
    real = _copy(certs, "subject_naive", tmp_path)
    os.symlink(real, tmp_path / "zz_alias")
    code = main(["registry", str(real), str(tmp_path / "zz_alias")])
    out = capsys.readouterr().out
    assert code == 1 and "# Certified rubrics" in out and "alias of subject_naive" in out
