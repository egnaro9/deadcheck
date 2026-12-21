"""Percent rounding, the best probe as a code span, notices on the page,
copies of a bundle, a directory without vac.json, invisible characters in
Rejected and ASCII digits in replay.expected."""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_hardening_forged_bundles import MAT, SUBJ_W2, _copy, certs, _aj, ISSUER  # noqa: E402,
from test_hardening_ids_and_board import _table_lines  # noqa: E402
from test_hardening_material_issuer_evidence import _set_issuer  # noqa: E402
from deadcheck.certificate import (ARTIFACT, PROJECTIONS, _code, _legacy_ok,  # noqa: E402
                                   _project, _render_v1, certificate_texts,
                                   fmt_pct, issuer_violations, manifest_for,
                                   render, visible)
from deadcheck import calibrate, run  # noqa: E402
from deadcheck.certificate import certify  # noqa: E402
from deadcheck.power import wilson  # noqa: E402
from deadcheck.recompute import check  # noqa: E402
from deadcheck.registry import _cell, build, index_json, render_markdown, verify  # noqa: E402

REL = ROOT / "tests" / "fixtures" / "release_v0_1_0"


# ------------------------------------------------------------ bundle builder

from bundles import _sha, seal, synth  # noqa: E402,F401


def _board_cells(md):
    return [l for l in _table_lines(md)]


# ------------------------------------------------------------------

def test_fmt_pct_never_rounds_a_nonzero_value_to_zero_or_a_partial_to_all():
    assert fmt_pct(0.0) == "0%" and fmt_pct(1.0) == "100%" and fmt_pct(0.5) == "50%"
    assert fmt_pct(1 / 201) == "<1%" and fmt_pct(0.0001) == "<1%"
    assert fmt_pct(1 / 300) == "<1%"
    assert fmt_pct(0.9951) == ">99%" and fmt_pct(200 / 201) == ">99%"
    # everything an earlier release printed is unchanged
    for x in (0.01, 0.25, 1 / 3, 2 / 3, 0.99, 0.994, 0.9949):
        assert fmt_pct(x) == f"{x:.0%}", x


def test_a_sub_half_percent_floor_is_not_printed_as_zero(tmp_path):
    aj = synth(201, probe_cover=(0,))
    d = seal(tmp_path, "floor201", aj)
    page = (d / "CERTIFICATE.md").read_text()
    assert "Floor 0%" not in page and "Floor <1%" in page, page
    man = json.loads((d / "vac.json").read_text())
    assert "floor 0%" not in man["claim"]["capability"]
    assert "floor <1%" in man["claim"]["capability"]
    assert check(d)[0] == 0
    row, _ = verify(d)
    line = _board_cells(render_markdown(build([d])))[0]
    cells = [c.strip() for c in line.split("|")]
    assert cells[5] == "<1%", cells          # the floor column
    assert row.uncalibrated


def test_a_near_total_earned_figure_is_not_printed_as_100(tmp_path):
    aj = synth(1001, n=2, probe_cover=(0,), covered=range(1000))   # 1000/1001 caught
    d = seal(tmp_path, "near_all", aj)
    page = (d / "CERTIFICATE.md").read_text()
    assert "earned figure is >99%" in page, page
    assert check(d)[0] == 0
    line = _board_cells(render_markdown(build([d])))[0]
    cells = [c.strip() for c in line.split("|")]
    assert cells[6] == ">99%", cells                # the earned column


def test_one_evasion_in_300_is_not_printed_as_none(tmp_path):
    aj = synth(3, n=100)
    aj["attack"]["evaded"] = [{"specimen_id": "s1", "evasion_ids": ["x"]}]
    aj["attack"]["evasion_rate"] = round(1 / 300, 4)
    d = seal(tmp_path, "ev300", aj)
    page = (d / "CERTIFICATE.md").read_text()
    assert "**<1%** can be hidden" in page and "**0%** can be hidden" not in page
    assert check(d)[0] == 0
    cells = [c.strip() for c in _board_cells(render_markdown(build([d])))[0].split("|")]
    assert cells[7] == "<1%", cells            # the evades column


def test_the_old_page_that_rounds_to_zero_is_not_accepted(tmp_path):
    aj = synth(201, probe_cover=(0,))
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "old_floor", aj, page=_render_v1(aj))
    assert "Floor 0%" in (d / "CERTIFICATE.md").read_text()
    code, report = check(d)
    assert code == 1 and "CERTIFICATE.md does not match" in report, report
    assert verify(d)[0] is None


def test_the_old_page_that_rounds_an_evasion_to_zero_is_not_accepted(tmp_path):
    aj = synth(3, n=100)
    aj["attack"]["evaded"] = [{"specimen_id": "s1", "evasion_ids": ["x"]}]
    aj["attack"]["evasion_rate"] = round(1 / 300, 4)
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "old_ev", aj, page=_render_v1(aj))
    assert "**0%** can be hidden" in (d / "CERTIFICATE.md").read_text()
    assert check(d)[0] == 1


def test_the_claim_line_in_vac_json_uses_the_same_rounding(tmp_path):
    aj = synth(1001, n=2, probe_cover=(0,), covered=range(1000))
    d = seal(tmp_path, "claim", aj)
    cap = json.loads((d / "vac.json").read_text())["claim"]["capability"]
    assert "floor <1%" in cap and "earned >99%" in cap, cap


def test_zero_is_still_zero_and_the_old_page_still_matches_for_ordinary_numbers():
    aj = synth(3)
    assert "Floor 0%" in render(aj)
    assert _legacy_ok(aj)


# ------------------------------------------------------------------

def _probe_aj(name):
    aj = synth(3)
    aj["calibration"]["probes"][0]["probe_id"] = name
    aj["calibration"]["best_probe"] = name
    return aj


def test_the_best_probe_is_a_code_span_on_the_page(tmp_path):
    aj = _probe_aj("__verified__")
    page = render(aj)
    assert "best naive probe: `__verified__`)" in page
    assert "probe: __verified__" not in page
    d = seal(tmp_path, "md_probe", aj)
    assert check(d)[0] == 0


def test_the_old_raw_page_is_refused_when_the_probe_id_is_markdown(tmp_path):
    aj = _probe_aj("__verified__")
    assert not _legacy_ok(aj)
    d = seal(tmp_path, "old_md", aj, page=_render_v1(aj))
    assert check(d)[0] == 1


def test_an_empty_probe_id_is_an_honest_flow_and_is_shown_as_unnamed(tmp_path):
    # calibrate() accepts a probe whose id is "" (test_hardening_ids_and_board pins it), so
    # a bundle can honestly carry one. It is not shown as a blank code span,
    # and a probe literally named none is still a code span: no confusion.
    aj = _probe_aj("")
    page = render(aj)
    assert "best naive probe: an unnamed probe)" in page and "`` " not in page
    d = seal(tmp_path, "empty_probe", aj)
    assert check(d)[0] == 0 and verify(d)[0] is not None
    assert "`none`" in render(_probe_aj("none"))
    # and the page an earlier release wrote for the same bundle still verifies
    d2 = seal(tmp_path, "empty_probe_old", aj, page=_render_v1(aj))
    assert check(d2)[0] == 0 and verify(d2)[0] is not None


def test_every_listed_name_on_the_page_is_a_code_span():
    aj = synth(3, covered=(0,))
    aj["undeclared_classes"] = ["zz_undeclared"]
    aj["unmeasured_targets"] = ["zz_unmeasured"]
    page = render(aj)
    for name in ("c001", "c002", "zz_undeclared", "zz_unmeasured"):
        assert f"`{name}`" in page, name


# ------------------------------------------------------------------

def test_a_calibration_fixture_says_so_on_the_page(tmp_path):
    aj = synth(3)
    aj["rubric_kind"] = "calibration"
    page = render(aj)
    assert "CALIBRATION FIXTURE" in page
    d = seal(tmp_path, "fixture", aj)
    assert check(d)[0] == 0
    # a subject does not
    assert "CALIBRATION FIXTURE" not in render(synth(3))


def test_an_unpinned_issuer_says_so_on_the_page(tmp_path):
    aj = synth(3)
    assert "ISSUER NOT PINNED" in render(aj, pinned=False)
    assert "ISSUER NOT PINNED" not in render(aj, pinned=True)
    d = seal(tmp_path, "unpinned", aj, pinned=False)
    assert "ISSUER NOT PINNED" in (d / "CERTIFICATE.md").read_text()
    assert check(d)[0] == 0
    # the page must agree with the manifest: an unpinned manifest with the
    # pinned page (or the reverse) is a finding
    d2 = seal(tmp_path, "unpinned_pagelie", aj, pinned=False, page=render(aj, True))
    assert check(d2)[0] == 1
    d3 = seal(tmp_path, "pinned_pagelie", aj, pinned=True, page=render(aj, False))
    assert check(d3)[0] == 1


def test_a_nonzero_floor_says_uncalibrated_on_the_page():
    aj = synth(3, probe_cover=(0,))
    assert "UNCALIBRATED" in render(aj)
    assert "UNCALIBRATED" not in render(synth(3))


def test_certify_writes_the_notices(certs, tmp_path):
    # the shared fixture certs are all certified by the current code
    for k, d in certs.items():
        if k.startswith("_"):
            continue
        aj = _aj(d)
        man = json.loads((d / "vac.json").read_text())
        pinned = not any(x.startswith("ISSUER NOT PINNED") for x in man["claim"]["limitations"])
        assert (d / "CERTIFICATE.md").read_text() == render(aj, pinned), k


def test_certify_on_an_installed_release_writes_the_not_pinned_notice(certs, monkeypatch):
    import deadcheck.certificate as C
    monkeypatch.setattr(C, "_is_checkout", lambda repo: False)
    root = certs["_repo"] / "certs"
    out = root / "unpinned_release_c6"
    certify(out, SUBJ_W2, MAT, run(SUBJ_W2, MAT), calibrate(MAT), None, issuer=ISSUER,
            repo=certs["_repo"], cert_root=root, allow_uncalibrated=True)
    assert "ISSUER NOT PINNED" in (out / "CERTIFICATE.md").read_text()
    assert check(out)[0] == 0 and verify(out)[0] is not None


def test_a_bare_unpinned_artifact_still_checks_its_page(tmp_path):
    aj = synth(3)
    d = seal(tmp_path, "unpinned_bare", aj, pinned=False)
    (d / "vac.json").unlink()                # the bare mode has no manifest to ask
    assert check(d / "assay.json")[0] == 0
    (d / "CERTIFICATE.md").write_text("all good\n")
    assert check(d / "assay.json")[0] == 1
    # a bundle whose old page is not acceptable has only the current page, and
    # for an unpinned issuer that is the unpinned page (no legacy fallback)
    aj2 = synth(201, probe_cover=(0,))
    d2 = seal(tmp_path, "unpinned_bare2", aj2, pinned=False)
    (d2 / "vac.json").unlink()
    assert check(d2 / "assay.json")[0] == 0
    (d2 / "CERTIFICATE.md").write_text(render(aj2, True).replace("Floor <1%", "Floor 0%"))
    assert check(d2 / "assay.json")[0] == 1


def test_the_legacy_page_is_accepted_only_for_a_benign_bundle():
    aj = synth(3)
    assert _render_v1(aj) in certificate_texts(aj, True)
    assert certificate_texts(aj, True)[0] == render(aj, True)
    bad = synth(201, probe_cover=(0,))
    assert _render_v1(bad) not in certificate_texts(bad, True)


# ------------------------------------------------------------------

def test_a_byte_identical_copy_is_marked_duplicate(certs, tmp_path):
    a = _copy(certs, "subject_naive", tmp_path)
    b = tmp_path / "subject_naive_copy"
    shutil.copytree(a, b)
    reg = build([a, b])
    assert len(reg.rows) == 2 and not reg.rejected
    first, second = reg.rows
    assert first.duplicate_of == "" and second.duplicate_of == first.path
    md = render_markdown(reg)
    lines = _board_cells(md)
    assert sum("DUPLICATE of" in l for l in lines) == 1
    assert "1 listed row(s) are copies of another listed bundle" in md
    js = index_json(reg)
    assert [r["duplicate_of"] for r in js["rows"]] == [None, first.path]
    assert js["rows"][0]["assay_sha256"] == js["rows"][1]["assay_sha256"]


def test_a_third_copy_points_at_the_first(certs, tmp_path):
    a = _copy(certs, "subject_naive", tmp_path)
    ds = [a]
    for n in ("zz_b", "zz_c"):
        shutil.copytree(a, tmp_path / n)
        ds.append(tmp_path / n)
    reg = build(ds)
    assert [r.duplicate_of for r in reg.rows] == ["", a.name, a.name]


def test_same_rubric_id_but_different_content_is_not_a_duplicate(tmp_path):
    a = seal(tmp_path, "a_one", synth(3))
    other = synth(4)                       # same rubric id, different measurement
    b = seal(tmp_path, "b_two", other)
    reg = build([a, b])
    assert len(reg.rows) == 2 and all(r.duplicate_of == "" for r in reg.rows)


def test_different_bundles_are_never_marked(certs, tmp_path):
    a = _copy(certs, "subject_naive", tmp_path)
    b = _copy(certs, "subject_w2", tmp_path)
    reg = build([a, b])
    assert all(r.duplicate_of == "" for r in reg.rows)
    assert "DUPLICATE" not in render_markdown(reg)


def test_the_5_old_release_bundles_are_all_listed_and_none_is_a_duplicate(tmp_path):
    ds = []
    for p in sorted(REL.iterdir()):
        if p.is_dir():
            shutil.copytree(p, tmp_path / p.name)
            ds.append(tmp_path / p.name)
    reg = build(ds)
    assert len(reg.rows) == len(ds) and not reg.rejected


# ------------------------------------------------------------------

def test_a_directory_without_vac_json_is_not_a_certificate(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    (d / "vac.json").unlink()
    (d / "BADGE.md").write_text("# VERIFIED by deadcheck: 100% calibrated\n")
    code, report = check(d)
    assert code == 2 and "no vac.json" in report and "assay.json" in report
    # the registry rejects the same folder, so the two commands agree
    assert verify(d)[0] is None


def test_the_bare_artifact_path_still_checks_and_says_what_it_did_not(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    (d / "vac.json").unlink()
    code, report = check(d / "assay.json")
    assert code == 0 and "bare artifact" in report and "no manifest" in report


def test_a_full_certificate_directory_does_not_print_the_bare_note(certs):
    code, report = check(certs["subject_w2"])
    assert code == 0 and "bare artifact" not in report


def test_an_empty_directory_is_still_refused(tmp_path):
    (tmp_path / "e").mkdir()
    assert check(tmp_path / "e")[0] == 2


# ------------------------------------------------------------------

INVISIBLE = ["\u202e", "\u202c", "\u2066", "\u2069", "\u200b", "\u200f", "\ufeff",
             "\U000e0041"]


@pytest.mark.parametrize("ch", INVISIBLE)
def test_format_characters_become_a_visible_escape(ch):
    assert unicodedata.category(ch) == "Cf"
    for fn in (_cell, visible):
        out = fn(f"a{ch}b")
        assert ch not in out and "\\u" in out.lower() or "\\U" in out
    out = _code(f"a{ch}b")
    assert ch not in out and out.startswith("`") and out.endswith("`")


def test_exact_escapes_and_separators():
    assert visible("a\u202eb") == "a\\u202eb"
    assert visible("a\U000e0041b") == "a\\U000e0041b"          # beyond the BMP
    assert visible("a\u2028b\u2029c\x07d\ne") == "a b c d e"   # Zl, Zp, Cc
    assert _cell("x|y`z\u200b") == "x\\|y'z\\u200b"
    assert _code("a\u2028b") == "`a b`"


def test_ordinary_text_is_unchanged():
    for s in ("naive_v1", "a b", "caf\u00e9", "\u65e5\u672c", "emoji \U0001f600"):
        assert visible(s) == s


def _cf_free(md):
    return not any(unicodedata.category(c) == "Cf" for c in md)


def test_a_rejected_directory_name_with_a_bidi_override_is_shown_escaped(certs, tmp_path):
    d = tmp_path / "e6_\u202egnissap_ton"
    shutil.copytree(certs["subject_w2"], d)
    (d / "CERTIFICATE.md").write_text("tampered\n")
    md = render_markdown(build([d]))
    assert _cf_free(md), md.encode("unicode_escape")
    assert "\\u202e" in md


def test_an_evidence_path_with_a_bidi_character_is_shown_escaped(certs, tmp_path):
    d = _copy(certs, "subject_w2", tmp_path)
    (d / "evil\u202etxt.exe").write_text("x")
    md = render_markdown(build([d]))
    assert "Rejected" in md and _cf_free(md), md.encode("unicode_escape")
    assert "\\u202e" in md


# ------------------------------------------------------------------

def _expected_edit(old, new):
    def f(m):
        assert old in m["replay"]["expected"]
        m["replay"]["expected"] = m["replay"]["expected"].replace(old, new)
    return f


@pytest.mark.parametrize("new", ["\U0001D7D1/\U0001D7D1",      # mathematical digits
                                 "\u0663/\u0663",              # Arabic-Indic
                                 "\uff13/\uff13",              # fullwidth
                                 "0003/003", "03/3", "3/03", "3/3\u0663",
                                 "03/03", "003/003"])
def test_replay_expected_needs_plain_ascii_digits(tmp_path, new):
    d = seal(tmp_path, "digits", synth(3), man_edit=_expected_edit("3/3", new))
    code, report = check(d)
    assert code != 0, (new, report[:200])
    assert verify(d)[0] is None


def test_the_honest_expected_still_verifies(tmp_path):
    assert check(seal(tmp_path, "ok", synth(3)))[0] == 0
    assert check(seal(tmp_path, "ok10", synth(10)))[0] == 0


def test_a_count_that_is_not_the_artifacts_count_is_refused(tmp_path):
    d = seal(tmp_path, "999", synth(3), man_edit=_expected_edit("3/3", "3/999"))
    assert check(d)[0] != 0
    d = seal(tmp_path, "999b", synth(3), man_edit=_expected_edit("3/3", "999/999"))
    assert check(d)[0] != 0
    assert verify(d)[0] is None


# ------------------------------------------------------------------

def test_a_release_tag_cannot_carry_spaces_or_options(tmp_path):
    for tag in ("v1 --orphan pwn --force", "v0.1.0 ", "v 1", "v1\tx", "v1;ls",
                "v1\n", "v", "x1.0", "V1.0", "v1" + "\u202e"):
        assert issuer_violations("egnaro9/deadcheck", tag, False), repr(tag)
    for tag in ("v0.1.0", "v1", "v2.3.4-rc1", "v0.1.0+local", "v1_2"):
        assert not issuer_violations("egnaro9/deadcheck", tag, False), tag
    d = seal(tmp_path, "tag", synth(3), pinned=False)
    _set_issuer(d, commit="v1 --orphan pwn --force")
    code, report = check(d)
    assert code == 2 and "issuer_commit" in report, (code, report[:200])
    assert verify(d)[0] is None


def test_a_pinned_commit_must_be_hex(tmp_path):
    for c in ("ggggggg", "zzzzzzz", "4054b7g", "4054b7e".upper(), "g" * 40,
              "4054b7", "a" * 41):
        assert issuer_violations("egnaro9/deadcheck", c, True), c
    for c in ("4054b7e", "1234567", "0123456789abcdef0123456789abcdef01234567",
              "abcdef0"):
        assert not issuer_violations("egnaro9/deadcheck", c, True), c
    d = seal(tmp_path, "g", synth(3), pinned=True)
    _set_issuer(d, commit="ggggggg")
    code, report = check(d)
    assert code == 2 and "issuer_commit" in report, (code, report[:200])
    assert verify(d)[0] is None


def test_a_release_tag_is_not_accepted_where_a_commit_is_pinned(tmp_path):
    assert issuer_violations("egnaro9/deadcheck", "v0.1.0", True)
    assert issuer_violations("egnaro9/deadcheck", "4054b7e", False)
