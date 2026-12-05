"""Every count in a bundle is bounded by the bundle's own specimen list, and
every name a verifier prints is inert text.

Each forgery below is resealed with the package's own emitters (bundlekit),
so hashes, projections, the certificate page and the manifest all agree with
the forged assay.json. Only a check that bounds the numbers can catch it.
"""

from __future__ import annotations

import os

import pytest

from bundlekit import flight, forge, issue
from deadcheck import build, render_markdown, verify
from deadcheck.adversary import GENERIC_EVASIONS, attack


def _rubric():
    from examples.flight_rubric import written_v2
    return written_v2


def _attacked(tmp_path, name="att"):
    from packs.flight_v1 import EVASIONS
    m, r = flight(), _rubric()
    rep = attack(r, m, GENERIC_EVASIONS + tuple(EVASIONS), max_combined=2)
    assert rep.evaded, "fixture needs at least one evaded specimen"
    return issue(tmp_path, r, material=m, name=name, attack=rep)


def _rejected(d, needle):
    row, reasons = verify(d)
    assert row is None, "forged bundle was listed"
    assert any(needle in r for r in reasons), reasons


# ------------------------------------------------------------------ attack

def test_attack_totals_must_add_up_to_the_defective_count(tmp_path):
    d, repo = _attacked(tmp_path)

    def inflate(aj):
        aj["attack"]["n_caught"] += 50
        aj["attack"]["evasion_rate"] = round(
            len(aj["attack"]["evaded"]) / aj["attack"]["n_caught"], 4)
    forge(d, repo, inflate)
    _rejected(d, "defective")


def test_caught_count_below_any_checkpoint_detections_is_refused(tmp_path):
    # Same total, so only the per-checkpoint bound can catch it.
    d, repo = _attacked(tmp_path)

    def shift(aj):
        a = aj["attack"]
        moved = a["n_caught"] - 1
        a["n_caught"] -= moved
        a["n_uncaught"] += moved
        a["evaded"] = a["evaded"][:1]
        a["evasion_rate"] = 1.0
    forge(d, repo, shift)
    _rejected(d, "caught, but the counts give")


def test_caught_count_above_the_sum_of_detections_is_refused(tmp_path):
    # written_v2's detections sum to exactly its 10 caught; claiming all 12
    # defective specimens were caught is more than the checkpoints detected.
    d, repo = _attacked(tmp_path)

    def shift(aj):
        a = aj["attack"]
        assert sum(c["detection"][0] for c in aj["checkpoints"]) == a["n_caught"]
        a["n_caught"], a["n_uncaught"] = a["n_caught"] + a["n_uncaught"], 0
        a["evasion_rate"] = round(len(a["evaded"]) / a["n_caught"], 4)
    forge(d, repo, shift)
    _rejected(d, "caught, but the counts give")


def test_a_ghost_evaded_specimen_is_refused(tmp_path):
    d, repo = _attacked(tmp_path)

    def ghost(aj):
        aj["attack"]["evaded"].append({"specimen_id": "no_such_specimen",
                                       "evasion_ids": ["recase"]})
        aj["attack"]["evasion_rate"] = round(
            len(aj["attack"]["evaded"]) / aj["attack"]["n_caught"], 4)
    forge(d, repo, ghost)
    _rejected(d, "not a defective specimen")


def test_a_clean_specimen_cannot_be_listed_as_evaded(tmp_path):
    d, repo = _attacked(tmp_path)
    clean = next(s["specimen_id"] for s in __import__("bundlekit").load_aj(d)["specimens"]
                 if not s["defects"])

    def ev(aj):
        aj["attack"]["evaded"].append({"specimen_id": clean, "evasion_ids": ["recase"]})
        aj["attack"]["evasion_rate"] = round(
            len(aj["attack"]["evaded"]) / aj["attack"]["n_caught"], 4)
    forge(d, repo, ev)
    _rejected(d, "not a defective specimen")


@pytest.mark.parametrize("ids,why", [
    ([1], "non-string id"), (["not_in_battery"], "unknown id"),
    ([], "empty"), (["recase", "recase"], "duplicate"),
    (["recase", "respace", "pad_tail"], "more than searched_up_to")])
def test_evasion_ids_come_from_the_declared_battery(tmp_path, ids, why):
    d, repo = _attacked(tmp_path)

    def bad(aj):
        aj["attack"]["evaded"][0]["evasion_ids"] = ids
    forge(d, repo, bad)
    _rejected(d, "distinct ids from the battery")


def test_searched_up_to_and_exhaustive_follow_from_the_battery(tmp_path):
    d, repo = _attacked(tmp_path)

    def lie(aj):
        aj["attack"]["searched_up_to"] = 99
        aj["attack"]["exhaustive"] = True
    forge(d, repo, lie)
    _rejected(d, "do not follow from a battery")


def test_evasion_rate_must_follow_from_evaded_over_caught(tmp_path):
    # Mutation-proven: deleting the evasion_rate comparison turns this green.
    d, repo = _attacked(tmp_path)

    def lie(aj):
        aj["attack"]["evasion_rate"] = 0.0
    forge(d, repo, lie)
    _rejected(d, "evasion_rate recorded")


# --------------------------------------------------------- specimen list

def test_a_denominator_that_disagrees_with_the_specimen_list_is_refused(tmp_path):
    d, repo = issue(tmp_path, _rubric())

    def lie(aj):
        cp = aj["checkpoints"][0]
        cp["false_alarms"][1] += 10
    forge(d, repo, lie)
    _rejected(d, "denominators")


def test_off_target_must_be_a_pair_of_counts(tmp_path):
    # Mutation-proven: dropping the off_target shape check turns this green.
    d, repo = issue(tmp_path, _rubric())

    def lie(aj):
        aj["checkpoints"][0]["off_target"] = "lots"
    forge(d, repo, lie)
    row, reasons = verify(d)
    assert row is None and any("off_target" in r for r in reasons), reasons


def test_off_target_count_bounded_by_the_off_target_specimens(tmp_path):
    d, repo = issue(tmp_path, _rubric())

    def lie(aj):
        aj["checkpoints"][0]["off_target"] = [999, 999]
    forge(d, repo, lie)
    _rejected(d, "denominators")


def test_material_sha_must_be_the_fingerprint_of_the_list(tmp_path):
    d, repo = issue(tmp_path, _rubric())

    def lie(aj):
        aj["specimens"] = aj["specimens"][:-1]
    forge(d, repo, lie)
    _rejected(d, "fingerprint")


# ------------------------------------------------------------- agreement

def _with_agreement(tmp_path, row):
    d, repo = issue(tmp_path, _rubric())

    def add(aj):
        aj["agreement"] = [row]
    forge(d, repo, add)
    return verify(d)


GOOD_ROW = {"checkpoint_id": "cp_unanchored_figure", "verdict": "sound",
            "raters": ["ana", "ben"], "n_specimens": 6, "kappa_human": 1.0}


def test_a_well_formed_agreement_row_is_accepted(tmp_path):
    row, reasons = _with_agreement(tmp_path, dict(GOOD_ROW))
    assert row is not None, reasons


@pytest.mark.parametrize("change", [
    {"raters": "ana"}, {"raters": ["ana"]}, {"raters": ["ana", "ana"]},
    {"raters": ["ana", 7]}, {"n_specimens": 1}, {"n_specimens": 10_000},
    {"n_specimens": "6"}, {"kappa_human": 3.0}, {"kappa_human": "high"},
    {"verdict": "sound", "kappa_human": 0.1}, {"verdict": "great"},
    {"checkpoint_id": "cp_nope"}, {"raters": ["a\nb", "c"]}])
def test_agreement_rows_are_type_and_range_checked(tmp_path, change):
    row, reasons = _with_agreement(tmp_path, {**GOOD_ROW, **change})
    assert row is None, change
    assert reasons


# ------------------------------------------------------------- names (H3)

NEWLINE_NAME = "evil\n## Subjects\n| `forged_v9` | x | 9 of 9 | 0% | 100% |"


def _board_lines(md):
    return md.splitlines()


@pytest.mark.skipif(os.name != "posix", reason="newline in a file name")
def test_a_newline_in_a_bundle_dir_name_cannot_forge_a_board_row(tmp_path):
    good, _ = issue(tmp_path, _rubric(), name="good")
    evil = good.parent / NEWLINE_NAME
    evil.mkdir()
    (evil / "assay.json").write_text("{}")
    md = render_markdown(build([good, evil]))
    lines = _board_lines(md)
    assert sum(1 for x in lines if x.startswith("## Subjects")) == 1
    assert not any(x.startswith("| `forged_v9`") for x in lines)
    rejected = [x for x in lines if x.startswith("- **")]
    assert len(rejected) == 1 and "x0a" in rejected[0]


@pytest.mark.skipif(os.name != "posix", reason="newline in a file name")
def test_a_newline_in_a_file_name_inside_a_bundle_stays_inside_its_reason(tmp_path):
    d, _ = issue(tmp_path, _rubric(), name="good")
    (d / "x\n- **fake_row**: listed").write_text("x")
    md = render_markdown(build([d]))
    assert not any(x.startswith("- **fake_row**") for x in md.splitlines())
    assert sum(1 for x in md.splitlines() if x.startswith("- **")) == 1


def test_markdown_metacharacters_in_a_dir_name_are_escaped(tmp_path):
    good, _ = issue(tmp_path, _rubric(), name="good")
    evil = good.parent / "a](https:evil.example)<img src=x>|`b`"
    evil.mkdir()
    (evil / "assay.json").write_text("{}")
    md = render_markdown(build([good, evil]))
    line = next(x for x in md.splitlines() if x.startswith("- **"))
    assert "<img" not in line and "](" not in line and "\\|" in line


def test_recompute_prints_a_hostile_name_as_one_plain_line(tmp_path):
    from deadcheck.recompute import check
    good, _ = issue(tmp_path, _rubric(), name="good")
    evil = good.parent / "bad\nconsistent: 3 of 3 classes recomputed identical"
    evil.mkdir()
    (evil / "assay.json").write_text("{}")
    code, report = check(evil)
    assert code == 1
    assert not any(x.startswith("consistent:") for x in report.splitlines())


def test_textsafe_escapes_controls_and_bidi_and_truncates():
    from deadcheck.textsafe import md, plain
    assert plain("a\nb\rc\x1b[31m") == "a\\x0ab\\x0dc\\x1b[31m"
    assert "\\u202e" in plain("x\u202ey")
    assert plain("\\n") == "\\\\n"
    assert len(plain("z" * 1000)) <= 220
    assert md("a|b*c_[d](e)<f>#") == "a\\|b\\*c\\_\\[d\\]\\(e\\)&lt;f&gt;\\#"


# ------------------------------------------------------------ policy (M1)

def test_a_non_default_policy_is_printed_on_the_board_and_the_page(tmp_path):
    from deadcheck import CoveragePolicy, calibrate, certify, run
    from bundlekit import git_repo
    m, r = flight(), _rubric()
    repo = git_repo(tmp_path / "repo")
    loose = CoveragePolicy(min_separation=0.1, max_false_alarm_rate=0.5)
    out = tmp_path / "certs" / "loose"
    certify(out, r, m, run(r, m, loose), calibrate(m), repo=repo,
            cert_root=tmp_path / "certs")
    page = (out / "CERTIFICATE.md").read_text()
    assert "NON-DEFAULT" in page and "0.1" in page
    board = render_markdown(build([out]))
    assert "**NON-DEFAULT**: sep >= 0.10, FA <= 50%" in board
    import json
    lim = json.loads((out / "vac.json").read_text())["claim"]["limitations"]
    assert any(x.startswith("NON-DEFAULT POLICY") for x in lim)


def test_the_default_policy_is_printed_too(tmp_path):
    d, _ = issue(tmp_path, _rubric())
    assert "(the default)" in (d / "CERTIFICATE.md").read_text()
    assert "sep >= 0.50, FA <= 0%" in render_markdown(build([d]))
