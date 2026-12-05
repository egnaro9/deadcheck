"""A verifier has to re-derive the headline from the raw counts, not take
derived fields on the issuer's word. Every test here edits a real bundle and
then reseals it with the package's own emitters (tests/bundlekit.py), which is
exactly what a forger with this repo can do.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from bundlekit import ROOT, forge, issue, load_aj, reseal, save_aj

from deadcheck import verify
from deadcheck.recompute import main as recompute_main


def _naive():
    from examples.flight_rubric import naive_v1
    return naive_v1


def _written():
    from examples.flight_rubric import written_v2
    return written_v2


def _rejected(d):
    row, reasons = verify(d)
    return row is None and len(reasons) > 0


def test_an_honest_bundle_still_lists_and_recomputes(tmp_path, capsys):
    d, _ = issue(tmp_path, _written())
    row, reasons = verify(d)
    assert row is not None, reasons
    assert recompute_main([str(d)]) == 0


def test_covered_flags_are_recomputed_from_the_counts_not_read(tmp_path, capsys):
    d, repo = issue(tmp_path, _naive())
    assert load_aj(d)["residual"], "naive_v1 must miss something for this test"

    def lie(aj):
        decoys = [c["checkpoint_id"] for c in aj["checkpoints"] if c["decoration"]]
        for c in aj["classes"]:
            if not c["covered"]:
                c.update(covered=True, covered_n=1, uncovered_n=0, claimed=True,
                         covering_checkpoints=decoys[:1] or
                         [aj["checkpoints"][0]["checkpoint_id"]])
                c["best_hits"] = max(c.get("best_hits", 0), 1)
        aj["residual"] = []
    forge(d, repo, lie)
    assert _rejected(d)
    assert recompute_main([str(d)]) == 1


def test_a_forged_supported_column_is_rejected(tmp_path):
    d, repo = issue(tmp_path, _written())
    assert load_aj(d)["power"]["underpowered"], "fixture must be underpowered"

    def lie(aj):
        aj["power"]["underpowered"] = []
        for c in aj["power"]["classes"]:
            c["conclusive"] = True
    forge(d, repo, lie)
    assert _rejected(d)


def test_a_probe_that_covers_a_class_cannot_report_zero_coverage(tmp_path):
    d, repo = issue(tmp_path, _written())

    def lie(aj):
        cls = aj["classes"][0]["defect_class"]
        aj["calibration"]["probes"][0]["covered_classes"] = [cls]
        aj["calibration"]["cheap_classes"] = [cls]
    forge(d, repo, lie)
    assert _rejected(d)


def test_dropping_a_probe_from_the_battery_is_rejected(tmp_path):
    d, repo = issue(tmp_path, _written())

    def lie(aj):
        aj["calibration"]["probes"] = [p for p in aj["calibration"]["probes"]
                                       if p["probe_id"] != "keyword"]
    forge(d, repo, lie)
    assert _rejected(d)


def test_a_policy_outside_its_range_is_rejected(tmp_path):
    """min_separation 0 would let a decoration checkpoint (separation 0)
    count as covering. CoveragePolicy refuses it; so must the verifier."""
    d, repo = issue(tmp_path, _naive())

    def lie(aj):
        aj["policy"]["min_separation"] = 0.0
        aj["power"]["threshold"] = 0.0
    forge(d, repo, lie)
    assert _rejected(d)


def test_lowering_the_recorded_policy_cannot_keep_stale_covered_flags(tmp_path):
    from examples.flight_rubric import overfire_v1
    d, repo = issue(tmp_path, overfire_v1)
    assert all(not c["covered"] for c in load_aj(d)["classes"])

    def lie(aj):
        aj["policy"]["max_false_alarm_rate"] = 0.5
        aj["power"]["threshold"] = aj["policy"]["min_separation"]
    forge(d, repo, lie)
    # Under the looser policy more checkpoints would cover, so the recorded
    # covered flags no longer follow from counts plus policy.
    assert _rejected(d)


def test_the_certificate_page_must_match_the_record(tmp_path):
    d, repo = issue(tmp_path, _naive())
    page = (d / "CERTIFICATE.md").read_text()
    (d / "CERTIFICATE.md").write_text(page.replace("1/3", "3/3"))
    # re-hash so only the content check can catch it
    from deadcheck.certificate import vac_manifest
    issuer = json.loads((d / "vac.json").read_text())["protocol"]["issuer"]
    (d / "vac.json").write_text(json.dumps(vac_manifest(d, repo, issuer), indent=1) + "\n")
    assert _rejected(d)
    assert recompute_main([str(d)]) == 1


def test_the_claim_headline_must_match_the_record(tmp_path):
    d, _ = issue(tmp_path, _naive())
    man = json.loads((d / "vac.json").read_text())
    man["claim"]["capability"] = man["claim"]["capability"].replace("1/3", "3/3")
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    assert _rejected(d)
    assert recompute_main([str(d)]) == 1


def test_recompute_rehashes_the_evidence(tmp_path):
    d, _ = issue(tmp_path, _written())
    (d / "assay.json").write_text((d / "assay.json").read_text() + "\n")
    assert recompute_main([str(d)]) == 1


def test_a_python_file_riding_in_a_bundle_is_rejected(tmp_path):
    d, repo = issue(tmp_path, _written())
    (d / "json.py").write_text("raise SystemExit('should never run')\n")
    reseal(d, repo)
    assert _rejected(d)
    assert recompute_main([str(d)]) == 1


def test_the_replay_recipe_never_runs_code_from_the_bundle(tmp_path):
    d, repo = issue(tmp_path, _written())
    marker = tmp_path / "PWNED"
    (d / "json.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\nfrom _json_real import *\n")
    replay = json.loads((d / "vac.json").read_text())["replay"]["commands"]
    text = " ".join(replay)
    assert "git clone" not in text and "pytest" not in text
    cmd = [c for c in replay if "deadcheck.recompute" in c or "deadcheck recompute" in c]
    assert cmd, replay
    argv = cmd[0].replace("<bundle-dir>", ".").split()
    if argv[0] == "python":
        argv[0] = sys.executable
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(d)}
    subprocess.run(argv, cwd=d, env=env, capture_output=True, text=True, timeout=60)
    assert not marker.exists(), "replay imported a module shipped in the bundle"


def test_the_replay_pins_a_full_commit(tmp_path):
    d, _ = issue(tmp_path, _written())
    man = json.loads((d / "vac.json").read_text())
    commit = man["protocol"]["issuer_commit"]
    assert len(commit) == 40 and all(c in "0123456789abcdef" for c in commit)


def test_power_and_the_board_use_the_covering_checkpoint(tmp_path):
    from deadcheck import (Checkpoint, Rubric, Specimen, SpecimenSet,
                           defect_classes, power)
    specs = [Specimen(f"c{i}", f"clean text number {i}") for i in range(12)]
    specs += [Specimen(f"r{i}", f"rotten text number {i}", defect_classes("rot"))
              for i in range(4)]
    m = SpecimenSet("m", specs)
    noisy = Checkpoint("cp_a_noisy", defect_classes("rot"),
                       lambda t: "rotten" in t or t.endswith("number 0"))
    clean = Checkpoint("cp_b_clean", defect_classes("rot"),
                       lambda t: "rotten" in t and not t.endswith("number 3"))
    from deadcheck import run
    a = run(Rubric("r", [noisy, clean]), m)
    (c,) = a.classes
    assert c.covering_checkpoints == ("cp_b_clean",)
    assert c.best_hits == 3
    assert abs(c.best_separation - 0.75) < 1e-9
    assert power(a).underpowered == ("rot",)


def test_out_dir_with_unrelated_files_is_refused(tmp_path):
    from deadcheck import AssayError
    d = tmp_path / "certs" / "x"
    d.mkdir(parents=True)
    (d / "notes.txt").write_text("mine")
    with pytest.raises(AssayError):
        issue(tmp_path, _written(), name="x")


def test_an_uppercase_hash_is_named_as_such(tmp_path):
    d, _ = issue(tmp_path, _written())
    man = json.loads((d / "vac.json").read_text())
    man["evidence"][0]["sha256"] = man["evidence"][0]["sha256"].upper()
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    row, reasons = verify(d)
    assert row is None
    assert any("lowercase hex" in r for r in reasons), reasons


def test_two_bundles_claiming_one_row_are_both_refused(tmp_path):
    # Keeping whichever sorts first let a forger displace a genuine bundle by
    # picking a name. A conflict lists neither, and names the other claimant.
    from deadcheck import build
    a, _ = issue(tmp_path, _written(), name="zz_genuine")
    b, _ = issue(tmp_path, _written(), name="aa_forger")
    for order in ([a, b], [b, a]):
        reg = build(order)
        assert reg.rows == ()
        assert sorted(x.path for x in reg.rejected) == ["aa_forger", "zz_genuine"]
        by = {x.path: " ".join(x.reasons) for x in reg.rejected}
        assert "CONFLICT" in by["aa_forger"] and "zz_genuine" in by["aa_forger"]
        assert "aa_forger" in by["zz_genuine"]
