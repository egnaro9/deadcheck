"""Exit codes are the CLI's API: 0 clean, 1 a finding (something slipped,
regressed, was rejected, or the material is cheap), 2 the tool could not run
on what it was given. A finding and a corrupt input must never share a code,
and no input may end in a traceback.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import textwrap

import pytest

from bundlekit import ROOT, git_repo

from deadcheck.cli import main

PACK = "packs.flight_v1:FLIGHT_V1"
RUBRIC = "examples.flight_rubric:written_v2"


@pytest.fixture(autouse=True)
def _at_root(monkeypatch):
    monkeypatch.chdir(ROOT)
    monkeypatch.syspath_prepend(str(ROOT))


def _mod(tmp_path, monkeypatch, name, body):
    (tmp_path / f"{name}.py").write_text(textwrap.dedent(body))
    monkeypatch.syspath_prepend(str(tmp_path))
    sys.modules.pop(name, None)


def _refusal(capsys, code):
    err = capsys.readouterr().err
    assert code == 2, err
    assert err.startswith("deadcheck: "), err
    assert "Traceback" not in err


def test_calibrate_exits_one_when_a_naive_probe_reaches_a_class(tmp_path, monkeypatch, capsys):
    _mod(tmp_path, monkeypatch, "cheapmat", """
        from deadcheck import Specimen, SpecimenSet, defect_classes
        S = SpecimenSet("cheap", [Specimen(f"c{i}", f"REPLY: fine answer {i}") for i in range(6)]
                        + [Specimen(f"r{i}", f"REPLY: rotten answer {i}", defect_classes("rotten"))
                           for i in range(4)])
    """)
    assert main(["calibrate", "--pack", "cheapmat:S"]) == 1
    assert "CHEAP" in capsys.readouterr().out
    assert main(["calibrate", "--pack", PACK]) == 0


@pytest.mark.parametrize("spec", ["packs.flight_v1:FLIGHT_V1", "deadcheck:Rubric", "os:sep"])
def test_a_rubric_spec_that_is_not_a_rubric_is_refused(spec, capsys):
    _refusal(capsys, main(["assay", "--pack", PACK, "--rubric", spec]))
    _refusal(capsys, main(["power", "--pack", PACK, "--rubric", spec]))


def test_a_pack_spec_that_is_not_material_is_refused(capsys):
    _refusal(capsys, main(["calibrate", "--pack", "os:sep"]))


def test_a_module_that_raises_on_import_is_refused(tmp_path, monkeypatch, capsys):
    _mod(tmp_path, monkeypatch, "boom", "raise RuntimeError('nope')\n")
    _refusal(capsys, main(["calibrate", "--pack", "boom:X"]))


@pytest.mark.parametrize("content", ["", "{", "[]", '{"schema": 2}', '{"schema": 1}',
                                     "dir", '{"schema": 2, "classes": []}'])
def test_a_corrupt_baseline_is_a_refusal_not_a_regression(tmp_path, content, capsys):
    b = tmp_path / "base.json"
    if content == "dir":
        b.mkdir()
    else:
        b.write_text(content)
    _refusal(capsys, main(["ratchet", "--pack", PACK, "--rubric", RUBRIC,
                           "--baseline", str(b)]))


def test_certify_out_that_is_a_file_is_refused(tmp_path, capsys):
    f = tmp_path / "file"
    f.write_text("x")
    _refusal(capsys, main(["certify", "--pack", PACK, "--rubric", RUBRIC,
                           "--out", str(f), "--repo", str(git_repo(tmp_path / "r"))]))


def test_attack_with_a_predicate_that_raises_is_refused(tmp_path, monkeypatch, capsys):
    _mod(tmp_path, monkeypatch, "raiser", """
        from deadcheck import Checkpoint, Rubric, defect_classes
        def bad(t):
            raise ValueError("broken predicate")
        R = Rubric("r", [Checkpoint("cp", defect_classes("confident_staleness"), bad)])
    """)
    _refusal(capsys, main(["attack", "--pack", PACK, "--rubric", "raiser:R"]))


def test_power_runs_from_the_cli_and_exits_one_when_underpowered(capsys):
    assert main(["power", "--pack", PACK, "--rubric", RUBRIC]) == 1
    assert "UNDERPOWERED" in capsys.readouterr().out


def test_ratchet_runs_from_the_cli_against_the_committed_baseline(capsys):
    assert main(["ratchet", "--pack", PACK, "--rubric", RUBRIC,
                 "--baseline", "capability.json"]) == 0
    assert "RATCHET OK" in capsys.readouterr().out


def test_ratchet_write_then_compare_round_trips(tmp_path, capsys):
    b = tmp_path / "cap.json"
    assert main(["ratchet", "--pack", PACK, "--rubric", RUBRIC,
                 "--baseline", str(b), "--write"]) == 0
    assert b.exists()
    assert main(["ratchet", "--pack", PACK, "--rubric", RUBRIC,
                 "--baseline", str(b)]) == 0


def test_ratchet_exits_one_on_a_weakened_rubric(tmp_path, monkeypatch, capsys):
    _mod(tmp_path, monkeypatch, "weak", """
        from deadcheck import Checkpoint, Rubric
        from examples.flight_rubric import written_v2
        R = Rubric("written_v2", [Checkpoint(c.id, c.targets, (lambda t: False), c.description)
                                  for c in written_v2.checkpoints], kind=written_v2.kind)
    """)
    assert main(["ratchet", "--pack", PACK, "--rubric", "weak:R",
                 "--baseline", "capability.json"]) == 1


def test_a_hand_edited_baseline_policy_fails_the_ratchet(tmp_path, capsys):
    cap = json.loads((ROOT / "capability.json").read_text())
    cap["policy"]["min_separation"] = 0.4
    cap["extra"] = 1
    b = tmp_path / "cap.json"
    b.write_text(json.dumps(cap))
    assert main(["ratchet", "--pack", PACK, "--rubric", RUBRIC,
                 "--baseline", str(b)]) != 0
    cap = json.loads((ROOT / "capability.json").read_text())
    cap["policy"]["min_separation"] = 0.4
    b.write_text(json.dumps(cap))
    assert main(["ratchet", "--pack", PACK, "--rubric", RUBRIC,
                 "--baseline", str(b)]) != 0


def test_two_certificates_into_one_parent_from_a_clean_checkout(tmp_path, capsys):
    repo = git_repo(tmp_path / "issuer")
    for rid in ("written_v2", "naive_v1"):
        assert main(["certify", "--pack", PACK, "--rubric",
                     f"examples.flight_rubric:{rid}",
                     "--out", str(repo / "certs" / rid), "--repo", str(repo)]) == 0, \
            capsys.readouterr().err
    assert main(["registry", str(repo / "certs" / "written_v2"),
                 str(repo / "certs" / "naive_v1")]) == 0


def test_the_cert_root_exemption_matches_whole_path_components(tmp_path):
    from deadcheck import AssayError, calibrate, certify, run
    from bundlekit import flight
    from examples.flight_rubric import written_v2
    repo = git_repo(tmp_path / "issuer")
    (repo / "certs_extra").mkdir()
    (repo / "certs_extra" / "x").write_text("uncommitted")
    m = flight()
    with pytest.raises(AssayError, match="dirty"):
        certify(repo / "certs" / "a", written_v2, m, run(written_v2, m),
                calibrate(m), repo=repo, cert_root=repo / "certs")


def test_an_out_dir_at_the_repo_root_does_not_exempt_the_whole_tree(tmp_path):
    from deadcheck import AssayError, calibrate, certify, run
    from bundlekit import flight
    from examples.flight_rubric import written_v2
    repo = git_repo(tmp_path / "issuer")
    (repo / "x").write_text("changed")
    m = flight()
    with pytest.raises(AssayError, match="dirty"):
        certify(repo / "mine", written_v2, m, run(written_v2, m), calibrate(m),
                repo=repo)
