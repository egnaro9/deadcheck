"""Crashes are exit 2, never a finding; hostile names never reach a terminal
raw; the CI file keeps the properties it claims."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest

from bundlekit import ROOT, issue

WF = (ROOT / ".github" / "workflows" / "deadcheck.yml").read_text()


def _module(tmp_path, body):
    name = f"m_{uuid.uuid4().hex[:8]}"
    (tmp_path / f"{name}.py").write_text(body)
    return name


PACK_SRC = '''
from deadcheck import Base, Injection, Pack
def boom(t):
    raise ValueError("injection blew up")
P = Pack("p", [Base("b1", "REQUEST: q\\nREPLY: a")],
         [Injection("i1", "some_class", boom)])
'''


def test_an_injection_that_raises_exits_2_with_one_line(tmp_path, monkeypatch, capsys):
    from deadcheck.cli import main
    monkeypatch.chdir(tmp_path)
    name = _module(tmp_path, PACK_SRC)
    assert main(["calibrate", "--pack", f"{name}:P"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("deadcheck: ") and "injection 'i1' raised ValueError" in err
    assert "Traceback" not in err


def test_a_module_that_exits_zero_on_import_is_not_a_clean_run(tmp_path, monkeypatch, capsys):
    from deadcheck.cli import main
    monkeypatch.chdir(tmp_path)
    name = _module(tmp_path, "import sys\nsys.exit(0)\n")
    assert main(["calibrate", "--pack", f"{name}:X"]) == 2
    assert "SystemExit" in capsys.readouterr().err


def test_an_unexpected_exception_is_exit_2(tmp_path, monkeypatch, capsys):
    # A pack whose build() raises something that is not an AssayError, from
    # code deadcheck does not wrap, still exits 2 with one line.
    from deadcheck.cli import main
    monkeypatch.chdir(tmp_path)
    name = _module(tmp_path, "class Weird:\n    def __iter__(self):\n"
                              "        raise KeyError('surprise')\nX = Weird()\n")
    assert main(["attack", "--pack", "packs.flight_v1:FLIGHT_V1", "--rubric",
                 "examples.flight_rubric:written_v2", "--evasions", f"{name}:X"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("deadcheck: ") and "KeyError" in err


def test_recompute_refusals_go_to_stderr_with_the_prefix(tmp_path, capsys):
    from deadcheck.recompute import main
    assert main([str(tmp_path / "nosuch")]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("deadcheck: no such bundle")


def test_recompute_of_dot_names_the_directory(tmp_path, monkeypatch, capsys):
    from deadcheck.recompute import main
    d = tmp_path / "bundle_here"
    d.mkdir()
    (d / "assay.json").write_text("{}")
    monkeypatch.chdir(d)
    assert main(["."]) == 1
    assert "in bundle_here" in capsys.readouterr().out


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_a_fifo_named_like_evidence_never_hangs_the_verifier(tmp_path):
    from examples.flight_rubric import written_v2
    d, _ = issue(tmp_path, written_v2)
    (d / "probes.json").unlink()
    os.mkfifo(d / "probes.json")
    code = ("import sys, pathlib; from deadcheck import verify; "
            "r = verify(pathlib.Path(sys.argv[1])); "
            "assert r[0] is None and any('probes.json' in x for x in r[1]), r")
    p = subprocess.run([sys.executable, "-c", code, str(d)], capture_output=True,
                       text=True, timeout=30, cwd=ROOT,
                       env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert p.returncode == 0, p.stderr


def test_the_example_runs_as_a_script():
    p = subprocess.run([sys.executable, str(ROOT / "examples" / "flight_rubric.py")],
                       capture_output=True, text=True, timeout=120, cwd=ROOT)
    assert p.returncode == 0, p.stderr
    assert "The ratchet" in p.stdout


# ------------------------------------------------------------ CI contract

def test_ci_ratchets_against_the_base_branch_not_the_pr():
    assert "git show FETCH_HEAD:capability.json" in WF
    assert "ci/ratchet_against_base.py" in WF
    assert "--baseline capability.json" not in WF


def test_ci_tamper_step_asserts_its_edit_applied():
    step = WF[WF.index("An edited bundle is rejected"):]
    assert "assert p.read_text() != before" in step
    assert "sed -i" not in step
    # and a crash (any nonzero) cannot pass for a rejection
    assert '[ "$rc" -eq 1 ] && grep -q "^INCONSISTENT' in step


def test_module_entry_points_turn_a_crash_into_exit_2(monkeypatch, capsys, tmp_path):
    import deadcheck.recompute as rc
    import deadcheck.replay as rp

    def boom(*a, **k):
        raise TypeError("kaboom")
    monkeypatch.setattr(rc, "check", boom)
    monkeypatch.setattr(rp, "replay", boom)
    assert rc.main([str(tmp_path)]) == 2
    assert rp.main([str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert err.count("deadcheck: could not") == 2 and "Traceback" not in err


def test_ci_pins_its_tools_and_checks_the_console_script():
    assert "PIP_CONSTRAINT: ci/constraints.txt" in WF
    cons = (ROOT / "ci" / "constraints.txt").read_text()
    for pin in ("pytest==", "setuptools==", "wheel=="):
        assert pin in cons
    assert "import deadcheck.cli" in WF and "wheelvenv/bin/deadcheck --help" in WF


def test_ci_power_step_only_tolerates_a_finding():
    step = WF[WF.index("The sample must support its own verdicts"):]
    step = step[:step.index("- name:")]
    assert "continue-on-error" not in step
    assert 'if [ "$rc" -gt 1 ]; then exit "$rc"; fi' in step


def test_ci_replays_both_bundles():
    assert "deadcheck replay certs/written certs/naive" in WF
    assert "registry --replay ." in WF


def test_base_ratchet_script_flags_a_weaker_new_format_baseline():
    sys.path.insert(0, str(ROOT / "ci"))
    try:
        from ratchet_against_base import shared_regressions
    finally:
        sys.path.remove(str(ROOT / "ci"))
    import json
    cur = json.loads((ROOT / "capability.json").read_text())
    base = json.loads(json.dumps(cur))
    assert shared_regressions(base, cur) == []
    weaker = json.loads(json.dumps(cur))
    cid = next(iter(weaker["checkpoints"]))
    del weaker["checkpoints"][cid]
    assert any(cid in x for x in shared_regressions(base, weaker))
    name = next(n for n, c in weaker["classes"].items() if c["covered"])
    weaker["classes"][name]["covered"] = False
    assert any(name in x for x in shared_regressions(base, weaker))
