"""Docs are claims. These pin the ones that can rot: numbers the commands
print, install instructions, house style, and the CI workflow's pins."""

from __future__ import annotations

import io
import re
import subprocess
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from bundlekit import ROOT

README = (ROOT / "README.md").read_text()


def _tracked():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True,
                         text=True).stdout.split()
    if not out:   # not a checkout (an sdist, say): scan the tree instead
        out = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*")
               if p.is_file() and ".git" not in p.parts]
    return [ROOT / p for p in out
            if p.endswith((".md", ".py", ".yml", ".yaml", ".toml", ".json", ".txt"))
            or p.endswith(".gitignore")]


def _cli(*argv):
    from deadcheck.cli import main
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(list(argv))
    return code, buf.getvalue()


@pytest.fixture(autouse=True)
def _at_root(monkeypatch):
    monkeypatch.chdir(ROOT)
    monkeypatch.syspath_prepend(str(ROOT))


def test_no_doc_or_message_names_the_bare_pypi_package():
    bare = re.compile(r"pip install\s+['\"]?deadcheck(\[[^\]]*\])?['\"]?(?!\s*@)(\s|$|`)")
    hits = [f"{p.relative_to(ROOT)}:{i}" for p in _tracked()
            for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1)
            if bare.search(line) and "test_docs_and_ci" not in p.name]
    assert not hits, hits


def test_no_en_or_em_dashes_anywhere():
    hits = [f"{p.relative_to(ROOT)}:{i}" for p in _tracked()
            for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1)
            if "\u2013" in line or "\u2014" in line]
    assert not hits, hits


def _block_after(marker: str) -> str:
    i = README.index(marker)
    j = README.index("```\n", README.index("```", i + len(marker)) + 3) + 4
    k = README.index("```", j)
    return README[j:k]


def test_the_power_block_is_real_output():
    code, out = _cli("power", "--pack", "packs.flight_v1:FLIGHT_V1",
                     "--rubric", "examples.flight_rubric:written_v2")
    block = _block_after("deadcheck power --pack packs.flight_v1:FLIGHT_V1 --rubric")
    for line in block.strip().splitlines():
        assert line in out, (line, out)


def test_the_calibration_block_is_real_output():
    code, out = _cli("calibrate", "--pack", "packs.flight_v1:FLIGHT_V1")
    i = README.index("CALIBRATION · flight_v1")
    block = README[i:README.index("```", i)]
    for line in block.strip().splitlines():
        assert line.strip() in out, (line, out)


def test_the_domain_paraphrase_rate_is_the_measured_one():
    code, out = _cli("attack", "--pack", "packs.flight_v1:FLIGHT_V1",
                     "--rubric", "examples.flight_rubric:written_v2",
                     "--evasions", "packs.flight_v1:EVASIONS", "--max-combined", "1")
    rate = re.search(r"evasion rate (\d+)%", out).group(1)
    assert f"Domain paraphrases still defeat it {rate}%" in " ".join(README.split())
    assert f"declares a {rate}% evasion" in " ".join(
        (ROOT / "BREAKING.md").read_text().split())


def test_the_naive_never_caught_count_is_the_measured_one():
    code, out = _cli("attack", "--pack", "packs.flight_v1:FLIGHT_V1",
                     "--rubric", "examples.flight_rubric:naive_v1")
    m = re.search(r"(\d+) caught, (\d+) never caught", out)
    caught, never = int(m.group(1)), int(m.group(2))
    words = {4: "four", 8: "eight", 9: "nine", 12: "twelve", 6: "six", 3: "three"}
    phrase = f"never catching {words.get(never, never)} of {words.get(caught + never, caught + never)}"
    assert phrase in " ".join(README.split()), phrase


def test_the_registry_sample_names_the_real_material():
    from deadcheck.ratchet import material_fingerprint
    from packs.flight_v1 import FLIGHT_V1
    fp = material_fingerprint(FLIGHT_V1.build())[:8]
    i = README.index("## The registry")
    section = README[i:README.index("## Verifying a bundle")]
    assert re.findall(r"flight_v1`? \(([0-9a-f]{8})\)", section) and \
        set(re.findall(r"flight_v1`? \(([0-9a-f]{8})\)", section)) == {fp}


def test_pack_size_claims_match_the_pack():
    from packs.flight_v1 import FLIGHT_V1
    m = FLIGHT_V1.build()
    per_class = {c: len(m.carrying(c)) for c in m.present_defects}
    assert set(per_class.values()) == {4}
    flat = " ".join(README.split())
    assert "three defective specimens per class" not in flat
    src = (ROOT / "packs" / "flight_v1.py").read_text()
    assert "Nine clean bases" not in src and "nine injections" not in src.lower()


def test_the_public_material_section_names_the_real_paths():
    i = README.index("## What is public and what is not")
    section = README[i:README.index("## Break it")]
    assert "packs/flight_v1.py" in section
    assert "seed specimen pack\nin `examples/`" not in section
    assert "seed pack in examples/" not in (ROOT / ".gitignore").read_text()


WORKFLOW = ROOT / ".github" / "workflows" / "deadcheck.yml"


def test_every_action_is_pinned_to_a_commit():
    uses = re.findall(r"uses:\s*(\S+)", WORKFLOW.read_text())
    assert uses
    for u in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), u


def test_the_workflow_is_read_only_and_pins_its_tool_installs():
    text = WORKFLOW.read_text()
    assert re.search(r"^permissions:\s*\n\s+contents:\s*read", text, re.M)
    for m in re.findall(r"git\+https://[^\s'\"]+", text):
        assert re.search(r"@[0-9a-f]{40}$", m), m


def test_the_matrix_covers_every_supported_python():
    text = WORKFLOW.read_text()
    for v in ("3.11", "3.12", "3.13"):
        assert f'"{v}"' in text, v
