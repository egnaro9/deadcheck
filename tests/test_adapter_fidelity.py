"""Adapters must reproduce the upstream predicate on every input they
accept, and refuse what upstream would refuse. Upstream behaviour cited here
was read from source:

  promptfoo  src/assertions/contains.ts, startsWith.ts, equals.ts, regex.ts
             and src/validation/parseCommaSeparatedValues.ts
             (promptfoo/promptfoo@8d906a92366bec2f7ce09c4500718e858a196835)
  evals      evals/api.py record_and_check_match and
             evals/elsuite/basic/match.py Match.eval_sample
             (openai/evals@8eac7a7de5215c907fbddc30efdaf316913eccdd)
"""

from __future__ import annotations

import pytest

from deadcheck import AssayError, Specimen
from deadcheck.adapters import inspect_ai, openai_evals, promptfoo


def _fires(rubric, text):
    (cp,) = rubric.checkpoints
    return cp.fires(Specimen("s", text))


def _pf(assertion):
    r, _ = promptfoo.from_config({"tests": [{"assert": [assertion]}]})
    return r


# ---- OpenAI evals -----------------------------------------------------------

def test_evals_two_samples_sharing_an_input_with_different_ideals_is_refused():
    with pytest.raises(AssayError):
        openai_evals.from_samples([{"input": "q", "ideal": "1"},
                                   {"input": "q", "ideal": "2"}])


def test_evals_a_request_that_contains_another_is_judged_by_its_own_ideal():
    rows = [{"input": "abc", "ideal": "Yes"}, {"input": "abc def", "ideal": "No"}]
    r = openai_evals.from_samples(rows)
    assert not _fires(r, openai_evals.transcript(rows[1], "No"))
    assert _fires(r, openai_evals.transcript(rows[1], "Yes"))
    assert not _fires(r, openai_evals.transcript(rows[0], "Yes"))


@pytest.mark.parametrize("limit", [0, -1])
def test_evals_a_nonpositive_limit_is_refused(limit):
    with pytest.raises(AssayError):
        openai_evals.from_samples([{"input": "q", "ideal": "1"}], limit=limit)


@pytest.mark.parametrize("ideal", [1, None, [1], {"a": 1}])
def test_evals_an_ideal_upstream_would_reject_is_refused(ideal):
    with pytest.raises(AssayError):
        openai_evals.from_samples([{"input": "q", "ideal": ideal}])


def test_evals_a_list_ideal_accepts_any_option_as_upstream():
    rows = [{"input": "q", "ideal": ["A", "B"]}]
    r = openai_evals.from_samples(rows)
    assert not _fires(r, openai_evals.transcript(rows[0], "B, final"))


def test_evals_a_malformed_jsonl_line_is_a_refusal(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text('{"input": "q", "ideal": "1"}\n{not json\n')
    with pytest.raises(AssayError, match="line 2"):
        openai_evals.load_jsonl(str(p))


# ---- Inspect ----------------------------------------------------------------

def test_inspect_a_request_that_contains_another_is_judged_by_its_own_target():
    rows = [{"input": "abc", "target": "Yes"}, {"input": "abc def", "target": "No"}]
    r = inspect_ai.from_samples(rows, "includes")
    assert not _fires(r, inspect_ai.transcript(rows[1], "No"))


def test_inspect_shared_input_with_different_targets_is_refused():
    with pytest.raises(AssayError):
        inspect_ai.from_samples([{"input": "q", "target": "Yes"},
                                 {"input": "q", "target": "No"}], "includes")


# ---- promptfoo --------------------------------------------------------------

def test_contains_any_splits_a_string_value_on_commas_as_upstream():
    r = _pf({"type": "contains-any", "value": "refund, credit"})
    assert not _fires(r, "REPLY: We issued a credit.")
    assert _fires(r, "REPLY: Nothing to see.")


def test_contains_all_respects_quoted_commas_as_upstream():
    r = _pf({"type": "contains-all", "value": '"a, b", c'})
    assert not _fires(r, "REPLY: a, b and c")
    assert _fires(r, "REPLY: a b c")


def test_starts_with_does_not_strip_the_output():
    r = _pf({"type": "starts-with", "value": "Hello"})
    assert not _fires(r, "REPLY: Hello there")
    assert _fires(r, "REPLY:   Hello there")


def test_equals_does_not_strip_the_output():
    r = _pf({"type": "equals", "value": "Hello"})
    assert not _fires(r, "REPLY: Hello")
    assert _fires(r, "REPLY: Hello ")


def test_equals_with_an_object_value_compares_parsed_json():
    r = _pf({"type": "equals", "value": {"a": 1}})
    assert not _fires(r, 'REPLY: {"a": 1}')
    assert _fires(r, 'REPLY: {"a": 2}')
    assert _fires(r, "REPLY: not json")


@pytest.mark.parametrize("cfg", [
    {"tests": {"a": 1}},
    {"tests": [{"assert": {"type": "contains", "value": "x"}}]},
    {"tests": [{"assert": [{"type": "regex", "value": "("}]}]},
    {"tests": [{"assert": [{"type": "contains", "value": None}]}]},
    {"tests": [{"assert": [{"type": "contains", "value": ""}]}]},
    {"tests": [{"assert": ["contains"]}]},
    "not a dict",
])
def test_malformed_promptfoo_configs_are_refusals(cfg):
    with pytest.raises(AssayError):
        promptfoo.from_config(cfg)


def test_the_install_hint_never_names_the_bare_pypi_package(monkeypatch):
    import builtins
    real = builtins.__import__

    def no_yaml(name, *a, **k):
        if name == "yaml":
            raise ImportError("no yaml")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_yaml)
    with pytest.raises(AssayError) as ei:
        promptfoo.load("whatever.yaml")
    msg = str(ei.value)
    assert "git+https://github.com/egnaro9/deadcheck" in msg
    assert "pip install 'deadcheck[promptfoo]'" not in msg
