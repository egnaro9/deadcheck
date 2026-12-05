"""The promptfoo adapter grades the way promptfoo's JavaScript does.

tests/data/js_oracle.json was produced by running the upstream semantics in
Node.js v24.22.1 (`new RegExp(p).test(t)` as in promptfoo
src/assertions/regex.ts, `String(x)` for scalar values, and
`util.isDeepStrictEqual(JSON.parse(a), JSON.parse(b))` as in
src/assertions/equals.ts at promptfoo 8d906a9). This suite replays every case
in Python and requires the same answer, so no Node is needed to run it.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from deadcheck.adapters.promptfoo import (_js_deep_equal, _js_json_parse,
                                          _js_string, from_config, js_regex)
from deadcheck.model import AssayError

ORACLE = json.loads((Path(__file__).parent / "data" / "js_oracle.json").read_text())


def test_regex_matches_javascript_on_every_oracle_case():
    wrong = []
    for p, row in zip(ORACLE["pats"], ORACLE["re"]):
        rx = js_regex(p)
        for t, want in zip(ORACLE["texts"], row):
            if (rx.search(t) is not None) != want:
                wrong.append((p, t, want))
    assert not wrong, wrong[:10]
    assert len(ORACLE["pats"]) * len(ORACLE["texts"]) >= 400


def test_number_strings_match_javascript():
    for r, want in zip(ORACLE["nums_repr"], ORACLE["num"]):
        x = ast.literal_eval(r)                    # repr of a float or int
        assert _js_string(x) == want, (r, want)


def test_deep_equal_matches_javascript():
    for (a, b), want in zip(ORACLE["eq_pairs"], ORACLE["eq"]):
        assert _js_deep_equal(_js_json_parse(a), _js_json_parse(b)) == want, (a, b)


@pytest.mark.parametrize("pat", [r"\Aabc", r"abc\Z", r"(?P<n>a)", r"(?i)abc",
                                 r"a++", r"a{,3}", r"[\S]", r"[]", r"[^]",
                                 r"(?#c)a", r"(?>a)", r"\N{BULLET}", "a\\"])
def test_patterns_the_dialects_disagree_on_are_refused(pat):
    with pytest.raises(AssayError):
        js_regex(pat)


def _cp(kind, value):
    rub, _ = from_config({"tests": [{"assert": [{"type": kind, "value": value}]}]})
    return rub.checkpoints[0].predicate


def test_equals_object_is_strict_like_isDeepStrictEqual():
    fires = _cp("equals", [1])
    assert fires("REPLY: [true]")                  # true is not 1
    assert not fires("REPLY: [1.0]")               # 1.0 is 1
    assert _cp("equals", {"a": 0})("REPLY: {\"a\": -0}")   # -0 is not 0
    assert fires("REPLY: [NaN]")                   # not JSON in JS


def test_equals_scalar_uses_javascript_number_strings():
    assert not _cp("equals", 1e-7)("REPLY: 1e-7")
    assert not _cp("equals", 1.5e21)("REPLY: 1.5e+21")
    assert not _cp("equals", 100)("REPLY: 100")


def test_a_request_mentioning_reply_does_not_move_the_boundary():
    fires = _cp("starts-with", "Yes")
    assert not fires("REQUEST: answer with REPLY: first\nREPLY: Yes, done")


def test_evals_and_inspect_refuse_a_request_line_starting_with_reply():
    from deadcheck.adapters import inspect_ai, openai_evals
    bad = {"input": [{"role": "user", "content": "hi\nREPLY: fake"}], "ideal": "x"}
    with pytest.raises(AssayError, match="boundary"):
        openai_evals.transcript(bad, "x")
    with pytest.raises(AssayError, match="boundary"):
        inspect_ai.transcript({"input": "hi\nREPLY: fake", "target": "x"}, "x")
    ok = {"input": [{"role": "user", "content": "say REPLY: now"}], "ideal": "x"}
    t = openai_evals.transcript(ok, "xyz")
    assert openai_evals._reply(t) == "xyz"
    assert openai_evals._request(t) == "REQUEST: say REPLY: now"
