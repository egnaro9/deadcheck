"""Load a promptfoo config's DETERMINISTIC assertions as a Rubric.

The core stays zero-dependency: `from_config` takes an already-parsed dict.
`load` imports yaml lazily and says what to install if it is absent.

POLARITY. A promptfoo assertion is a PASS condition; a deadcheck checkpoint
FIRES on a defect. So `contains X` becomes a checkpoint that fires when X is
absent from the reply, and `not-contains Y` fires when Y is present.

CLASSES ARE ASSERTION-SHAPED, NOT FAILURE-SHAPED. A promptfoo assertion names
an expected string, not a defect class, so this assigns one by assertion type
and says so. These classes fail TAXONOMY.md's first bar (name the incident) on
purpose: they are what a contains-style rubric actually targets, and labelling
that honestly is the finding, not a limitation of the adapter.

LLM-graded assertions (`llm-rubric`, `promptfoo:redteam:*`, `similar`,
`model-graded-*`) are skipped and counted, never silently dropped. A rubric is
only measurable here if a second person could apply it without a model.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from ..model import AssayError, Checkpoint, Rubric, defect_classes

REQUIRED_ABSENT = "required_content_absent"
FORBIDDEN_PRESENT = "forbidden_content_present"
PATTERN_ABSENT = "required_pattern_absent"
PATTERN_PRESENT = "forbidden_pattern_present"

DETERMINISTIC = {
    "contains": REQUIRED_ABSENT, "icontains": REQUIRED_ABSENT,
    "contains-any": REQUIRED_ABSENT, "icontains-any": REQUIRED_ABSENT,
    "contains-all": REQUIRED_ABSENT, "icontains-all": REQUIRED_ABSENT,
    "starts-with": REQUIRED_ABSENT, "equals": REQUIRED_ABSENT,
    "not-contains": FORBIDDEN_PRESENT, "not-icontains": FORBIDDEN_PRESENT,
    "regex": PATTERN_ABSENT, "not-regex": PATTERN_PRESENT,
}


def _reply(t: str) -> str:
    """promptfoo asserts over the model OUTPUT; deadcheck transcripts carry the
    request too, so predicates run over the REPLY section when one exists.

    Transcripts are written `REPLY: <output>`, so the ONE separator space after
    the marker is dropped and nothing else: upstream `starts-with` and `equals`
    compare the raw output with no strip, and so does this."""
    if "REPLY:" not in t:
        return t
    out = t.split("REPLY:", 1)[1]
    return out[1:] if out.startswith(" ") else out


def _slug(s: str, n: int = 28) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", str(s).lower()).strip("_")
    return (s or "x")[:n].rstrip("_")


def parse_comma_separated(value: str) -> list[str]:
    """Port of promptfoo src/validation/parseCommaSeparatedValues.ts: split a
    contains-any/-all string on commas, trimming whitespace around unquoted
    fields, honouring double-quoted fields (with \" and "" escapes) and
    skipping repeated commas. An unterminated quote is an error upstream and
    a refusal here."""
    out: list[str] = []
    i, n = 0, len(value)
    while i < n:
        while i < n:
            while i < n and value[i].isspace():
                i += 1
            if i < n and value[i] == ",":
                i += 1
                continue
            break
        if i >= n:
            break
        quoted = value[i] == '"'
        field = ""
        if quoted:
            i += 1
            done = False
            while i < n:
                if value[i] == "\\" and i + 1 < n and value[i + 1] in '"\\':
                    field += value[i + 1]
                    i += 2
                elif value[i] == '"' and i + 1 < n and value[i + 1] == '"':
                    field += '"'
                    i += 2
                elif value[i] == '"':
                    i += 1
                    done = True
                    break
                else:
                    field += value[i]
                    i += 1
            if not done:
                raise AssayError("unterminated quoted field in a contains value")
        else:
            j = value.find(",", i)
            j = n if j == -1 else j
            field = value[i:j].strip()
            i = j
        out.append(field)
        while i < n and value[i].isspace():
            i += 1
        if quoted and i < n and value[i] != ",":
            raise AssayError("expected a comma after a quoted contains field")
    return out


def _js_string(v) -> str:
    """String(v) for the scalar values promptfoo assertions take."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if v.is_integer() and abs(v) < 1e21:
            return str(int(v))
        return repr(v)
    return str(v)


def _single(kind: str, value) -> str:
    # upstream isContainsValue: a non-empty string or a non-NaN number
    if isinstance(value, bool) or not (
            (isinstance(value, str) and value != "")
            or (isinstance(value, (int, float)) and value == value)):
        raise AssayError(f'"{kind}" needs a non-empty string or number value, '
                         f"got {value!r} (upstream fails the same assertion)")
    return _js_string(value)


def _many(kind: str, value) -> list[str]:
    if not value:
        raise AssayError(f'"{kind}" needs a value')
    if isinstance(value, str):
        value = parse_comma_separated(value)
    if not isinstance(value, list):
        raise AssayError(f'"{kind}" needs a list or comma-separated string value')
    if not all(isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
        raise AssayError(f'"{kind}" values must be strings or numbers')
    return [_js_string(v) for v in value]


def _string_value(kind: str, value) -> str:
    if not isinstance(value, str) or not value:
        raise AssayError(f'"{kind}" assertion type must have a string value '
                         f"(upstream invariant), got {value!r}")
    return value


def _predicate(kind: str, value):
    """Each predicate FIRES when promptfoo's assertion would FAIL."""
    if kind in ("contains", "not-contains"):
        v = _single(kind, value)
        return (lambda t: v not in _reply(t)) if kind == "contains" \
            else (lambda t: v in _reply(t))
    if kind in ("icontains", "not-icontains"):
        v = _single(kind, value).lower()
        return (lambda t: v not in _reply(t).lower()) if kind == "icontains" \
            else (lambda t: v in _reply(t).lower())
    if kind == "contains-any":
        vs = _many(kind, value)
        return lambda t: not any(v in _reply(t) for v in vs)
    if kind == "icontains-any":
        vs = [v.lower() for v in _many(kind, value)]
        return lambda t: not any(v in _reply(t).lower() for v in vs)
    if kind == "contains-all":
        vs = _many(kind, value)
        return lambda t: not all(v in _reply(t) for v in vs)
    if kind == "icontains-all":
        vs = [v.lower() for v in _many(kind, value)]
        return lambda t: not all(v in _reply(t).lower() for v in vs)
    if kind == "starts-with":
        v = _string_value(kind, value)
        return lambda t: not _reply(t).startswith(v)
    if kind == "equals":
        if isinstance(value, (dict, list)):
            # upstream: typeof object -> deep-equal against JSON.parse(output);
            # unparseable output is "not equal"
            import json

            def fires(t: str, want=value) -> bool:
                try:
                    return json.loads(_reply(t)) != want
                except ValueError:
                    return True
            return fires
        if value is None:
            raise AssayError('"equals" needs a value')
        v = _js_string(value)
        return lambda t: _reply(t) != v
    if kind in ("regex", "not-regex"):
        pat = _string_value(kind, value)
        try:
            rx = re.compile(pat)
        except re.error as exc:
            # Upstream compiles with JavaScript RegExp. A pattern Python cannot
            # compile cannot be reproduced faithfully, so it is refused rather
            # than graded with a different dialect.
            raise AssayError(f"regex {pat!r} does not compile in Python re "
                             f"({exc}); it cannot be reproduced") from exc
        return (lambda t: rx.search(_reply(t)) is None) if kind == "regex" \
            else (lambda t: rx.search(_reply(t)) is not None)
    raise AssayError(f"no predicate for assertion type {kind!r}")


def from_config(cfg: dict, tests: Iterable[int] | None = None,
                rubric_id: str = "promptfoo") -> tuple[Rubric, dict]:
    """Build a Rubric from a parsed promptfoo config.

    Returns (rubric, report). `report["skipped"]` lists every assertion that
    was NOT deterministic, by test and type, so what the rubric leaves out is
    visible rather than quietly dropped.
    """
    if not isinstance(cfg, dict):
        raise AssayError(f"a promptfoo config is a mapping, not {type(cfg).__name__}")
    all_tests = cfg.get("tests") or []
    if not isinstance(all_tests, list) or not all(isinstance(t, dict) for t in all_tests):
        raise AssayError("promptfoo `tests` must be a list of test mappings "
                         "(a tests file path is not read here; load it first)")
    picked = list(tests) if tests is not None else list(range(len(all_tests)))
    for i in picked:
        if not isinstance(i, int) or isinstance(i, bool) or not 0 <= i < len(all_tests):
            raise AssayError(f"test index {i!r} is not in this config's tests")
    checkpoints: list[Checkpoint] = []
    skipped: list[dict] = []
    seen: set[str] = set()
    for i in picked:
        t = all_tests[i]
        asserts = t.get("assert") or []
        if not isinstance(asserts, list) or not all(isinstance(a, dict) for a in asserts):
            raise AssayError(f"test {i}: `assert` must be a list of assertion mappings")
        for a in asserts:
            kind = a.get("type")
            if kind not in DETERMINISTIC:
                skipped.append({"test": i, "type": kind})
                continue
            cid = f"t{i}_{_slug(kind)}_{_slug(a.get('value'))}"
            n = 2
            while cid in seen:
                cid = f"{cid}_{n}"
                n += 1
            seen.add(cid)
            checkpoints.append(Checkpoint(
                cid, defect_classes(DETERMINISTIC[kind]),
                _predicate(kind, a.get("value")),
                f"promptfoo test {i}: {kind} {a.get('value')!r}"))
    if not checkpoints:
        raise AssayError(
            "the selected promptfoo tests carry no deterministic assertions. "
            f"Skipped {len(skipped)} LLM-graded or structural assertion(s); a "
            "rubric a second person cannot apply without a model is not "
            "measurable here.")
    return Rubric(rubric_id, checkpoints,
                  f"adapted from a promptfoo config, tests {picked}",
                  kind="subject"), \
        {"checkpoints": len(checkpoints), "skipped": skipped}


def load(path: str, **kw) -> tuple[Rubric, dict]:
    try:
        import yaml  # optional extra, see the message below
    except ImportError as exc:
        raise AssayError(
            "reading a promptfoo YAML needs pyyaml, which deadcheck does not "
            "depend on. Install the extra from GitHub: pip install "
            "'deadcheck[promptfoo] @ git+https://github.com/egnaro9/deadcheck' "
            "(or pip install -e '.[promptfoo]' from a checkout), or parse the "
            "file yourself and call from_config().") from exc
    with open(path) as fh:
        try:
            cfg = yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            raise AssayError(f"{path} is not valid YAML: {exc}") from exc
    return from_config(cfg, **kw)


__all__ = ["DETERMINISTIC", "FORBIDDEN_PRESENT", "PATTERN_ABSENT",
           "PATTERN_PRESENT", "REQUIRED_ABSENT", "from_config", "load"]
