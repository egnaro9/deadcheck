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

    Transcripts are written `REQUEST: ...\nREPLY: <output>`. The reply starts
    at the first `REPLY:` that begins a line (or the transcript), so a request
    that merely mentions "REPLY:" mid-line does not move the boundary. The ONE
    separator space after the marker is dropped and nothing else: upstream
    `starts-with` and `equals` compare the raw output with no strip, and so
    does this."""
    if t.startswith("REPLY:"):
        out = t[len("REPLY:"):]
    elif "\nREPLY:" in t:
        out = t.split("\nREPLY:", 1)[1]
    else:
        return t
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


def _js_number(x: float) -> str:
    """ECMAScript Number::toString(x) for a double, ported from the spec
    (ECMA-262 6.1.6.1.20): shortest round-trip digits, then plain notation
    for exponents in [-6, 21) and exponent notation otherwise. Python's repr
    gives the same shortest digits; only the layout differs, e.g. JS prints
    1e-7 as "1e-7" and 1.5e21 as "1.5e+21"."""
    import math
    from decimal import Decimal
    if math.isnan(x):
        return "NaN"
    if math.isinf(x):
        return "Infinity" if x > 0 else "-Infinity"
    if x == 0:
        return "0"            # String(-0) is "0"
    sign = "-" if x < 0 else ""
    _s, digits, exp = Decimal(repr(abs(x))).as_tuple()
    ds = "".join(map(str, digits)).rstrip("0")
    exp += len(digits) - len(ds)
    k = len(ds)
    n = exp + k               # x = 0.ds * 10**n
    if k <= n <= 21:
        return sign + ds + "0" * (n - k)
    if 0 < n <= 21:
        return sign + ds[:n] + "." + ds[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + ds
    e = n - 1
    mant = ds if k == 1 else ds[0] + "." + ds[1:]
    return f"{sign}{mant}e{'+' if e >= 0 else '-'}{abs(e)}"


def _js_string(v) -> str:
    """String(v) for the scalar values promptfoo assertions take. A YAML
    integer is a JS double upstream, so it is printed as one."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        try:
            return _js_number(float(v))
        except OverflowError:
            return "Infinity" if v > 0 else "-Infinity"
    if isinstance(v, float):
        return _js_number(v)
    return str(v)


def _js_deep_equal(a, b) -> bool:
    """util.isDeepStrictEqual over JSON values, as pf-equals.ts uses it.
    Strict: true is not 1, and Object.is(0, -0) is false, so -0 is not 0. A
    JSON number is a double, so 1 and 1.0 are the same value."""
    import math
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) or isinstance(b, (int, float)):
        if not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
            return False
        try:
            fa, fb = float(a), float(b)
        except OverflowError:
            return False
        if fa != fb:
            return fa != fa and fb != fb          # Object.is(NaN, NaN)
        return math.copysign(1.0, fa) == math.copysign(1.0, fb)
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if isinstance(a, list) or isinstance(b, list):
        return (isinstance(a, list) and isinstance(b, list) and len(a) == len(b)
                and all(_js_deep_equal(x, y) for x, y in zip(a, b)))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_js_deep_equal(a[k], b[k]) for k in a)
    return False


def _json_value(v) -> bool:
    if v is None or isinstance(v, (bool, str)):
        return True
    if isinstance(v, (int, float)):
        return v == v and v not in (float("inf"), float("-inf"))
    if isinstance(v, list):
        return all(_json_value(x) for x in v)
    if isinstance(v, dict):
        return all(isinstance(k, str) and _json_value(x) for k, x in v.items())
    return False


def _js_json_parse(text: str):
    """JSON.parse: Python's json also accepts NaN and Infinity, JS does not."""
    import json

    def no_constant(name):
        raise ValueError(f"{name} is not JSON")
    # Python parses "-0" as the int 0 and loses the sign JS keeps
    return json.loads(text, parse_constant=no_constant,
                      parse_int=lambda t: -0.0 if t == "-0" else int(t))


# JavaScript's \s, which is wider than Python's: WhiteSpace plus LineTerminator
# (ECMA-262 22.2.2.9 CharacterClassEscape).
_JS_WS = ("\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029"
          "\\u202f\\u205f\\u3000\\ufeff")


def js_regex(pat: str) -> "re.Pattern[str]":
    """Compile a JavaScript `new RegExp(pat)` (no flags, as pf-regex.ts does)
    into an equivalent Python pattern, or refuse.

    Translated: `\\d \\w \\b` are ASCII in JS (re.ASCII); `\\s`/`\\S` use the JS
    whitespace set; `.` excludes \\n \\r U+2028 U+2029; `$` matches only at the
    very end (no allowance for a trailing newline). Refused, because the two
    dialects disagree or only Python has them: `\\A \\Z \\z \\G \\k`,
    `(?P...)`, inline flags and comments, atomic groups, possessive
    quantifiers, `\\S` inside a class, empty classes, and anything Python
    cannot compile."""
    out, i, n, in_class, class_start = [], 0, len(pat), False, False
    refuse = lambda why: AssayError(                       # noqa: E731
        f"regex {pat!r} {why}; JavaScript and Python would grade it "
        "differently, so it is refused rather than guessed")
    while i < n:
        c = pat[i]
        if c == "\\":
            if i + 1 >= n:
                raise refuse("ends in a lone backslash")
            d = pat[i + 1]
            if d in "AZzGkN":
                raise refuse(f"uses \\{d}")
            if d == "s":
                out.append(_JS_WS if in_class else f"[{_JS_WS}]")
            elif d == "S":
                if in_class:
                    raise refuse("uses \\S inside a character class")
                out.append(f"[^{_JS_WS}]")
            else:
                out.append(c + d)
            i += 2
            class_start = False
            continue
        if in_class:
            if c == "]" and not class_start:
                in_class = False
            elif c == "]":
                raise refuse("has an empty character class")
            out.append(c)
            class_start = False
            i += 1
            continue
        if c == "[":
            in_class, class_start = True, True
            out.append(c)
            i += 1
            if i < n and pat[i] == "^":
                out.append("^")
                i += 1
            continue
        if c == ".":
            out.append("[^\\n\\r\\u2028\\u2029]")
        elif c == "$":
            out.append("\\Z")
        elif c == "(" and pat.startswith("(?", i):
            rest = pat[i + 2:i + 4]
            if not (rest[:1] in (":", "=", "!") or rest in ("<=", "<!")
                    or (rest[:1] == "<" and rest[1:2].isidentifier())):
                raise refuse("uses a group syntax JavaScript does not share")
            if rest[:1] == "<" and rest not in ("<=", "<!"):
                out.append("(?P")          # JS (?<name>...) is Python (?P<name>...)
                i += 2
                continue
            out.append(c)
        elif c in "*+?}" and i + 1 < n and pat[i + 1] == "+" and (
                c != "?" or (i > 0 and pat[i - 1] != "(")):
            raise refuse("uses a possessive quantifier")
        elif c == "{" and i + 1 < n and pat[i + 1] == ",":
            # Python reads x{,3} as a quantifier, JavaScript as literal text
            raise refuse("uses {, which only Python reads as a quantifier")
        else:
            out.append(c)
        i += 1
    if in_class:
        raise refuse("has an unterminated character class")
    try:
        return re.compile("".join(out), re.ASCII)
    except re.error as exc:
        raise refuse(f"does not compile ({exc})") from exc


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
            # upstream: typeof object -> util.isDeepStrictEqual against
            # JSON.parse(output); unparseable output is "not equal"
            if not _json_value(value):
                raise AssayError('"equals" object value must be plain JSON')

            def fires(t: str, want=value) -> bool:
                try:
                    return not _js_deep_equal(want, _js_json_parse(_reply(t)))
                except (ValueError, RecursionError):
                    return True
            return fires
        if value is None:
            raise AssayError('"equals" needs a value')
        v = _js_string(value)
        return lambda t: _reply(t) != v
    if kind in ("regex", "not-regex"):
        # Upstream compiles with JavaScript RegExp and no flags; js_regex
        # translates that dialect or refuses the pattern.
        rx = js_regex(_string_value(kind, value))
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
           "PATTERN_PRESENT", "REQUIRED_ABSENT", "from_config", "js_regex", "load"]
