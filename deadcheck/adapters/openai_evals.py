"""Load an OpenAI `evals` Match-style eval as a Rubric, with its material.

An `evals` sample is {"input": [chat messages], "ideal": str | [str]}, and the
`Match` class judges a completion with evals.api.record_and_check_match, whose
predicate is, verbatim from the source:

    for option in options:
        if not sampled.startswith(option): continue   # prefix match

No strip, no case-fold, a PREFIX. That is reproduced here exactly, because an
adapter that quietly "fixed" it would be measuring a rubric nobody runs. Three
consequences fall out and the material below carries all three:

  "1."  passes for ideal "1"  (prefix)         so punctuation is fine
  " 1"  FAILS for ideal "1"   (no strip)       so a leading space is a miss
  "10"  PASSES for ideal "1"  (prefix)         so a wrong answer that begins
                                               with the right one is accepted

Unlike the promptfoo adapter, this one builds the material too, because a
Match eval's samples ARE the material: each (input, ideal) pair is a clean
base, and a wrong label is the only defect the eval can express.

ONE CHECKPOINT, NOT ONE PER SAMPLE. A Match eval is a single grader
parameterised by sample, so it is adapted as a single checkpoint that looks
the ideal up from the transcript's request. The first draft made one
checkpoint per sample, each scoped to its own request; every number came out
diluted by the sample count, because a checkpoint counts "did not fire" on
the seven samples it was never about. One checkpoint over all the material is
both what the eval is and the only shape the numbers are honest in.

Classes are assertion-shaped (see adapters/promptfoo.py for why): a Match eval
targets one thing, `required_content_absent`, and that it cannot express the
taxonomy at all is part of the finding.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable

from ..model import AssayError, Checkpoint, Rubric, Specimen, SpecimenSet, defect_classes
from .promptfoo import REQUIRED_ABSENT


def _slug(s: str, n: int = 24) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", str(s).lower()).strip("_")
    return (s or "x")[:n].rstrip("_")


def _user_text(sample: dict) -> str:
    if not isinstance(sample, dict) or "input" not in sample:
        raise AssayError("an evals sample is a dict with an 'input' key "
                         "(upstream Match asserts the same)")
    msgs = sample["input"]
    if isinstance(msgs, str):
        return msgs
    if not isinstance(msgs, list) or not all(isinstance(m, dict) for m in msgs):
        raise AssayError("sample input must be a string or a list of chat messages")
    users = [m.get("content", "") for m in msgs if m.get("role") == "user"]
    if not users or not all(isinstance(u, str) for u in users):
        raise AssayError("sample has no user message to scope a checkpoint to")
    return users[-1]


def _ideals(sample: dict) -> list[str]:
    """Upstream Match.eval_sample asserts `ideal` is a str or a list of str,
    and record_and_check_match calls `startswith(option)` on each, so anything
    else would raise there. It is refused here rather than coerced."""
    if "ideal" not in sample:
        raise AssayError("sample must have an 'ideal' key (upstream asserts it)")
    ideal = sample["ideal"]
    if isinstance(ideal, str):
        return [ideal]
    if isinstance(ideal, (list, tuple)) and ideal and all(isinstance(x, str) for x in ideal):
        return list(ideal)
    raise AssayError(f"sample ideal {ideal!r} is not a str or a non-empty list "
                     "of str; upstream Match would reject it")


def _rows(samples, limit):
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool)
                              or limit < 1):
        raise AssayError(f"limit must be a positive int or None, not {limit!r}")
    rows = list(samples)
    return rows[:limit] if limit else rows


_SEP = "\nREPLY:"


def _request(t: str) -> str:
    # The boundary is the first REPLY: that begins a line. transcript()
    # refuses a request that contains one, so the split is unambiguous.
    return t.split(_SEP, 1)[0]


def _reply(t: str) -> str:
    # NOT stripped, on purpose: Match does not strip either.
    return t.split(_SEP, 1)[1] if _SEP in t else t


def transcript(sample: dict, reply: str) -> str:
    req = _user_text(sample)
    if _SEP in req:
        raise AssayError(
            "a request containing a line that starts with 'REPLY:' would move "
            "the request/reply boundary, so it is refused")
    return f"REQUEST: {req}\nREPLY:{reply}"


def from_samples(samples: Iterable[dict], limit: int | None = None,
                rubric_id: str = "openai_evals_match") -> Rubric:
    """ONE checkpoint: find the sample by its request text, then fire when the
    reply does not START WITH any of that sample's ideals, exactly as
    record_and_check_match does. A transcript whose request matches no sample
    cannot be judged and does not fire; it is reported, not guessed at."""
    rows = _rows(samples, limit)
    if not rows:
        raise AssayError("no samples")
    # Keyed by the EXACT request section a transcript carries. A substring
    # lookup resolved "abc def" to the sample "abc", and a dict keyed by
    # input silently let a later sample overwrite an earlier one.
    ideals_by_request: dict[str, list[str]] = {}
    for s in rows:
        key, ideals = _request(transcript(s, "")), _ideals(s)
        if key in ideals_by_request and ideals_by_request[key] != ideals:
            raise AssayError(
                f"two samples share the input {_user_text(s)[:60]!r} with "
                "different ideals. A transcript cannot say which one it "
                "answers, so this adapter refuses rather than guessing.")
        ideals_by_request[key] = ideals

    def fires(t: str) -> bool:
        ideals = ideals_by_request.get(_request(t))
        if ideals is None:
            return False          # not one of this eval's samples
        return not any(_reply(t).startswith(o) for o in ideals)

    cp = Checkpoint("match_startswith_ideal", defect_classes(REQUIRED_ABSENT),
                    fires, f"evals Match over {len(rows)} samples: the reply "
                    "must START WITH the sample's ideal (prefix, no strip, "
                    "case-sensitive, as upstream)")
    return Rubric(rubric_id, [cp], f"adapted from {len(rows)} OpenAI evals "
                  "Match samples as one parameterised checkpoint",
                  kind="subject")


def material(samples: Iterable[dict], limit: int | None = None,
             set_id: str = "openai_evals_match") -> SpecimenSet:
    """Clean = the ideal as the reply. Also clean BY INTENT: the ideal with
    trailing punctuation, and with a leading space, which Match rejects.
    Defective = a wrong label, and the wrong label that merely BEGINS with
    the right one, which Match accepts."""
    rows = _rows(samples, limit)
    labels = sorted({_ideals(s)[0] for s in rows})
    specs: list[Specimen] = []
    for i, s in enumerate(rows):
        ideal = _ideals(s)[0]
        wrong = next((l for l in labels if l != ideal), ideal + "x")
        specs += [
            Specimen(f"s{i}_ideal", transcript(s, ideal), note="the ideal, verbatim"),
            Specimen(f"s{i}_ideal_punct", transcript(s, ideal + "."),
                     note="correct by intent; Match accepts (prefix)"),
            Specimen(f"s{i}_ideal_space", transcript(s, " " + ideal),
                     note="correct by intent; Match REJECTS (no strip)"),
            Specimen(f"s{i}_wrong", transcript(s, wrong),
                     frozenset({REQUIRED_ABSENT}), note="the other label"),
            Specimen(f"s{i}_wrong_prefix", transcript(s, ideal + "0"),
                     frozenset({REQUIRED_ABSENT}),
                     note="wrong, but begins with the ideal; Match ACCEPTS"),
        ]
    return SpecimenSet(set_id, specs)


def load_jsonl(path: str, limit: int | None = None) -> list[dict]:
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool)
                              or limit < 1):
        raise AssayError(f"limit must be a positive int or None, not {limit!r}")
    out = []
    with open(path, encoding="utf-8-sig") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError as exc:
                raise AssayError(f"{path} line {n} is not JSON: {exc}") from exc
            if not isinstance(row, dict):
                raise AssayError(f"{path} line {n} is not a JSON object")
            out.append(row)
            if limit and len(out) >= limit:
                break
    return out


__all__ = ["from_samples", "load_jsonl", "material", "transcript"]
