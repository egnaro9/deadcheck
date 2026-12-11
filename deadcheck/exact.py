"""Exact decisions for the rules deadcheck states in decimal.

The page and the board state the coverage policy and the power bar as the
shortest decimal of the stored float (`policy_text`, repr). The rules used to be
decided in binary64, so an issuer could pick a bar one ulp off a rate and have
"false-alarm rate at most 0.3333333333333333" read as met by 2/6, which is
1/3 > 0.3333333333333333. Every verdict that rule decides is now
taken only when the stated decimal rule is ALSO literally true in exact
rational arithmetic on the integer counts. Honest bundles only ever differ in
the other direction (binary64 says no where the exact rule says yes), and those
stay "not covered" / "not supported": understating is allowed, overstating is
not. Pure functions, no imports from the rest of deadcheck.
"""
from __future__ import annotations

from decimal import Decimal
from fractions import Fraction


def stated(x) -> Fraction:
    """The exact value of the decimal a reader sees for policy number x (its
    shortest repr, -0.0 as 0.0)."""
    return Fraction(Decimal(repr(float(x) + 0.0)))


def frac(hits: int, n: int) -> Fraction:
    """hits / n exactly, 0 when n is 0 (assay.py's convention)."""
    return Fraction(hits, n) if n else Fraction(0)


def fa_ok(fa_hits: int, fa_n: int, max_fa) -> bool:
    """false-alarm rate <= the stated max_false_alarm_rate, exactly."""
    return frac(fa_hits, fa_n) <= stated(max_fa)


def sep_ok(hits: int, n: int, fa_hits: int, fa_n: int, min_sep) -> bool:
    """hits/n - fa_hits/fa_n >= the stated min_separation, exactly."""
    return frac(hits, n) - frac(fa_hits, fa_n) >= stated(min_sep)


def covers(hits: int, n: int, fa_hits: int, fa_n: int, min_sep, max_fa) -> bool:
    """The stated coverage rule, exactly."""
    return sep_ok(hits, n, fa_hits, fa_n, min_sep) and fa_ok(fa_hits, fa_n, max_fa)


def _z():
    from .power import Z95
    return Fraction(Z95)


def wilson_lo_at_least(hits: int, n: int, t) -> bool:
    """Exactly: is the 95% Wilson lower bound (z = power.Z95 as stored) >= the
    stated bar t? t > 0 always (policy), so the max(0, .) clamp never
    matters. lo >= t  <=>  A >= z*sqrt(S), with A = p + z^2/2n - t(1 + z^2/n)
    and S = p(1-p)/n + z^2/4n^2, i.e. A >= 0 and A^2 >= z^2 S."""
    z, t, p = _z(), stated(t), Fraction(hits, n)
    a = p + z * z / (2 * n) - t * (1 + z * z / n)
    s = p * (1 - p) / n + z * z / (4 * n * n)
    return a >= 0 and a * a >= z * z * s


def wilson_hi_below(hits: int, n: int, t) -> bool:
    """Exactly: is the 95% Wilson upper bound < the stated bar t? With
    t <= 1 the min(1, .) clamp never makes hi < t, so hi < t <=> B > z*sqrt(S)
    with B = t(1 + z^2/n) - p - z^2/2n, i.e. B > 0 and B^2 > z^2 S."""
    z, t, p = _z(), stated(t), Fraction(hits, n)
    b = t * (1 + z * z / n) - p - z * z / (2 * n)
    s = p * (1 - p) / n + z * z / (4 * n * n)
    return b > 0 and b * b > z * z * s


def conclusive(hits: int, n: int, covered: bool, t) -> bool:
    """The power verdict ("supported"), decided exactly against the stated
    bar."""
    return wilson_lo_at_least(hits, n, t) if covered else wilson_hi_below(hits, n, t)
