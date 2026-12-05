"""Make untrusted names safe to print.

Bundle directory names, file names found in a bundle and the reasons that
quote them are attacker-chosen. Printed raw they can forge lines in a terminal
or rows in a Markdown board. Two renderings:

  plain(s)  control and format characters (newlines, escapes, bidi
            overrides, zero-width marks) become visible \\xNN / \\uNNNN
            escapes, and the result is capped in length. For terminals.
  md(s)     plain(s), then every Markdown and HTML metacharacter is
            backslash-escaped or entity-encoded, so the text can only ever be
            text inside a table cell or a list item.
"""

from __future__ import annotations

import unicodedata

MAX = 200
_MD = set("\\`*_[]()<>#!|~")


def plain(s: object, limit: int = MAX) -> str:
    s = str(s)
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"):
            o = ord(ch)
            out.append(f"\\x{o:02x}" if o < 0x100 else
                       f"\\u{o:04x}" if o < 0x10000 else f"\\U{o:08x}")
        else:
            out.append(ch)
    t = "".join(out)
    return t if len(t) <= limit else t[:limit] + "...(truncated)"


def md(s: object, limit: int = MAX) -> str:
    out = []
    for ch in plain(s, limit):
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch in _MD:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


__all__ = ["md", "plain"]
