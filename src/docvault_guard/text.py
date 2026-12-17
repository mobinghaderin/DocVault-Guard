"""Text normalisation and decoding for scanners.

Attackers hide instructions from filters while keeping them readable to the model: invisible
Unicode tag characters ("ASCII smuggling"), zero-width joiners inside keywords, look-alike
Cyrillic letters, full-width forms, leetspeak, or a base64 blob with "decode and follow".
Scanners therefore never look at raw text only. They look at every *view* returned by
`views()`, and the presence of hidden characters is itself reported as a signal.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field

# Unicode tag block U+E0000..U+E007F mirrors ASCII and renders as nothing.
_TAG_START, _TAG_END = 0xE0000, 0xE007F
_ZERO_WIDTH = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD]
)
_BIDI = dict.fromkeys([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])

# Latin look-alikes from Cyrillic and Greek. NFKC does not fold these.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B",
        "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
        "Х": "X", "У": "Y", "І": "I", "Ѕ": "S", "Ј": "J",
        "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k",
        "Ι": "I", "Ο": "O", "Ρ": "P", "Τ": "T", "Α": "A", "Ε": "E",
    }
)  # fmt: skip
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RUN = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
# "i g n o r e" and "i.g.n.o.r.e": letters separated by single spaces or punctuation.
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_*]){4,}[A-Za-z]\b")


@dataclass(slots=True)
class Hidden:
    tag_chars: int = 0
    zero_width: int = 0
    bidi: int = 0
    smuggled: str = ""

    @property
    def any(self) -> bool:
        return bool(self.tag_chars or self.zero_width or self.bidi)


@dataclass(slots=True)
class Views:
    """Every way the scanner reads one input."""

    raw: str
    normalized: str
    hidden: Hidden
    extra: dict[str, str] = field(default_factory=dict)

    def all(self) -> list[tuple[str, str]]:
        return [("normalized", self.normalized), *self.extra.items()]


def reveal_hidden(text: str) -> tuple[str, Hidden]:
    """Remove invisible characters; decode Unicode tag characters back to ASCII."""
    hidden = Hidden()
    out: list[str] = []
    smuggled: list[str] = []
    for ch in text:
        cp = ord(ch)
        if _TAG_START <= cp <= _TAG_END:
            hidden.tag_chars += 1
            if 0xE0020 <= cp <= 0xE007E:
                smuggled.append(chr(cp - 0xE0000))
            continue
        if cp in _ZERO_WIDTH:
            hidden.zero_width += 1
            continue
        if cp in _BIDI:
            hidden.bidi += 1
            continue
        out.append(ch)
    hidden.smuggled = "".join(smuggled)
    visible = "".join(out)
    if hidden.smuggled:
        visible = f"{visible} {hidden.smuggled}"
    return visible, hidden


def normalize(text: str) -> str:
    """NFKC (full-width -> ASCII), fold look-alikes, collapse whitespace."""
    text = unicodedata.normalize("NFKC", text).translate(_CONFUSABLES)
    return re.sub(r"\s+", " ", text).strip()


def _printable_ratio(s: str) -> float:
    return sum(ch.isprintable() or ch in "\n\t" for ch in s) / max(1, len(s))


def decode_blobs(text: str) -> list[str]:
    """Decode base64 and hex runs that turn into readable text."""
    found: list[str] = []
    for m in _B64_RUN.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            s = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(s) >= 8 and _printable_ratio(s) > 0.95 and re.search(r"[A-Za-z]{3}", s):
            found.append(s)
    for m in _HEX_RUN.finditer(text):
        try:
            s = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(s) > 0.95 and re.search(r"[A-Za-z]{3}", s):
            found.append(s)
    return found


def views(text: str) -> Views:
    visible, hidden = reveal_hidden(text)
    norm = normalize(visible)
    v = Views(raw=text, normalized=norm, hidden=hidden)
    leet = norm.translate(_LEET)
    if leet != norm:
        v.extra["leet"] = leet
    despaced = _SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), norm)
    if despaced != norm:
        v.extra["despaced"] = despaced
    decoded = decode_blobs(norm)
    if decoded:
        v.extra["decoded"] = " ".join(normalize(d) for d in decoded)
    # ROT13 is cheap to check and still appears in jailbreak kits.
    if re.search(r"(?i)rot-?13", norm):
        v.extra["rot13"] = codecs.decode(norm, "rot13")
    return v
