"""Word mutation rules: none, basic and full (leetspeak + suffixes)."""

from __future__ import annotations

from typing import Iterator

_LEET = str.maketrans(
    {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "l": "1", "t": "7"}
)

_DIGITS = tuple(str(digit) for digit in range(10))
_YEARS = tuple(str(year) for year in range(2015, 2027))
_BASIC_SUFFIXES = ("1", "123", "!", "2024", "2025", "2026", "@", "#")
_FULL_SUFFIXES = _DIGITS + ("12", "123", "1234", "12345", "!", "!!", "@@") + _YEARS


def leet(word: str) -> str:
    """Replace letters with their typical leetspeak equivalents."""
    return word.translate(_LEET)


def _bases(word: str) -> list[str]:
    lowered = word.lower()
    variants = [
        word,
        lowered,
        lowered.upper(),
        lowered.capitalize(),
        word[::-1],
        leet(lowered),
    ]
    return list(dict.fromkeys(variants))


def apply_rules(word: str, level: str = "none") -> Iterator[str]:
    """Yield mutated candidates for ``word`` according to ``level``.

    - ``none``: the word as-is.
    - ``basic``: case variants, reverse, leetspeak and common suffixes.
    - ``full``: everything in ``basic`` plus every digit and a wider suffix
      set, combined with leetspeak.
    """
    if level == "none":
        yield word
        return

    suffixes = _BASIC_SUFFIXES if level == "basic" else _FULL_SUFFIXES
    seen: set[str] = set()
    bases = _bases(word)

    for base in bases:
        if base not in seen:
            seen.add(base)
            yield base
        for suffix in suffixes:
            candidate = base + suffix
            if candidate not in seen:
                seen.add(candidate)
                yield candidate

    if level == "full":
        for base in bases:
            leeted = leet(base.lower())
            for suffix in suffixes:
                candidate = leeted + suffix
                if candidate not in seen:
                    seen.add(candidate)
                    yield candidate
