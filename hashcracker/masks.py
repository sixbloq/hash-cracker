"""Mask and brute-force candidate generation."""

from __future__ import annotations

import itertools
import string
from typing import Iterator

CHARSETS: dict[str, str] = {
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "d": string.digits,
    "h": "0123456789abcdef",
    "s": "!@#$%^&*()-_=+[]{};:,.?/",
}
CHARSETS["a"] = CHARSETS["l"] + CHARSETS["u"] + CHARSETS["d"] + CHARSETS["s"]


def parse_mask(mask: str) -> list[str]:
    """Turn ``?l?d-?u`` into one character set per position."""
    positions: list[str] = []
    index = 0
    while index < len(mask):
        char = mask[index]
        if char != "?":
            positions.append(char)
            index += 1
            continue
        if index + 1 >= len(mask):
            raise ValueError("máscara inválida: '?' al final")
        code = mask[index + 1]
        if code == "?":
            positions.append("?")
        elif code in CHARSETS:
            positions.append(CHARSETS[code])
        else:
            raise ValueError(f"máscara inválida: '?{code}' no es un conjunto conocido")
        index += 2
    return positions


def expand_mask(mask: str) -> Iterator[str]:
    """Yield every candidate matching ``mask``."""
    for combination in itertools.product(*parse_mask(mask)):
        yield "".join(combination)


def count_mask(mask: str) -> int:
    total = 1
    for charset in parse_mask(mask):
        total *= len(charset)
    return total


def expand_bruteforce(charset: str, min_length: int, max_length: int) -> Iterator[str]:
    """Yield every string over ``charset`` between the given lengths."""
    if not charset:
        raise ValueError("el conjunto de caracteres no puede estar vacío")
    for length in range(min_length, max_length + 1):
        for combination in itertools.product(charset, repeat=length):
            yield "".join(combination)


def count_bruteforce(charset: str, min_length: int, max_length: int) -> int:
    return sum(len(charset) ** length for length in range(min_length, max_length + 1))
