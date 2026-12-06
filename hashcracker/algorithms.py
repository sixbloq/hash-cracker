"""Supported hash algorithms, digest helpers and hash identification."""

from __future__ import annotations

import hashlib
import string

SUPPORTED_ALGORITHMS = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_256",
    "sha3_512",
    "blake2s",
    "blake2b",
)

# Which supported algorithms produce a given hex digest length.
_HEX_LENGTHS: dict[int, tuple[str, ...]] = {
    32: ("md5",),
    40: ("sha1",),
    56: ("sha224",),
    64: ("sha256", "sha3_256", "blake2s"),
    96: ("sha384",),
    128: ("sha512", "sha3_512", "blake2b"),
}

# Modular crypt formats we can name but cannot crack (they are slow KDFs).
_UNSUPPORTED_PREFIXES: dict[str, str] = {
    "$1$": "md5-crypt",
    "$2": "bcrypt",
    "$5$": "sha256-crypt",
    "$6$": "sha512-crypt",
    "$argon2": "argon2",
    "$pbkdf2": "pbkdf2",
    "$y$": "yescrypt",
}


def compute_hash(
    algorithm: str,
    password: str,
    salt: str | None = None,
    salt_position: str = "suffix",
) -> str:
    """Return the hex digest of ``password`` (optionally salted)."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"algoritmo no soportado: {algorithm!r}")
    data = password.encode("utf-8")
    if salt:
        salt_bytes = salt.encode("utf-8")
        data = salt_bytes + data if salt_position == "prefix" else data + salt_bytes
    return hashlib.new(algorithm, data).hexdigest()


def _is_hex(value: str) -> bool:
    return bool(value) and all(char in string.hexdigits for char in value)


def guess_algorithms(value: str) -> tuple[str, ...]:
    """Return the supported algorithms compatible with ``value``'s shape."""
    cleaned = value.strip().lower()
    if _is_hex(cleaned):
        return _HEX_LENGTHS.get(len(cleaned), ())
    return ()


def identify_hash(value: str) -> list[str]:
    """Return human-readable guesses for a hash string."""
    cleaned = value.strip()
    lowered = cleaned.lower()
    for prefix, name in _UNSUPPORTED_PREFIXES.items():
        if lowered.startswith(prefix.lower()):
            return [f"{name} (no soportado: es una KDF lenta a propósito)"]
    if not _is_hex(cleaned):
        return ["formato desconocido (no es hexadecimal)"]
    candidates = _HEX_LENGTHS.get(len(cleaned))
    if not candidates:
        return [f"longitud desconocida ({len(cleaned)} caracteres hexadecimales)"]
    return list(candidates)
