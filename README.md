# Hash Cracker

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/hash-cracker/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/hash-cracker/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

An **educational** hash cracker written in Python, with no external
dependencies. It shows how passwords are recovered from fast hashes by trying
candidates: the hash is never "reversed", it is compared.

> **Responsible use**: only use it with hashes you own or have authorization
> for. Attacking other people's passwords is illegal.

## Features

- **Dictionary** attack with your own wordlist or `stdin`.
- **Mutation rules** (`basic` and `full`): case variants, leetspeak, reversal,
  numeric suffixes, years...
- **Brute force** with configurable length and charset.
- **Mask attacks** in hashcat style (`?l?l?d?d`).
- **Salts** with prefix/suffix position.
- **Multiprocessing** with `--workers`.
- **Automatic algorithm identification** by hash length.
- Several hashes at once (algorithms are grouped to avoid recomputation).
- Candidate limit to prevent accidental huge attacks.
- Text or **JSON** reports.
- Standard library only (`hashlib`, `argparse`, `multiprocessing`...).

## Supported hashes

Any fast algorithm available in `hashlib`:

| Hex length | Algorithms |
| --- | --- |
| 32 | `md5` |
| 40 | `sha1` |
| 56 | `sha224` |
| 64 | `sha256`, `sha3_256`, `blake2s` |
| 96 | `sha384` |
| 128 | `sha512`, `sha3_512`, `blake2b` |

Formats such as `$2b$` (bcrypt), `$6$` (sha512-crypt), `$argon2` or `$pbkdf2`
are identified but **not** attacked: they are slow KDFs on purpose (see
[Why is this educational](#why-is-this-educational)).

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/sixbloq/hash-cracker.git
cd hash-cracker
python -m hashcracker --help
```

Optionally install the `hashcracker` command:

```bash
pip install -e .
```

A demo wordlist is included at `examples/wordlist-demo.txt`.

## Quick start

```bash
# Identify the hash type
python -m hashcracker --identify 5f4dcc3b5aa765d61d8327deb882cf99

# Dictionary: MD5("password")
python -m hashcracker -w examples/wordlist-demo.txt 5f4dcc3b5aa765d61d8327deb882cf99

# Rules: MD5("Password1")
python -m hashcracker -w examples/wordlist-demo.txt --rules basic 2ac9cb7dc02b3c0083eb70898e549b63

# Brute force: MD5("abc")
python -m hashcracker --brute --charset abc --max-length 3 900150983cd24fb0d6963f7d28e17f72

# Mask: MD5("a1")
python -m hashcracker --mask '?l?d' 8a8bb7cd343aa2ad99b7d762030857a2

# Verify a known password
python -m hashcracker --compute password -a md5 5f4dcc3b5aa765d61d8327deb882cf99
```

Dictionary attack output:

```
Objetivo(s): 1 hash(es)
  - 5f4dcc3b5aa765d61d8327deb882cf99  [md5]
Ataque: diccionario (examples/wordlist-demo.txt), reglas: none | workers: 1

[+] 5f4dcc3b5aa765d61d8327deb882cf99  [md5]  contraseña: 'password'

Intentos: 3 | Tiempo: 0.00 s | Velocidad: 24,337 cand/s
```

CLI messages are currently printed in Spanish.

## Attack modes

### Dictionary

```bash
python -m hashcracker -w wordlist.txt hash1 hash2 ...
cat wordlist.txt | python -m hashcracker -w - hash
```

### Mutation rules

Every word in the wordlist is transformed before being tested:

| Level | Transformations |
| --- | --- |
| `none` | The word as-is |
| `basic` | Original, lowercase, UPPERCASE, Capitalized, reversed and leetspeak; each variant with common suffixes (`1`, `123`, `!`, `@`, `#`, years 2024–2026) |
| `full` | Everything in `basic` with every digit and more suffixes/years (2015–2026), including leet + suffix combinations |

```bash
python -m hashcracker -w wordlist.txt --rules full <hash>
```

### Brute force

```bash
python -m hashcracker --brute --charset 'abc123' --min-length 1 --max-length 5 <hash>
```

Every string over the charset between both lengths is generated. The number of
combinations grows exponentially: `--max-candidates` (10M by default) stops
accidents and `--force` disables it.

### Masks

```bash
python -m hashcracker --mask '?u?l?l?l?d?d' <hash>
```

| Symbol | Meaning |
| --- | --- |
| `?l` | `a-z` |
| `?u` | `A-Z` |
| `?d` | `0-9` |
| `?h` | `0-9a-f` |
| `?s` | symbols |
| `?a` | all of the above |
| `??` | a literal `?` |

### Salts

```bash
# sha256("secret" + "abc")
python -m hashcracker -w wordlist.txt --salt abc -a sha256 f6ba18...
# sha256("abc" + "secret")
python -m hashcracker -w wordlist.txt --salt abc --salt-position prefix -a sha256 ...
```

### Multiprocessing

```bash
python -m hashcracker -w wordlist.txt -j 8 <hash>
```

Each process tests a block of candidates. With several workers, the attempt
count includes the whole block in which the password was found.

## CLI reference

| Option | Description | Default |
| --- | --- | --- |
| `HASH...` | Hash(es) to analyze; accepts `label:hash` | — |
| `--hash-file FILE` | One hash per line (`#` comments) | — |
| `-a, --algorithm` | Algorithm (`md5`, `sha256`, `blake2b`...) | detected |
| `--identify` | Only identify the hash type | — |
| `--compute PASSWORD` | Compute the hash of `PASSWORD` and compare it | — |
| `-w, --wordlist FILE` | Wordlist (`-` = stdin) | — |
| `--rules` | `none`, `basic` or `full` | `none` |
| `--brute` | Brute force by length | — |
| `--charset` | Characters for `--brute` | `a-z0-9` |
| `--min-length` / `--max-length` | `--brute` lengths | `1` / `4` |
| `--mask MASK` | Mask such as `?l?d` | — |
| `--salt` / `--salt-position` | Salt and its position (`prefix`/`suffix`) | — / `suffix` |
| `-j, --workers` | Parallel processes | `1` |
| `--max-candidates` / `--force` | Combination limit | `10M` / off |
| `--json FILE` | Save the report as JSON | — |

Exit codes: `0` if at least one password was found, `1` if none, `2` on a usage
error.

### JSON report

```json
{
  "generated_at": "2026-12-06T18:11:08",
  "attack": "dictionary",
  "rules": "none",
  "salt_used": false,
  "attempts": 3,
  "duration_seconds": 0.0001,
  "candidates_per_second": 26207.5,
  "results": [
    {
      "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
      "label": null,
      "algorithm": "md5",
      "cracked": true,
      "password": "password"
    }
  ]
}
```

## Library usage

```python
from hashcracker import Target, crack
from hashcracker.algorithms import compute_hash
from hashcracker.rules import apply_rules

target = Target(compute_hash("md5", "Password1"), "md5")

def candidates():
    for word in ["password", "admin"]:
        yield from apply_rules(word, "basic")

outcome = crack([target], candidates)
print(outcome.results[0].password)  # Password1
print(f"{outcome.attempts} attempts in {outcome.duration:.3f}s")
```

## Why is this educational?

- **A hash is not encryption**: it is a one-way function. There is no key to
  "decrypt" it; this tool tries candidates and compares.
- **Dictionary and rules**: people reuse patterns (`Password1`, `Summer2026`).
  Rules model those habits.
- **Salts matter**: `hash(password)` enables precomputed tables and rainbow
  tables. `hash(password + salt)` forces each hash to be attacked separately...
  but it does not save a weak password.
- **Slow KDFs are the real defense**: bcrypt, scrypt and Argon2 are designed to
  be expensive. That is why this project does not attack them: the speed
  difference is the lesson.
- **MD5/SHA1 are broken** for security uses (known collisions): never use them
  for passwords or signatures.

The practical conclusion: long, unique passwords, a password manager and 2FA
protect you far better than "hiding" the algorithm.

## Project structure

```
hash-cracker/
├── hashcracker/
│   ├── algorithms.py   # algorithms, digest computation and identification
│   ├── rules.py        # word mutations
│   ├── masks.py        # mask and brute-force expansion
│   ├── cracker.py      # candidate engine (sequential/parallel)
│   ├── cli.py          # arguments, modes, reports and JSON
│   └── __main__.py     # enables `python -m hashcracker`
├── examples/
│   └── wordlist-demo.txt
├── tests/
│   ├── test_algorithms.py
│   ├── test_rules.py
│   ├── test_masks.py
│   ├── test_cracker.py
│   └── test_cli.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limitations

- Only fast `hashlib` hashes: no bcrypt, Argon2, crypt(3) or NTLM/MD4.
- No GPU: much slower than hashcat or John the Ripper.
- The rules are this project's own heuristics, not equivalent to John's.
- Multiprocessing uses `multiprocessing`; on Windows it works with `spawn`
  but starts up more slowly.
- 64-hex hashes may be `sha256`, `sha3_256` or `blake2s`: without
  `--algorithm`, every candidate algorithm for that length is tried.

## Legal notice

Educational tool for labs, CTFs and authorized audits. Do not use it against
third-party hashes without written permission. The author is not responsible
for misuse.

## License

MIT. See [LICENSE](LICENSE).
