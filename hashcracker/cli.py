"""Command-line interface for the educational hash cracker."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .algorithms import (
    SUPPORTED_ALGORITHMS,
    compute_hash,
    guess_algorithms,
    identify_hash,
)
from .cracker import Target, crack
from .masks import count_bruteforce, count_mask, expand_bruteforce, expand_mask
from .rules import apply_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashcracker",
        description=(
            "Hash cracker educativo: ataques de diccionario, reglas, "
            "fuerza bruta y máscaras sobre hashes rápidos (MD5, SHA, Blake2...)."
        ),
        epilog=(
            "Ejemplos:\n"
            "  python -m hashcracker --identify 5f4dcc3b5aa765d61d8327deb882cf99\n"
            "  python -m hashcracker -w ejemplos/wordlist-demo.txt \\\n"
            "      5f4dcc3b5aa765d61d8327deb882cf99\n"
            "  python -m hashcracker -w wordlist.txt --rules basic \\\n"
            "      e10adc3949ba59abbe56e057f20f883e\n"
            "  python -m hashcracker --brute --charset abc123 --max-length 4 \\\n"
            "      d41d8cd98f00b204e9800998ecf8427e\n"
            "  python -m hashcracker --mask '?l?l?d?d' 098f6bcd4621d373cade4e832627b4f6\n\n"
            "Usa esta herramienta solo con hashes que te pertenezcan o para los "
            "que tengas autorización. Romper contraseñas ajenas es ilegal."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "hashes",
        nargs="*",
        metavar="HASH",
        help="hash(es) a analizar; admite 'etiqueta:hash'",
    )
    parser.add_argument(
        "--hash-file",
        metavar="ARCHIVO",
        help="archivo con un hash por línea ('#' para comentarios, 'etiqueta:hash' permitido)",
    )
    parser.add_argument(
        "-a",
        "--algorithm",
        choices=SUPPORTED_ALGORITHMS,
        help="algoritmo (por defecto: se detecta por la longitud del hash)",
    )
    parser.add_argument(
        "--identify",
        action="store_true",
        help="solo identificar el tipo de hash",
    )
    parser.add_argument(
        "--compute",
        metavar="PASSWORD",
        help="calcular el hash de PASSWORD y compararlo con los hashes dados",
    )
    parser.add_argument(
        "-w",
        "--wordlist",
        metavar="ARCHIVO",
        help="diccionario de palabras ('-' para leer de stdin)",
    )
    parser.add_argument(
        "--rules",
        choices=["none", "basic", "full"],
        default="none",
        help="reglas de mutación para el diccionario (por defecto: none)",
    )
    parser.add_argument(
        "--brute",
        action="store_true",
        help="ataque de fuerza bruta por longitud",
    )
    parser.add_argument(
        "--charset",
        default="abcdefghijklmnopqrstuvwxyz0123456789",
        help="caracteres para --brute (por defecto: minúsculas y dígitos)",
    )
    parser.add_argument("--min-length", type=int, default=1, help="longitud mínima (--brute)")
    parser.add_argument("--max-length", type=int, default=4, help="longitud máxima (--brute)")
    parser.add_argument(
        "--mask",
        metavar="MASCARA",
        help="máscara tipo '?l?l?d?d' (?l ?u ?d ?s ?a ?h, '??' literal)",
    )
    parser.add_argument("--salt", help="sal aplicada al hash")
    parser.add_argument(
        "--salt-position",
        choices=["prefix", "suffix"],
        default="suffix",
        help="dónde se aplica la sal (por defecto: suffix)",
    )
    parser.add_argument(
        "-j",
        "--workers",
        type=int,
        default=1,
        help="procesos en paralelo (por defecto: 1)",
    )
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=10_000_000,
        help="límite de candidatos para --brute/--mask (por defecto: 10M)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="ignorar el límite de candidatos",
    )
    parser.add_argument(
        "--json",
        metavar="ARCHIVO",
        help="guardar el informe en un archivo JSON",
    )
    return parser


def _parse_entry(raw: str) -> tuple[str | None, str]:
    raw = raw.strip()
    if ":" in raw:
        label, value = raw.rsplit(":", 1)
        value = value.strip()
        if value and (value.startswith("$") or all(c in "0123456789abcdefABCDEF" for c in value)):
            return label.strip() or None, value
    return None, raw


def _read_hash_file(path: str) -> list[str]:
    lines = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            lines.append(stripped)
    return lines


def _read_words(path: str) -> Iterator[str]:
    if path == "-":
        for line in sys.stdin:
            yield line.rstrip("\n")
        return
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line.rstrip("\n")


def _algorithms_for(value: str, explicit: str | None, parser: argparse.ArgumentParser) -> list[str]:
    if explicit:
        return [explicit]
    guesses = guess_algorithms(value)
    if not guesses:
        parser.error(f"no se pudo identificar el hash {value!r}; usa --algorithm")
    return list(guesses)


def _check_candidate_limit(
    total: int, args: argparse.Namespace, parser: argparse.ArgumentParser
) -> None:
    if total > args.max_candidates and not args.force:
        parser.error(
            f"el ataque generaría {total:,} candidatos "
            f"(límite {args.max_candidates:,}); reduce el rango o usa --force"
        )
    if total > 1_000_000:
        print(
            f"Aviso: {total:,} combinaciones a probar; puede tardar bastante.",
            file=sys.stderr,
        )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    raw_hashes = list(args.hashes)
    if args.hash_file:
        try:
            raw_hashes.extend(_read_hash_file(args.hash_file))
        except OSError as exc:
            parser.error(f"no se pudo leer {args.hash_file}: {exc}")
    if not raw_hashes:
        parser.error("indica al menos un hash (o usa --hash-file)")
    entries = [_parse_entry(raw) for raw in raw_hashes]

    if args.identify:
        for _label, value in entries:
            print(f"{value}: {', '.join(identify_hash(value))}")
        return 0

    if args.compute is not None:
        if args.algorithm:
            algorithms = [args.algorithm]
        else:
            algorithms = sorted({a for _l, value in entries for a in guess_algorithms(value)})
        if not algorithms:
            parser.error("no se pudo identificar el algoritmo; usa --algorithm")
        digests = {
            algorithm: compute_hash(algorithm, args.compute, args.salt, args.salt_position)
            for algorithm in algorithms
        }
        for algorithm, digest in digests.items():
            print(f"{algorithm:<10} {digest}")
        matched = False
        for label, value in entries:
            matches = [a for a, digest in digests.items() if digest == value.lower()]
            if matches:
                matched = True
                print(f"[+] {label or value} coincide ({', '.join(matches)})")
            else:
                print(f"[-] {label or value} no coincide")
        return 0 if matched else 1

    sources = sum((bool(args.wordlist), args.brute, bool(args.mask)))
    if sources == 0:
        parser.error("elige un ataque: --wordlist, --brute o --mask")
    if sources > 1:
        parser.error("elige solo un ataque: --wordlist, --brute o --mask")
    if args.workers < 1:
        parser.error("--workers debe ser al menos 1")

    targets: list[Target] = []
    seen: set[tuple[str, str]] = set()
    for label, value in entries:
        for algorithm in _algorithms_for(value, args.algorithm, parser):
            key = (value.lower(), algorithm)
            if key in seen:
                continue
            seen.add(key)
            targets.append(Target(hash=value.lower(), algorithm=algorithm, label=label))

    if args.wordlist:
        attack = f"diccionario ({args.wordlist}), reglas: {args.rules}"

        def candidates() -> Iterator[str]:
            for word in _read_words(args.wordlist):
                yield from apply_rules(word, args.rules)

    elif args.brute:
        if args.min_length < 1 or args.max_length < args.min_length:
            parser.error("longitudes inválidas para --brute")
        total = count_bruteforce(args.charset, args.min_length, args.max_length)
        _check_candidate_limit(total, args, parser)
        attack = f"fuerza bruta (charset de {len(args.charset)}, longitud {args.min_length}-{args.max_length})"

        def candidates() -> Iterator[str]:
            yield from expand_bruteforce(args.charset, args.min_length, args.max_length)

    else:
        try:
            total = count_mask(args.mask)
        except ValueError as exc:
            parser.error(str(exc))
        _check_candidate_limit(total, args, parser)
        attack = f"máscara ({args.mask})"

        def candidates() -> Iterator[str]:
            yield from expand_mask(args.mask)

    print(f"Objetivo(s): {len(targets)} hash(es)")
    for target in targets:
        label = f"  ({target.label})" if target.label else ""
        print(f"  - {target.hash}  [{target.algorithm}]{label}")
    print(f"Ataque: {attack} | workers: {args.workers}")
    print()

    def progress(attempts: int, elapsed: float) -> None:
        speed = attempts / elapsed if elapsed else 0.0
        print(
            f"\r  {attempts:,} candidatos | {speed:,.0f} cand/s",
            end="",
            file=sys.stderr,
            flush=True,
        )

    try:
        outcome = crack(
            targets,
            candidates,
            workers=args.workers,
            salt=args.salt,
            salt_position=args.salt_position,
            progress=progress,
        )
    except OSError as exc:
        parser.error(f"error leyendo la fuente de candidatos: {exc}")
    except KeyboardInterrupt:
        print("\nInterrumpido por el usuario.", file=sys.stderr)
        return 130

    print(file=sys.stderr)
    for result in outcome.results:
        name = result.target.label or result.target.hash
        if result.cracked:
            print(f"[+] {name}  [{result.target.algorithm}]  contraseña: {result.password!r}")
        else:
            print(f"[-] {name}  [{result.target.algorithm}]  no encontrada")
    print(
        f"\nIntentos: {outcome.attempts:,} | Tiempo: {outcome.duration:.2f} s | "
        f"Velocidad: {outcome.speed:,.0f} cand/s"
    )

    if args.json:
        payload = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "attack": "dictionary" if args.wordlist else "brute-force" if args.brute else "mask",
            "rules": args.rules,
            "salt_used": bool(args.salt),
            "attempts": outcome.attempts,
            "duration_seconds": round(outcome.duration, 4),
            "candidates_per_second": round(outcome.speed, 1),
            "results": [
                {
                    "hash": result.target.hash,
                    "label": result.target.label,
                    "algorithm": result.target.algorithm,
                    "cracked": result.cracked,
                    "password": result.password,
                }
                for result in outcome.results
            ],
        }
        Path(args.json).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Informe guardado en {args.json}")

    return 0 if outcome.cracked_count else 1
