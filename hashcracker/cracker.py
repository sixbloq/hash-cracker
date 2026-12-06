"""Candidate testing engines: sequential and multi-process."""

from __future__ import annotations

import multiprocessing
import time
from dataclasses import dataclass
from itertools import islice
from typing import Callable, Iterable, Iterator

from .algorithms import compute_hash


@dataclass(frozen=True)
class Target:
    """A hash to crack, with the algorithm it was produced by."""

    hash: str
    algorithm: str
    label: str | None = None


@dataclass
class CrackedHash:
    target: Target
    password: str | None
    attempts: int
    duration: float

    @property
    def cracked(self) -> bool:
        return self.password is not None


@dataclass
class CrackOutcome:
    results: list[CrackedHash]
    attempts: int
    duration: float

    @property
    def speed(self) -> float:
        return self.attempts / self.duration if self.duration else 0.0

    @property
    def cracked_count(self) -> int:
        return sum(1 for result in self.results if result.cracked)


def _test_candidate(
    candidate: str,
    algorithms: tuple[str, ...],
    target_map: dict[str, Target],
    salt: str | None,
    salt_position: str,
) -> dict[str, str]:
    hits: dict[str, str] = {}
    for algorithm in algorithms:
        digest = compute_hash(algorithm, candidate, salt, salt_position)
        if digest in target_map:
            hits[digest] = candidate
    return hits


def _test_chunk(args: tuple) -> tuple[dict[str, str], int]:
    chunk, algorithms, target_items, salt, salt_position = args
    target_map = dict(target_items)
    found: dict[str, str] = {}
    for candidate in chunk:
        for digest, password in _test_candidate(
            candidate, algorithms, target_map, salt, salt_position
        ).items():
            found[digest] = password
    return found, len(chunk)


def _chunked(iterator: Iterator[str], size: int) -> Iterator[list[str]]:
    while True:
        chunk = list(islice(iterator, size))
        if not chunk:
            return
        yield chunk


def crack(
    targets: Iterable[Target],
    candidates: Callable[[], Iterator[str]],
    workers: int = 1,
    salt: str | None = None,
    salt_position: str = "suffix",
    chunk_size: int = 20_000,
    progress: Callable[[int, float], None] | None = None,
) -> CrackOutcome:
    """Test candidates against every target and stop once all are cracked.

    ``candidates`` is a factory so the wordlist can be re-read per chunk.
    """
    target_list = list(targets)
    target_map = {target.hash.lower(): target for target in target_list}
    algorithms = tuple(sorted({target.algorithm for target in target_list}))

    found: dict[str, str] = {}
    attempts = 0
    start = time.perf_counter()

    def collect(hits: dict[str, str], tested: int) -> None:
        nonlocal attempts
        attempts += tested
        found.update(hits)

    if workers <= 1:
        for candidate in candidates():
            collect(
                _test_candidate(candidate, algorithms, target_map, salt, salt_position),
                1,
            )
            if len(found) == len(target_map):
                break
            if progress is not None and attempts % 100_000 == 0:
                progress(attempts, time.perf_counter() - start)
    else:
        with multiprocessing.Pool(workers) as pool:
            jobs = (
                (chunk, algorithms, tuple(target_map.items()), salt, salt_position)
                for chunk in _chunked(candidates(), chunk_size)
            )
            for hits, tested in pool.imap_unordered(_test_chunk, jobs):
                collect(hits, tested)
                if progress is not None:
                    progress(attempts, time.perf_counter() - start)
                if len(found) == len(target_map):
                    break

    duration = time.perf_counter() - start
    results = [
        CrackedHash(target, found.get(target.hash.lower()), attempts, duration)
        for target in target_list
    ]
    return CrackOutcome(results=results, attempts=attempts, duration=duration)
