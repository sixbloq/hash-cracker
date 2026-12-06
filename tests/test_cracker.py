import sys
import unittest
from typing import Iterator

from hashcracker.algorithms import compute_hash
from hashcracker.cracker import Target, crack
from hashcracker.masks import expand_bruteforce, expand_mask
from hashcracker.rules import apply_rules


def wordlist_candidates(words: list[str], level: str = "none"):
    def factory() -> Iterator[str]:
        for word in words:
            yield from apply_rules(word, level)

    return factory


class CrackTests(unittest.TestCase):
    def test_dictionary_finds_password(self):
        target = Target(compute_hash("md5", "password"), "md5")
        outcome = crack([target], wordlist_candidates(["foo", "password", "bar"]))
        self.assertEqual(outcome.results[0].password, "password")
        self.assertEqual(outcome.attempts, 2)

    def test_rules_find_mutated_password(self):
        target = Target(compute_hash("md5", "Password1"), "md5")
        outcome = crack([target], wordlist_candidates(["password"], "basic"))
        self.assertEqual(outcome.results[0].password, "Password1")

    def test_salt_is_applied(self):
        target = Target(
            compute_hash("sha256", "secreto", salt="abc", salt_position="suffix"),
            "sha256",
        )
        outcome = crack(
            [target],
            wordlist_candidates(["secreto"]),
            salt="abc",
            salt_position="suffix",
        )
        self.assertEqual(outcome.results[0].password, "secreto")

    def test_multiple_targets(self):
        targets = [
            Target(compute_hash("md5", "uno"), "md5"),
            Target(compute_hash("sha1", "dos"), "sha1"),
        ]
        outcome = crack(targets, wordlist_candidates(["cero", "uno", "dos"]))
        self.assertEqual({result.password for result in outcome.results}, {"uno", "dos"})
        self.assertEqual(outcome.cracked_count, 2)

    def test_not_found(self):
        target = Target(compute_hash("md5", "no-esta"), "md5")
        outcome = crack([target], wordlist_candidates(["foo", "bar"]))
        self.assertIsNone(outcome.results[0].password)
        self.assertEqual(outcome.cracked_count, 0)

    def test_bruteforce_finds_short_password(self):
        target = Target(compute_hash("md5", "ba"), "md5")
        outcome = crack([target], lambda: expand_bruteforce("ab", 1, 2))
        self.assertEqual(outcome.results[0].password, "ba")

    def test_mask_finds_password(self):
        target = Target(compute_hash("md5", "a1"), "md5")
        outcome = crack([target], lambda: expand_mask("?l?d"))
        self.assertEqual(outcome.results[0].password, "a1")

    @unittest.skipUnless(sys.platform.startswith("linux"), "multiprocessing test en Linux")
    def test_parallel_dictionary(self):
        target = Target(compute_hash("md5", "password"), "md5")
        words = [f"relleno{i}" for i in range(50)] + ["password"]
        outcome = crack(
            [target], wordlist_candidates(words), workers=2, chunk_size=2
        )
        self.assertEqual(outcome.results[0].password, "password")


if __name__ == "__main__":
    unittest.main()
