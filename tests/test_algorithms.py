import unittest

from hashcracker.algorithms import (
    SUPPORTED_ALGORITHMS,
    compute_hash,
    guess_algorithms,
    identify_hash,
)


class ComputeHashTests(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(compute_hash("md5", "abc"), "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(
            compute_hash("sha1", "abc"), "a9993e364706816aba3e25717850c26c9cd0d89d"
        )
        self.assertEqual(
            compute_hash("sha256", "abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            compute_hash("sha512", "abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )

    def test_salt_suffix_and_prefix(self):
        self.assertEqual(
            compute_hash("md5", "abc", salt="salt", salt_position="suffix"),
            compute_hash("md5", "abcsalt"),
        )
        self.assertEqual(
            compute_hash("md5", "abc", salt="salt", salt_position="prefix"),
            compute_hash("md5", "saltabc"),
        )

    def test_unknown_algorithm_raises(self):
        with self.assertRaises(ValueError):
            compute_hash("not-a-hash", "x")


class IdentifyTests(unittest.TestCase):
    def test_md5_length(self):
        self.assertIn("md5", identify_hash("a" * 32))

    def test_sha256_has_alternatives(self):
        guesses = identify_hash("a" * 64)
        self.assertIn("sha256", guesses)
        self.assertGreater(len(guesses), 1)

    def test_bcrypt_is_identified_but_unsupported(self):
        guesses = identify_hash("$2b$12$abcdefghijklmnopqrstuv")
        self.assertTrue(any("bcrypt" in guess for guess in guesses))
        self.assertEqual(guess_algorithms("$2b$12$abcdefghijklmnopqrstuv"), ())

    def test_unknown_format(self):
        self.assertTrue(identify_hash("no-es-un-hash")[0].startswith("formato desconocido"))

    def test_guess_algorithms(self):
        self.assertEqual(guess_algorithms("a" * 40), ("sha1",))
        self.assertEqual(guess_algorithms("a" * 100), ())

    def test_all_supported_algorithms_are_usable(self):
        for algorithm in SUPPORTED_ALGORITHMS:
            self.assertEqual(len(compute_hash(algorithm, "x")), len(compute_hash(algorithm, "y")))


if __name__ == "__main__":
    unittest.main()
