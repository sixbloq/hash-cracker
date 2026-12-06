import unittest

from hashcracker.masks import (
    count_bruteforce,
    count_mask,
    expand_bruteforce,
    expand_mask,
    parse_mask,
)


class MaskTests(unittest.TestCase):
    def test_parse_literal_and_charset(self):
        positions = parse_mask("ab?d")
        self.assertEqual(positions[0], "a")
        self.assertEqual(positions[1], "b")
        self.assertEqual(len(positions[2]), 10)

    def test_expand_mask(self):
        values = list(expand_mask("?d?d"))
        self.assertEqual(len(values), 100)
        self.assertIn("00", values)
        self.assertIn("99", values)

    def test_literal_question_mark(self):
        self.assertEqual(list(expand_mask("a??")), ["a?"])

    def test_invalid_mask(self):
        with self.assertRaises(ValueError):
            parse_mask("?z")
        with self.assertRaises(ValueError):
            parse_mask("abc?")

    def test_count_mask(self):
        self.assertEqual(count_mask("?l?l?d?d"), 26 * 26 * 10 * 10)


class BruteForceTests(unittest.TestCase):
    def test_expand_and_count(self):
        values = list(expand_bruteforce("ab", 1, 2))
        self.assertEqual(len(values), 6)
        self.assertEqual(len(values), count_bruteforce("ab", 1, 2))
        self.assertIn("a", values)
        self.assertIn("ab", values)

    def test_empty_charset_raises(self):
        with self.assertRaises(ValueError):
            list(expand_bruteforce("", 1, 2))


if __name__ == "__main__":
    unittest.main()
