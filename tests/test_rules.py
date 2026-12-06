import unittest

from hashcracker.rules import apply_rules, leet


class RulesTests(unittest.TestCase):
    def test_none_returns_word(self):
        self.assertEqual(list(apply_rules("Password", "none")), ["Password"])

    def test_basic_variants(self):
        variants = list(apply_rules("password", "basic"))
        for expected in (
            "password",
            "PASSWORD",
            "Password",
            "drowssap",
            "p@$$w0rd",
            "password1",
            "Password1",
        ):
            self.assertIn(expected, variants)

    def test_full_has_more_variants(self):
        basic = list(apply_rules("password", "basic"))
        full = list(apply_rules("password", "full"))
        self.assertGreater(len(full), len(basic))
        self.assertIn("password1234", full)
        self.assertIn("p@$$w0rd1", full)

    def test_variants_are_unique(self):
        variants = list(apply_rules("abc", "full"))
        self.assertEqual(len(variants), len(set(variants)))

    def test_leet(self):
        self.assertEqual(leet("password"), "p@$$w0rd")


if __name__ == "__main__":
    unittest.main()
