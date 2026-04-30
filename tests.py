"""
Tests for password_tool.py
Run with: pytest tests.py -v
"""

import pytest
from password_tool import PasswordAnalyzer, PasswordGenerator, StrengthReport


# ─── Analyser Tests ────────────────────────────────────────────

class TestPasswordAnalyzer:
    def setup_method(self):
        self.analyzer = PasswordAnalyzer()

    def test_weak_password(self):
        report = self.analyzer.analyse("123456")
        assert report.level == "Weak"
        assert report.score < 30

    def test_fair_password(self):
        report = self.analyzer.analyse("MyPassword1")
        assert report.level in ("Fair", "Weak")

    def test_strong_password(self):
        report = self.analyzer.analyse("G7#kLm!2qRxT@9vP")
        assert report.score >= 75
        assert report.level in ("Strong", "Very Strong")

    def test_common_password_penalised(self):
        report = self.analyzer.analyse("password")
        assert "commonly used password" in " ".join(report.issues).lower()
        assert report.score < 30

    def test_length_detection(self):
        short = self.analyzer.analyse("Ab1!")
        assert any("short" in i.lower() for i in short.issues)

    def test_missing_uppercase(self):
        report = self.analyzer.analyse("abc123!@#defgh")
        assert any("uppercase" in i.lower() for i in report.issues)

    def test_missing_special(self):
        report = self.analyzer.analyse("AbcDef123456xyz")
        assert any("special" in i.lower() for i in report.issues)

    def test_entropy_increases_with_length(self):
        short = self.analyzer.analyse("Ab1!")
        long  = self.analyzer.analyse("Ab1!Ab1!Ab1!Ab1!")
        assert long.entropy_bits > short.entropy_bits

    def test_repeated_chars_detected(self):
        report = self.analyzer.analyse("aaabbbccc111")
        assert any("repeat" in i.lower() for i in report.issues)

    def test_keyboard_pattern_detected(self):
        report = self.analyzer.analyse("qwerty12345")
        assert any("keyboard" in i.lower() for i in report.issues)

    def test_returns_strength_report(self):
        report = self.analyzer.analyse("SomePassword123!")
        assert isinstance(report, StrengthReport)
        assert 0 <= report.score <= 100


# ─── Generator Tests ───────────────────────────────────────────

class TestPasswordGenerator:
    def setup_method(self):
        self.gen = PasswordGenerator()

    def test_default_length(self):
        pwd = self.gen.generate()
        assert len(pwd) == 16

    def test_custom_length(self):
        pwd = self.gen.generate(length=24)
        assert len(pwd) == 24

    def test_contains_upper(self):
        import re
        pwd = self.gen.generate(use_upper=True, use_lower=False,
                                use_digits=False, use_special=False)
        assert re.search(r"[A-Z]", pwd)

    def test_no_ambiguous_chars(self):
        for _ in range(50):
            pwd = self.gen.generate(exclude_ambiguous=True)
            assert "0" not in pwd
            assert "O" not in pwd
            assert "1" not in pwd
            assert "l" not in pwd

    def test_uniqueness(self):
        passwords = {self.gen.generate() for _ in range(20)}
        assert len(passwords) == 20  # all unique

    def test_passphrase_word_count(self):
        phrase = self.gen.generate_passphrase(num_words=5, add_number=False)
        parts = phrase.split("-")
        assert len(parts) == 5

    def test_passphrase_capitalized(self):
        phrase = self.gen.generate_passphrase(num_words=3, capitalize=True, add_number=False)
        for word in phrase.split("-"):
            assert word[0].isupper()

    def test_passphrase_with_number(self):
        phrase = self.gen.generate_passphrase(num_words=3, add_number=True)
        parts = phrase.split("-")
        assert parts[-1].isdigit()

    def test_batch_count(self):
        batch = self.gen.generate_batch(count=8)
        assert len(batch) == 8

    def test_no_charset_raises(self):
        with pytest.raises(ValueError):
            self.gen.generate(use_upper=False, use_lower=False,
                              use_digits=False, use_special=False)
