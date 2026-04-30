"""
Password Security Tool
======================
A comprehensive password strength analyzer and secure password generator.
"""

import re
import math
import secrets
import string
import hashlib
import requests
from dataclasses import dataclass, field
from typing import Optional


# ─────────────────────────────────────────────
#  Data Classes
# ─────────────────────────────────────────────

@dataclass
class StrengthReport:
    password: str
    score: int                      # 0–100
    level: str                      # Weak / Fair / Strong / Very Strong
    entropy_bits: float
    crack_time_estimate: str
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    checks: dict = field(default_factory=dict)
    pwned_count: int = 0            # times seen in breach databases


# ─────────────────────────────────────────────
#  Strength Analyser
# ─────────────────────────────────────────────

class PasswordAnalyzer:
    """Analyse a password and return a detailed StrengthReport."""

    COMMON_PASSWORDS = {
        "password", "123456", "password123", "admin", "letmein",
        "qwerty", "abc123", "monkey", "1234567890", "iloveyou",
        "password1", "123456789", "welcome", "sunshine", "princess",
        "dragon", "master", "123123", "login", "passw0rd",
    }

    KEYBOARD_PATTERNS = [
        "qwerty", "asdfgh", "zxcvbn", "qwertyuiop",
        "1234567890", "abcdefgh",
    ]

    def analyse(self, password: str, check_breach: bool = False) -> StrengthReport:
        checks = self._run_checks(password)
        score = self._calculate_score(password, checks)
        level = self._score_to_level(score)
        entropy = self._calculate_entropy(password)
        crack_time = self._estimate_crack_time(entropy)
        issues, suggestions = self._build_feedback(password, checks)

        pwned = 0
        if check_breach:
            pwned = self._check_haveibeenpwned(password)

        return StrengthReport(
            password=password,
            score=score,
            level=level,
            entropy_bits=round(entropy, 2),
            crack_time_estimate=crack_time,
            issues=issues,
            suggestions=suggestions,
            checks=checks,
            pwned_count=pwned,
        )

    # ── Internal helpers ──────────────────────

    def _run_checks(self, pwd: str) -> dict:
        return {
            "length_ok":        len(pwd) >= 12,
            "length_great":     len(pwd) >= 16,
            "has_upper":        bool(re.search(r"[A-Z]", pwd)),
            "has_lower":        bool(re.search(r"[a-z]", pwd)),
            "has_digit":        bool(re.search(r"\d", pwd)),
            "has_special":      bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]", pwd)),
            "no_common":        pwd.lower() not in self.COMMON_PASSWORDS,
            "no_repeated_chars": not bool(re.search(r"(.)\1{2,}", pwd)),
            "no_sequential":    not self._has_sequential(pwd),
            "no_keyboard":      not self._has_keyboard_pattern(pwd),
            "length":           len(pwd),
        }

    def _calculate_score(self, pwd: str, checks: dict) -> int:
        score = 0
        length = len(pwd)

        # Length scoring
        if length >= 8:   score += 10
        if length >= 12:  score += 15
        if length >= 16:  score += 15
        if length >= 20:  score += 10

        # Character variety
        if checks["has_upper"]:   score += 10
        if checks["has_lower"]:   score += 10
        if checks["has_digit"]:   score += 10
        if checks["has_special"]: score += 15

        # Penalties
        if not checks["no_common"]:        score -= 40
        if not checks["no_repeated_chars"]: score -= 10
        if not checks["no_sequential"]:    score -= 10
        if not checks["no_keyboard"]:      score -= 10

        return max(0, min(100, score))

    def _score_to_level(self, score: int) -> str:
        if score < 30:  return "Weak"
        if score < 55:  return "Fair"
        if score < 75:  return "Strong"
        return "Very Strong"

    def _calculate_entropy(self, pwd: str) -> float:
        charset = 0
        if re.search(r"[a-z]", pwd):  charset += 26
        if re.search(r"[A-Z]", pwd):  charset += 26
        if re.search(r"\d", pwd):      charset += 10
        if re.search(r"[^a-zA-Z0-9]", pwd): charset += 32
        if charset == 0:
            return 0.0
        return len(pwd) * math.log2(charset)

    def _estimate_crack_time(self, entropy: float) -> str:
        # Assumes 10 billion guesses/sec (modern GPU cluster)
        guesses_per_second = 1e10
        combinations = 2 ** entropy
        seconds = combinations / guesses_per_second

        if seconds < 1:          return "less than a second"
        if seconds < 60:         return f"{int(seconds)} seconds"
        if seconds < 3600:       return f"{int(seconds/60)} minutes"
        if seconds < 86400:      return f"{int(seconds/3600)} hours"
        if seconds < 2592000:    return f"{int(seconds/86400)} days"
        if seconds < 31536000:   return f"{int(seconds/2592000)} months"
        if seconds < 3.15e9:     return f"{int(seconds/31536000)} years"
        return "centuries"

    def _build_feedback(self, pwd: str, checks: dict):
        issues, suggestions = [], []
        if not checks["length_ok"]:
            issues.append("Password is too short (< 12 characters)")
            suggestions.append("Use at least 12 characters; 16+ is ideal")
        if not checks["has_upper"]:
            issues.append("Missing uppercase letters")
            suggestions.append("Add uppercase letters (A–Z)")
        if not checks["has_lower"]:
            issues.append("Missing lowercase letters")
            suggestions.append("Add lowercase letters (a–z)")
        if not checks["has_digit"]:
            issues.append("Missing numbers")
            suggestions.append("Include at least one digit (0–9)")
        if not checks["has_special"]:
            issues.append("Missing special characters")
            suggestions.append("Add special characters like !@#$%^&*()")
        if not checks["no_common"]:
            issues.append("This is a commonly used password")
            suggestions.append("Avoid dictionary words and common passwords")
        if not checks["no_repeated_chars"]:
            issues.append("Contains repeated character sequences (e.g. 'aaa')")
            suggestions.append("Avoid repeating the same character 3+ times")
        if not checks["no_sequential"]:
            issues.append("Contains sequential characters (e.g. '123', 'abc')")
            suggestions.append("Avoid sequential patterns")
        if not checks["no_keyboard"]:
            issues.append("Contains keyboard pattern (e.g. 'qwerty')")
            suggestions.append("Avoid keyboard walk patterns")
        return issues, suggestions

    def _has_sequential(self, pwd: str) -> bool:
        lower = pwd.lower()
        for i in range(len(lower) - 2):
            a, b, c = ord(lower[i]), ord(lower[i+1]), ord(lower[i+2])
            if b - a == 1 and c - b == 1:
                return True
        return False

    def _has_keyboard_pattern(self, pwd: str) -> bool:
        lower = pwd.lower()
        return any(pattern in lower for pattern in self.KEYBOARD_PATTERNS)

    def _check_haveibeenpwned(self, pwd: str) -> int:
        """Check HIBP API (k-anonymity model). Returns breach count."""
        try:
            sha1 = hashlib.sha1(pwd.encode()).hexdigest().upper()
            prefix, suffix = sha1[:5], sha1[5:]
            resp = requests.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                timeout=5,
                headers={"Add-Padding": "true"},
            )
            for line in resp.text.splitlines():
                h, count = line.split(":")
                if h == suffix:
                    return int(count)
        except Exception:
            pass
        return 0


# ─────────────────────────────────────────────
#  Password Generator
# ─────────────────────────────────────────────

class PasswordGenerator:
    """Generate cryptographically secure passwords and passphrases."""

    WORDLIST = [
        "apple", "bridge", "castle", "dragon", "eagle", "forest", "garden",
        "harbor", "island", "jungle", "kernel", "lantern", "mountain", "novel",
        "ocean", "palace", "quartz", "river", "silver", "thunder", "umbrella",
        "valley", "winter", "xyster", "yellow", "zenith", "anchor", "breeze",
        "candle", "dagger", "ember", "falcon", "glider", "hunter", "igloo",
        "jaguar", "knight", "lancer", "magnet", "nectar", "onyx", "pebble",
        "raptor", "summit", "tiger", "uplift", "voyager", "walrus", "zephyr",
    ]

    def generate(
        self,
        length: int = 16,
        use_upper: bool = True,
        use_lower: bool = True,
        use_digits: bool = True,
        use_special: bool = True,
        exclude_ambiguous: bool = False,
    ) -> str:
        """Generate a random password."""
        charset = ""
        guaranteed = []

        if use_lower:
            chars = string.ascii_lowercase
            if exclude_ambiguous:
                chars = chars.replace("l", "").replace("o", "")
            charset += chars
            guaranteed.append(secrets.choice(chars))

        if use_upper:
            chars = string.ascii_uppercase
            if exclude_ambiguous:
                chars = chars.replace("I", "").replace("O", "")
            charset += chars
            guaranteed.append(secrets.choice(chars))

        if use_digits:
            chars = string.digits
            if exclude_ambiguous:
                chars = chars.replace("0", "").replace("1", "")
            charset += chars
            guaranteed.append(secrets.choice(chars))

        if use_special:
            chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
            charset += chars
            guaranteed.append(secrets.choice(chars))

        if not charset:
            raise ValueError("At least one character type must be selected.")

        remaining = [secrets.choice(charset) for _ in range(length - len(guaranteed))]
        all_chars = guaranteed + remaining
        secrets.SystemRandom().shuffle(all_chars)
        return "".join(all_chars)

    def generate_passphrase(
        self,
        num_words: int = 4,
        separator: str = "-",
        capitalize: bool = True,
        add_number: bool = True,
    ) -> str:
        """Generate a memorable passphrase (e.g. Dragon-River-Summit-42)."""
        words = [secrets.choice(self.WORDLIST) for _ in range(num_words)]
        if capitalize:
            words = [w.capitalize() for w in words]
        phrase = separator.join(words)
        if add_number:
            phrase += separator + str(secrets.randbelow(100))
        return phrase

    def generate_batch(self, count: int = 5, **kwargs) -> list[str]:
        """Generate multiple passwords at once."""
        return [self.generate(**kwargs) for _ in range(count)]


# ─────────────────────────────────────────────
#  Pretty Printer
# ─────────────────────────────────────────────

def print_report(report: StrengthReport) -> None:
    LEVEL_COLORS = {
        "Weak":        "\033[91m",   # red
        "Fair":        "\033[93m",   # yellow
        "Strong":      "\033[92m",   # green
        "Very Strong": "\033[96m",   # cyan
    }
    RESET = "\033[0m"
    BOLD  = "\033[1m"

    color = LEVEL_COLORS.get(report.level, "")
    bar_filled = int(report.score / 5)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)

    print(f"\n{BOLD}{'─'*50}{RESET}")
    print(f"{BOLD}  PASSWORD STRENGTH REPORT{RESET}")
    print(f"{'─'*50}")
    print(f"  Password  : {'*' * len(report.password)}")
    print(f"  Score     : {color}{report.score}/100{RESET}")
    print(f"  Level     : {color}{BOLD}{report.level}{RESET}")
    print(f"  Strength  : [{color}{bar}{RESET}]")
    print(f"  Entropy   : {report.entropy_bits} bits")
    print(f"  Crack Time: {report.crack_time_estimate}")

    if report.pwned_count:
        print(f"\n  ⚠️  BREACH ALERT: Found {report.pwned_count:,} times in known data breaches!")
    elif report.pwned_count == 0 and report.checks.get("breach_checked"):
        print(f"\n  ✅  Not found in known breaches.")

    if report.issues:
        print(f"\n  {BOLD}Issues:{RESET}")
        for issue in report.issues:
            print(f"    ✗ {issue}")

    if report.suggestions:
        print(f"\n  {BOLD}Suggestions:{RESET}")
        for s in report.suggestions:
            print(f"    → {s}")

    print(f"{'─'*50}\n")
