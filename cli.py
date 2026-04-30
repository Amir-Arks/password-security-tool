#!/usr/bin/env python3
"""
Password Security Tool – Interactive CLI
Usage: python cli.py
"""

import sys
from password_tool import PasswordAnalyzer, PasswordGenerator, print_report


def clear_line():
    print()


def menu():
    print("\033[1m╔══════════════════════════════════╗\033[0m")
    print("\033[1m║   🔐  PASSWORD SECURITY TOOL     ║\033[0m")
    print("\033[1m╚══════════════════════════════════╝\033[0m")
    print("  1. Analyse a password")
    print("  2. Generate a secure password")
    print("  3. Generate a passphrase")
    print("  4. Generate a batch of passwords")
    print("  5. Exit")
    return input("\n  Choose an option [1-5]: ").strip()


def analyse_flow():
    import getpass
    pwd = getpass.getpass("  Enter password to analyse: ")
    breach = input("  Check against breach database? (y/n) [n]: ").lower() == "y"
    analyzer = PasswordAnalyzer()
    report = analyzer.analyse(pwd, check_breach=breach)
    print_report(report)


def generate_flow():
    print("\n  ── Generator Options ──")
    try:
        length = int(input("  Length [16]: ") or "16")
    except ValueError:
        length = 16

    ambiguous = input("  Exclude ambiguous chars (0,O,1,l)? (y/n) [n]: ").lower() == "y"
    gen = PasswordGenerator()
    pwd = gen.generate(length=length, exclude_ambiguous=ambiguous)

    print(f"\n  \033[92m\033[1mGenerated password:\033[0m  {pwd}")

    # Automatically analyse it
    analyzer = PasswordAnalyzer()
    report = analyzer.analyse(pwd)
    print_report(report)


def passphrase_flow():
    print("\n  ── Passphrase Options ──")
    try:
        words = int(input("  Number of words [4]: ") or "4")
    except ValueError:
        words = 4

    sep = input("  Separator [-]: ") or "-"
    gen = PasswordGenerator()
    phrase = gen.generate_passphrase(num_words=words, separator=sep)

    print(f"\n  \033[92m\033[1mGenerated passphrase:\033[0m  {phrase}")

    analyzer = PasswordAnalyzer()
    report = analyzer.analyse(phrase)
    print_report(report)


def batch_flow():
    print("\n  ── Batch Generator ──")
    try:
        count = int(input("  How many passwords? [5]: ") or "5")
        length = int(input("  Length [16]: ") or "16")
    except ValueError:
        count, length = 5, 16

    gen = PasswordGenerator()
    passwords = gen.generate_batch(count=count, length=length)

    print(f"\n  \033[1mGenerated {count} passwords:\033[0m")
    for i, p in enumerate(passwords, 1):
        print(f"  {i:2}. {p}")
    print()


def main():
    while True:
        choice = menu()
        if choice == "1":
            analyse_flow()
        elif choice == "2":
            generate_flow()
        elif choice == "3":
            passphrase_flow()
        elif choice == "4":
            batch_flow()
        elif choice == "5":
            print("\n  Goodbye! Stay secure. 🔒\n")
            sys.exit(0)
        else:
            print("  Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
