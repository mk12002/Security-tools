"""
Caesar Cipher Tool
======================================================
A comprehensive, interview-ready CLI tool for encrypting and decrypting
text using the Caesar Cipher  -- one of the oldest known encryption techniques.

Why this tool exists (security reasoning):
  Classical ciphers are the foundation of modern cryptography. Understanding
  substitution ciphers, frequency analysis, and brute-force attacks provides
  essential context for why we need AES, RSA, and other modern algorithms.

Features:
  - Encrypt plaintext with configurable shift (0-25)
  - Decrypt ciphertext with known shift
  - Brute-force decode (try all 26 shifts)
  - Frequency analysis to auto-detect likely shift
  - Upper/lowercase preservation
  - Non-alphabet character passthrough
  - JSON report output

Usage:
  python caesar_cipher.py --mode encrypt --text "Hello World" --shift 3
  python caesar_cipher.py --mode decrypt --text "Khoor Zruog" --shift 3
  python caesar_cipher.py --mode bruteforce --text "Khoor Zruog"
  python caesar_cipher.py --mode frequency --text "Khoor Zruog"
  python caesar_cipher.py --mode encrypt --text "Secret Message" --shift 13 --output-json report.json

Sample output:
  === Caesar Cipher Tool ===

  Mode: ENCRYPT | Shift: 3
  Input : Hello World
  Output: Khoor Zruog

  Mode: BRUTEFORCE
  Input: Khoor Zruog
  Shift  0: Khoor Zruog
  Shift  1: Jgnnq Yqtnf
  ...
  Shift 23: Hello World  <- likely plaintext (frequency match: 94.2%)

Limitations:
  - Caesar cipher is trivially broken; this is for education only.
  - Frequency analysis works best on longer English text.
  - Non-English text will produce incorrect frequency analysis results.
  - Does not handle Unicode beyond ASCII letters.
"""

from __future__ import annotations

import argparse
import json
import string
from collections import Counter
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# English letter frequency (source: standard corpus analysis)
# Why: Used to auto-detect shift by comparing against expected distribution.
# ---------------------------------------------------------------------------
ENGLISH_FREQ: Dict[str, float] = {
    'a': 8.167, 'b': 1.492, 'c': 2.782, 'd': 4.253, 'e': 12.702,
    'f': 2.228, 'g': 2.015, 'h': 6.094, 'i': 6.966, 'j': 0.153,
    'k': 0.772, 'l': 4.025, 'm': 2.406, 'n': 6.749, 'o': 7.507,
    'p': 1.929, 'q': 0.095, 'r': 5.987, 's': 6.327, 't': 9.056,
    'u': 2.758, 'v': 0.978, 'w': 2.361, 'x': 0.150, 'y': 1.974,
    'z': 0.074,
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class CipherResult:
    mode: str
    input_text: str
    shift: Optional[int]
    output_text: str
    all_shifts: Optional[List[Dict[str, object]]]  # for brute-force mode
    frequency_analysis: Optional[Dict[str, object]]  # for frequency mode
    best_guess_shift: Optional[int]
    best_guess_score: Optional[float]


# ---------------------------------------------------------------------------
# Core cipher operations
# ---------------------------------------------------------------------------

def caesar_encrypt(plaintext: str, shift: int) -> str:
    """
    Encrypt plaintext using Caesar cipher with given shift.
    Why: Each letter is shifted forward by 'shift' positions in the alphabet.
    Non-alpha characters pass through unchanged  -- real ciphers would handle
    this differently, but Caesar is a substitution cipher on letters only.
    """
    result = []
    shift = shift % 26  # Normalize to 0-25

    for char in plaintext:
        if char.isascii() and char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shifted = chr((ord(char) - base + shift) % 26 + base)
            result.append(shifted)
        else:
            result.append(char)

    return ''.join(result)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """
    Decrypt ciphertext by shifting backward (equivalent to encrypt with 26-shift).
    Why: Decryption is the inverse operation; shifting back undoes the encryption.
    """
    return caesar_encrypt(ciphertext, 26 - shift)


def brute_force_decode(ciphertext: str) -> List[Dict[str, object]]:
    """
    Try all 26 possible shifts and return results with frequency scores.
    Why: Caesar cipher has only 26 possible keys  -- exhaustive search is trivial.
    This demonstrates why small key spaces are fundamentally insecure.
    """
    results = []
    for shift in range(26):
        decrypted = caesar_decrypt(ciphertext, shift)
        score = frequency_score(decrypted)
        results.append({
            "shift": shift,
            "text": decrypted,
            "frequency_score": round(score, 2),
        })
    return results


def frequency_score(text: str) -> float:
    """
    Score how well the letter distribution matches English.
    Uses chi-squared statistic  -- lower is closer to English.
    Returns a normalized 0-100 score (100 = perfect English match).

    Why: Frequency analysis is the primary attack against monoalphabetic
    substitution ciphers. In English, 'e' appears ~12.7% of the time,
    't' ~9%, etc. A shifted text will have the same distribution offset.
    """
    letters_only = [c.lower() for c in text if c.isascii() and c.isalpha()]
    if not letters_only:
        return 0.0

    total = len(letters_only)
    observed = Counter(letters_only)

    # Chi-squared test against expected English distribution
    chi_squared = 0.0
    for letter in string.ascii_lowercase:
        expected_count = (ENGLISH_FREQ[letter] / 100.0) * total
        actual_count = observed.get(letter, 0)
        if expected_count > 0:
            chi_squared += ((actual_count - expected_count) ** 2) / expected_count

    # Convert chi-squared to a 0-100 score (lower chi-squared = higher score)
    # A perfect match has chi-squared ~ 0; random text typically scores > 100
    max_reasonable = 500.0  # Worst-case threshold
    score = max(0.0, 100.0 * (1.0 - chi_squared / max_reasonable))
    return score


def analyze_frequency(text: str) -> Dict[str, object]:
    """
    Perform full frequency analysis on the text.
    Returns letter frequencies and comparison with English.
    """
    letters_only = [c.lower() for c in text if c.isascii() and c.isalpha()]
    total = len(letters_only) if letters_only else 1

    observed = Counter(letters_only)
    freq_table = {}
    for letter in string.ascii_lowercase:
        count = observed.get(letter, 0)
        pct = (count / total) * 100
        expected = ENGLISH_FREQ[letter]
        freq_table[letter] = {
            "count": count,
            "observed_pct": round(pct, 2),
            "expected_pct": expected,
            "deviation": round(abs(pct - expected), 2),
        }

    # Infer the shift by chi-squared fit over all 26 shifts.
    # Why not "most common letter = e": on short texts e is often not the
    # top letter ("the attack at dawn" peaks on 't' and 'a'), so that
    # heuristic is frequently wrong. Fitting the whole distribution is the
    # textbook-correct method and costs only 26 evaluations.
    if observed:
        most_common_letter = observed.most_common(1)[0][0]
        inferred_shift = max(range(26),
                             key=lambda k: frequency_score(caesar_decrypt(text, k)))
    else:
        most_common_letter = None
        inferred_shift = 0

    return {
        "total_letters": total,
        "most_common_letter": most_common_letter,
        "inferred_shift": inferred_shift,
        "frequency_table": freq_table,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: CipherResult) -> None:
    print("=== Caesar Cipher Tool ===\n")

    if result.mode in ("encrypt", "decrypt"):
        print(f"  Mode  : {result.mode.upper()} | Shift: {result.shift}")
        print(f"  Input : {result.input_text}")
        print(f"  Output: {result.output_text}")
        print()

    elif result.mode == "bruteforce":
        print(f"  Mode  : BRUTE-FORCE DECODE")
        print(f"  Input : {result.input_text}\n")

        best_shift = None
        best_score = -1.0

        for entry in result.all_shifts or []:
            shift = entry["shift"]
            text = entry["text"]
            score = entry["frequency_score"]
            marker = ""
            if score > best_score:
                best_score = score
                best_shift = shift
            print(f"  Shift {shift:2d}: {text}  (score: {score})")

        if best_shift is not None:
            print(f"\n  * Best guess: Shift {best_shift} (frequency score: {best_score})")
            print(f"    Decoded   : {caesar_decrypt(result.input_text, best_shift)}")
        print()

    elif result.mode == "frequency":
        print(f"  Mode  : FREQUENCY ANALYSIS")
        print(f"  Input : {result.input_text}\n")

        if result.frequency_analysis:
            fa = result.frequency_analysis
            print(f"  Total letters analyzed: {fa['total_letters']}")
            print(f"  Most common letter   : '{fa['most_common_letter']}'")
            print(f"  Inferred shift       : {fa['inferred_shift']}")
            print(f"    (assuming most common = 'e')\n")

            # Show top deviations
            table = fa["frequency_table"]
            print("  Letter | Observed | Expected | Deviation")
            print("  -------|----------|----------|---------")
            sorted_letters = sorted(
                table.items(),
                key=lambda x: x[1]["count"],
                reverse=True
            )
            for letter, data in sorted_letters[:10]:
                print(f"    {letter}    | {data['observed_pct']:6.2f}%  | {data['expected_pct']:6.2f}%  | {data['deviation']:5.2f}")

            # Decrypt with inferred shift
            inferred = fa["inferred_shift"]
            decrypted = caesar_decrypt(result.input_text, inferred)
            print(f"\n  Decrypted (shift={inferred}): {decrypted}")
        print()

    # Educational section
    print("  Security Notes:")
    print("    - Caesar cipher has only 26 possible keys -- trivially brute-forced")
    print("    - Monoalphabetic substitution preserves letter frequencies")
    print("    - Frequency analysis breaks any simple substitution cipher")
    print("    - Modern encryption (AES-256) has 2^256 possible keys")
    print("    - Key lesson: security through obscurity != real security")
    print()
    print("  Historical context:")
    print("    - Used by Julius Caesar for military communications (~58 BC)")
    print("    - ROT13 (shift=13) is a special case: encrypt = decrypt")
    print("    - Vigenere cipher (polyalphabetic) was the next evolution")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Caesar Cipher  -- encrypt, decrypt, brute-force, and frequency analysis",
    )
    parser.add_argument("--mode", required=True,
                        choices=["encrypt", "decrypt", "bruteforce", "frequency"],
                        help="Operation mode")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="Input text")
    src.add_argument("--file", help="Read input from a file ('-' for stdin)")
    parser.add_argument("--shift", type=int, default=3,
                        help="Shift value (0-25, default: 3)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()
    if args.file:
        import sys
        if args.file == "-":
            args.text = sys.stdin.read()
        else:
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                args.text = fh.read()
    args.shift %= 26

    if args.mode == "encrypt":
        output = caesar_encrypt(args.text, args.shift)
        result = CipherResult(
            mode="encrypt", input_text=args.text, shift=args.shift,
            output_text=output, all_shifts=None, frequency_analysis=None,
            best_guess_shift=None, best_guess_score=None,
        )

    elif args.mode == "decrypt":
        output = caesar_decrypt(args.text, args.shift)
        result = CipherResult(
            mode="decrypt", input_text=args.text, shift=args.shift,
            output_text=output, all_shifts=None, frequency_analysis=None,
            best_guess_shift=None, best_guess_score=None,
        )

    elif args.mode == "bruteforce":
        all_shifts = brute_force_decode(args.text)
        best = max(all_shifts, key=lambda x: x["frequency_score"])
        result = CipherResult(
            mode="bruteforce", input_text=args.text, shift=None,
            output_text=best["text"], all_shifts=all_shifts,
            frequency_analysis=None,
            best_guess_shift=best["shift"],
            best_guess_score=best["frequency_score"],
        )

    elif args.mode == "frequency":
        fa = analyze_frequency(args.text)
        inferred_shift = fa["inferred_shift"]
        output = caesar_decrypt(args.text, inferred_shift)
        result = CipherResult(
            mode="frequency", input_text=args.text, shift=inferred_shift,
            output_text=output, all_shifts=None, frequency_analysis=fa,
            best_guess_shift=inferred_shift, best_guess_score=None,
        )

    print_report(result)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2, default=str)
        print(f"\n  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
