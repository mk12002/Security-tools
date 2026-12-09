"""
Secure Password Generator
======================================================
A comprehensive CLI tool for generating cryptographically secure passwords
with configurable character sets, lengths, and entropy scoring.

Why this tool exists (security reasoning):
  Humans are terrible at creating random passwords. We reuse, we pattern,
  we pick dictionary words. The `secrets` module uses the OS CSPRNG
  (Cryptographically Secure Pseudo-Random Number Generator), which is
  suitable for generating passwords, tokens, and keys.

Features:
  - Configurable length (8-128 characters)
  - Toggle: uppercase, lowercase, digits, symbols
  - Multiple password generation
  - Entropy score display
  - Passphrase generation mode (Diceware-style)
  - Pronounceable password mode
  - Clipboard copy (if pyperclip available)
  - Exclude ambiguous characters (0/O, 1/l/I)
  - JSON report output

Usage:
  python password_generator.py --length 16
  python password_generator.py --length 20 --no-symbols
  python password_generator.py --count 5 --length 12
  python password_generator.py --mode passphrase --words 5
  python password_generator.py --mode pronounceable --length 12
  python password_generator.py --length 16 --exclude-ambiguous

Limitations:
  - Embedded passphrase wordlist is ~720 words (~9.5 bits/word); pass
    --wordlist with the EFF large list (7,776 words) for shorter phrases.
  - Pronounceable passwords trade some entropy for memorability.
  - Clipboard copy requires pyperclip (optional).
  - Password strength depends on the character set AND true randomness.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import secrets
import string
from dataclasses import dataclass, asdict
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class GeneratedPassword:
    password: str
    length: int
    charset_size: int
    entropy_bits: float
    crack_time_online: str     # 10 guesses/sec (rate-limited login)
    crack_time_offline: str    # fast hash (MD5/NTLM) on 8x RTX 4090
    strength_label: str
    crack_time_offline_slow: str = ""   # bcrypt cost 12 on 8x RTX 4090


@dataclass
class GeneratorResult:
    mode: str
    count: int
    passwords: List[GeneratedPassword]
    settings: dict


# ---------------------------------------------------------------------------
# Wordlist for passphrase generation
# ---------------------------------------------------------------------------
# A curated subset of common English words suitable for passphrases.
# Real Diceware uses 7,776 words; we use 1,024 for standalone operation.
WORDLIST = [
    "able", "acid", "aged", "also", "area", "army", "away", "baby", "back", "ball",
    "band", "bank", "base", "bath", "bean", "bear", "beat", "been", "beer", "bell",
    "belt", "best", "bill", "bird", "bite", "blow", "blue", "boat", "body", "bomb",
    "bond", "bone", "book", "boom", "born", "boss", "both", "bowl", "bulk", "burn",
    "bush", "busy", "call", "calm", "came", "camp", "card", "care", "case", "cash",
    "cast", "cave", "chat", "chip", "city", "claim", "clap", "clay", "clip", "clock",
    "club", "clue", "coal", "coat", "code", "coin", "cold", "come", "cook", "cool",
    "cope", "copy", "core", "cost", "crew", "crop", "crow", "cube", "cult", "cure",
    "curl", "cute", "dare", "dark", "data", "date", "dawn", "dead", "deal", "dear",
    "debt", "deed", "deep", "deer", "deny", "desk", "dial", "dice", "diet", "dirt",
    "dish", "disk", "dock", "does", "dome", "done", "door", "dose", "down", "drag",
    "draw", "drew", "drop", "drum", "dual", "duck", "dull", "dump", "dust", "duty",
    "each", "earn", "ease", "east", "easy", "edge", "else", "epic", "even", "ever",
    "evil", "exam", "exec", "exit", "face", "fact", "fail", "fair", "fall", "fame",
    "farm", "fast", "fate", "fear", "feed", "feel", "feet", "fell", "felt", "file",
    "fill", "film", "find", "fine", "fire", "firm", "fish", "flag", "flat", "flew",
    "flip", "flow", "fold", "folk", "food", "fool", "foot", "ford", "form", "fort",
    "foul", "four", "free", "from", "fuel", "full", "fund", "fury", "fuse", "gain",
    "game", "gang", "gate", "gave", "gear", "gene", "gift", "girl", "give", "glad",
    "glow", "glue", "goal", "goat", "goes", "gold", "golf", "gone", "good", "grab",
    "gray", "grew", "grey", "grid", "grip", "grow", "gulf", "guru", "hack", "half",
    "hall", "halt", "hand", "hang", "hard", "harm", "hate", "have", "head", "heal",
    "heap", "hear", "heat", "held", "hell", "help", "herb", "here", "hero", "hide",
    "high", "hike", "hill", "hint", "hire", "hold", "hole", "holy", "home", "hook",
    "hope", "horn", "host", "hour", "huge", "hung", "hunt", "hurt", "icon", "idea",
    "inch", "info", "iron", "isle", "item", "jack", "jade", "jail", "jazz", "jean",
    "jest", "jobs", "join", "joke", "jump", "june", "jury", "just", "keen", "keep",
    "kept", "kick", "kill", "kind", "king", "kiss", "knee", "knew", "knit", "knob",
    "knot", "know", "lack", "laid", "lake", "lamp", "land", "lane", "last", "late",
    "lawn", "lead", "leaf", "lean", "left", "lend", "lens", "lent", "less", "lied",
    "life", "lift", "like", "limb", "lime", "limp", "line", "link", "lion", "list",
    "live", "load", "loan", "lock", "logo", "long", "look", "lord", "lose", "loss",
    "lost", "love", "luck", "lump", "lung", "lure", "lurk", "made", "mail", "main",
    "make", "male", "mall", "malt", "many", "maps", "mare", "mark", "mars", "mask",
    "mass", "mate", "maze", "meal", "mean", "meat", "meet", "melt", "memo", "menu",
    "mere", "mesh", "mess", "mice", "mild", "mile", "milk", "mill", "mind", "mine",
    "mint", "miss", "mist", "mock", "mode", "mole", "mood", "moon", "more", "moss",
    "most", "moth", "move", "much", "mule", "must", "myth", "nail", "name", "navy",
    "near", "neat", "neck", "need", "nest", "nets", "news", "next", "nice", "nine",
    "node", "none", "noon", "norm", "nose", "note", "noun", "nude", "nuts", "oath",
    "obey", "odds", "omit", "once", "only", "onto", "opal", "open", "oral", "oven",
    "over", "owed", "pace", "pack", "page", "paid", "pain", "pair", "pale", "palm",
    "pane", "park", "part", "pass", "past", "path", "peak", "pear", "peer", "pest",
    "pick", "pile", "pine", "pink", "pipe", "plan", "play", "plea", "plot", "ploy",
    "plug", "plus", "poem", "poet", "pole", "poll", "polo", "pond", "pool", "poor",
    "pope", "pork", "port", "pose", "post", "pour", "pray", "prey", "prop", "pull",
    "pump", "pure", "push", "quit", "quiz", "race", "rack", "rage", "raid", "rail",
    "rain", "rang", "rank", "rare", "rate", "rays", "read", "real", "rear", "reed",
    "reef", "rely", "rent", "rest", "rice", "rich", "ride", "ring", "rise", "risk",
    "road", "roam", "rock", "rode", "role", "roll", "roof", "room", "root", "rope",
    "rose", "ruin", "rule", "rush", "rust", "sack", "safe", "sage", "said", "sail",
    "sake", "sale", "salt", "same", "sand", "sang", "save", "seal", "seam", "seat",
    "seed", "seek", "seem", "seen", "self", "sell", "send", "sent", "sept", "shed",
    "shin", "ship", "shop", "shot", "show", "shut", "sick", "side", "sigh", "sign",
    "silk", "sing", "sink", "site", "size", "skip", "slam", "slap", "slew", "slid",
    "slim", "slip", "slot", "slow", "snap", "snow", "soap", "soar", "sock", "soft",
    "soil", "sold", "sole", "some", "song", "soon", "sort", "soul", "soup", "sour",
    "span", "spin", "spot", "star", "stay", "stem", "step", "stew", "stir", "stop",
    "stud", "such", "suit", "sure", "surf", "swap", "swim", "sync", "tabs", "tack",
    "tail", "take", "tale", "talk", "tall", "tank", "tape", "task", "taxi", "team",
    "tear", "tell", "tend", "tent", "term", "test", "text", "than", "that", "them",
    "then", "they", "thin", "thus", "tick", "tide", "tidy", "tied", "tier", "tile",
    "till", "time", "tiny", "tire", "toad", "toes", "told", "toll", "tone", "took",
    "tool", "tops", "tore", "torn", "tour", "town", "trap", "tray", "tree", "trim",
    "trio", "trip", "true", "tube", "tuck", "tuna", "tune", "turn", "twin", "type",
    "ugly", "undo", "unit", "unto", "upon", "urge", "used", "user", "vain", "vale",
    "vary", "vast", "veil", "vein", "vent", "verb", "very", "vest", "view", "vine",
    "visa", "void", "volt", "vote", "wade", "wage", "wait", "wake", "walk", "wall",
    "want", "ward", "warm", "warn", "warp", "wash", "wave", "weak", "wear", "weed",
    "week", "weld", "well", "went", "were", "west", "what", "when", "whom", "wide",
    "wife", "wild", "will", "wind", "wine", "wing", "wire", "wise", "wish", "with",
    "woke", "wolf", "wood", "wool", "word", "wore", "work", "worm", "worn", "wrap",
    "yard", "yeah", "year", "yell", "yoga", "zero", "zinc", "zone", "zoom",
]


# ---------------------------------------------------------------------------
# Consonant-Vowel syllable generator for pronounceable passwords
# ---------------------------------------------------------------------------
CONSONANTS = "bcdfghjklmnprstvwxyz"
VOWELS = "aeiou"
SYLLABLE_PATTERNS = [
    ("cv", lambda: secrets.choice(CONSONANTS) + secrets.choice(VOWELS)),
    ("cvc", lambda: secrets.choice(CONSONANTS) + secrets.choice(VOWELS) + secrets.choice(CONSONANTS)),
    ("cvcc", lambda: secrets.choice(CONSONANTS) + secrets.choice(VOWELS) + secrets.choice(CONSONANTS) + secrets.choice(CONSONANTS)),
]


# ---------------------------------------------------------------------------
# Character pools
# ---------------------------------------------------------------------------
SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"   # 26 symbols (old code claimed 27)
AMBIGUOUS = set("0OoIl1|`'\"")


def build_pools(use_upper: bool = True, use_lower: bool = True, use_digits: bool = True,
                use_symbols: bool = True, exclude_ambiguous: bool = False) -> List[str]:
    """Return the per-class pools actually used for generation.

    Why one function: entropy must be computed from *the same* pools the
    generator draws from; the old code removed ambiguous characters when
    generating but still credited the full 89-character set.
    """
    pools = []
    for enabled, pool in ((use_lower, string.ascii_lowercase), (use_upper, string.ascii_uppercase),
                          (use_digits, string.digits), (use_symbols, SYMBOLS)):
        if enabled:
            if exclude_ambiguous:
                pool = "".join(c for c in pool if c not in AMBIGUOUS)
            pools.append(pool)
    if not pools:
        pools = [string.ascii_letters + string.digits]
    return pools


# ---------------------------------------------------------------------------
# Password generation
# ---------------------------------------------------------------------------

def generate_random_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """
    Generate a cryptographically secure random password.
    Uses Python's `secrets` module which draws from the OS CSPRNG.
    One character from each enabled class is guaranteed (sites still demand
    it), then the result is shuffled with a CSPRNG Fisher-Yates.
    """
    pools = build_pools(use_upper, use_lower, use_digits, use_symbols, exclude_ambiguous)
    if length < len(pools):
        raise ValueError(f"length {length} is shorter than the {len(pools)} required "
                         f"character classes")
    charset = "".join(pools)
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice(charset) for _ in range(length - len(chars))]
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def random_password_entropy(length: int, pools: List[str]) -> float:
    """Entropy of the random mode in bits.

    Uses length * log2(|charset|) minus the (small) loss from forcing one
    character per class, computed exactly by inclusion-exclusion over the
    classes: log2(#strings containing every class).
    """
    charset = sum(len(p) for p in pools)
    total = 0
    k = len(pools)
    for mask in range(1 << k):
        missing = sum(len(pools[i]) for i in range(k) if mask >> i & 1)
        sign = -1 if bin(mask).count("1") % 2 else 1
        total += sign * (charset - missing) ** length
    return math.log2(total) if total > 0 else 0.0


def load_wordlist(path: Optional[str]) -> List[str]:
    """Load a wordlist (plain or Diceware/EFF '11111<TAB>word' format).

    Why: the embedded list has ~720 words (~9.5 bits/word). The EFF large
    wordlist (7,776 words, 12.9 bits/word) gives the same strength with
    fewer, more memorable words.
    """
    if not path:
        return sorted(set(WORDLIST))
    words = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if not parts:
                continue
            w = parts[-1] if len(parts) > 1 and parts[0].isdigit() else parts[0]
            words.append(w.strip())
    words = sorted(set(w for w in words if w))
    if len(words) < 1000:
        print(f"  [!] Wordlist has only {len(words)} unique words")
    return words


def generate_passphrase(word_count: int = 5, separator: str = "-",
                        words: Optional[List[str]] = None) -> str:
    """
    Generate a Diceware-style passphrase.
    Why passphrases: Easier to remember, high entropy per word.
    Entropy = word_count * log2(len(wordlist)); capitalisation is fixed and
    adds nothing, so it is not credited.
    """
    words = words or sorted(set(WORDLIST))
    picked = [secrets.choice(words).capitalize() for _ in range(word_count)]
    return separator.join(picked)


def generate_pronounceable(length: int = 12) -> Tuple[str, float]:
    """
    Generate a pronounceable password as alternating consonant/vowel
    letters followed by one digit and one symbol.

    Returns (password, exact_entropy_bits). Why a fixed pattern: with
    variable-length syllables the true output space is hard to count, and
    the old code credited log2(20*5)=6.6 bits per character, overstating
    strength by roughly 2x. Each consonant is log2(20)=4.3 bits, each vowel
    log2(5)=2.3 bits.
    """
    if length < 6:
        raise ValueError("pronounceable passwords need length >= 6")
    letters = length - 2
    out, bits = [], 0.0
    for i in range(letters):
        pool = CONSONANTS if i % 2 == 0 else VOWELS
        out.append(secrets.choice(pool))
        bits += math.log2(len(pool))
    out.append(str(secrets.randbelow(10)))
    out.append(secrets.choice("!@#$%^&*"))
    bits += math.log2(10) + math.log2(8)
    return "".join(out), bits


# ---------------------------------------------------------------------------
# Entropy calculation
# ---------------------------------------------------------------------------

def calculate_entropy(password: str, charset_size: int) -> float:
    """Calculate password entropy in bits (uniform random over charset)."""
    if charset_size <= 1 or len(password) == 0:
        return 0.0
    return len(password) * math.log2(charset_size)


# Attacker guess rates. Why these numbers: hashcat benchmarks on one
# RTX 4090 are roughly 164 GH/s for MD5 and ~1.4 kH/s for bcrypt cost 12
# (cost 5 is ~184 kH/s; each +1 halves it). We model a modest 8-GPU rig.
GUESS_RATES = {
    "online": 10,                         # throttled login endpoint
    "offline_fast": 8 * 164e9,            # unsalted MD5/NTLM-class hash
    "offline_slow": 8 * 1.4e3,            # bcrypt cost 12 / scrypt-class
}


def crack_time_human(entropy_bits: float, guesses_per_sec: float) -> str:
    """Convert entropy to human-readable crack time (average case)."""
    if entropy_bits <= 0:
        return "instant"
    seconds = (2 ** (entropy_bits - 1)) / guesses_per_sec

    if seconds < 1:
        return "instant"
    elif seconds < 60:
        return f"~{seconds:.0f} seconds"
    elif seconds < 3600:
        return f"~{seconds / 60:.0f} minutes"
    elif seconds < 86400:
        return f"~{seconds / 3600:.1f} hours"
    elif seconds < 86400 * 365:
        return f"~{seconds / 86400:.0f} days"
    elif seconds < 86400 * 365 * 1e6:
        return f"~{seconds / (86400 * 365):.0f} years"
    else:
        return f"~{seconds / (86400 * 365):.1e} years"


def strength_label(entropy: float) -> str:
    if entropy >= 80:
        return "VERY STRONG"
    elif entropy >= 60:
        return "STRONG"
    elif entropy >= 40:
        return "MODERATE"
    elif entropy >= 28:
        return "WEAK"
    else:
        return "VERY WEAK"


def get_charset_size(
    use_upper: bool, use_lower: bool, use_digits: bool, use_symbols: bool,
    exclude_ambiguous: bool = False,
) -> int:
    return sum(len(p) for p in build_pools(use_upper, use_lower, use_digits,
                                           use_symbols, exclude_ambiguous))


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: GeneratorResult) -> None:
    print("=== Secure Password Generator ===\n")
    print(f"  Mode     : {result.mode.upper()}")
    print(f"  Count    : {result.count}")
    print(f"  Settings : {json.dumps(result.settings, indent=None)}")
    print()

    for i, pw in enumerate(result.passwords, 1):
        if result.count > 1:
            print(f"  [{i}] {pw.password}")
        else:
            print(f"  Password : {pw.password}")

        print(f"      Length          : {pw.length}")
        print(f"      Charset Size    : {pw.charset_size}")
        print(f"      Entropy         : {pw.entropy_bits:.1f} bits")
        print(f"      Strength        : {pw.strength_label}")
        print(f"      Online crack    : {pw.crack_time_online} (10/sec, throttled login)")
        print(f"      Offline, MD5    : {pw.crack_time_offline} (8x RTX 4090, ~1.3e12/sec)")
        print(f"      Offline, bcrypt : {pw.crack_time_offline_slow} (cost 12, ~1.1e4/sec)")
        print()

    # Visual entropy bar
    if result.passwords:
        entropy = result.passwords[0].entropy_bits
        bar_len = min(50, int(entropy / 2))
        if entropy >= 80:
            bar_char = "#"
        elif entropy >= 60:
            bar_char = "#"
        elif entropy >= 40:
            bar_char = "="
        else:
            bar_char = "-"
        print(f"  Entropy: [{bar_char * bar_len}{'.' * (50 - bar_len)}] {entropy:.0f} bits")
        print()

    print("  Security Notes:")
    print("    - Uses Python's `secrets` module (OS-level CSPRNG)")
    print("    - Each character class guaranteed present (prevents weak passwords)")
    print("    - Entropy is computed from the exact pools used (incl. ambiguity filter)")
    print("    - NIST SP 800-63B-4: length beats composition; 15+ chars for single-factor")
    print("    - Passphrases: use --wordlist with the EFF large list (12.9 bits/word)")
    print("    - Never reuse passwords across sites")
    print("    - Store in a password manager, not in your head")


# ---------------------------------------------------------------------------
# Clipboard copy
# ---------------------------------------------------------------------------

def copy_to_clipboard(text: str) -> bool:
    """Try to copy to clipboard using pyperclip or fallback methods."""
    try:
        import pyperclip  # type: ignore
        pyperclip.copy(text)
        return True
    except ImportError:
        pass

    # Windows fallback
    try:
        import subprocess
        process = subprocess.Popen(['clip'], stdin=subprocess.PIPE)
        process.communicate(text.encode('utf-8'))
        return process.returncode == 0
    except (FileNotFoundError, OSError):
        pass

    return False


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate secure random passwords and passphrases",
    )
    parser.add_argument("--mode", default="random",
                        choices=["random", "passphrase", "pronounceable"],
                        help="Generation mode (default: random)")
    parser.add_argument("--length", type=int, default=16,
                        help="Password length (default: 16)")
    parser.add_argument("--count", type=int, default=1,
                        help="Number of passwords to generate (default: 1)")
    parser.add_argument("--words", type=int, default=None,
                        help="Number of words in passphrase (default: enough for ~77 bits)")
    parser.add_argument("--wordlist",
                        help="Wordlist file (plain or EFF/Diceware '11111 word' format)")
    parser.add_argument("--separator", default="-",
                        help="Passphrase word separator (default: -)")
    parser.add_argument("--no-upper", action="store_true",
                        help="Exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true",
                        help="Exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true",
                        help="Exclude digits")
    parser.add_argument("--no-symbols", action="store_true",
                        help="Exclude symbols")
    parser.add_argument("--exclude-ambiguous", action="store_true",
                        help="Exclude ambiguous chars (0/O/o, 1/l/I/|, quotes, backtick)")
    parser.add_argument("--copy", action="store_true",
                        help="Copy first password to clipboard")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    use_upper = not args.no_upper
    use_lower = not args.no_lower
    use_digits = not args.no_digits
    use_symbols = not args.no_symbols

    passwords: List[GeneratedPassword] = []
    pools = build_pools(use_upper, use_lower, use_digits, use_symbols, args.exclude_ambiguous)
    words = load_wordlist(args.wordlist) if args.mode == "passphrase" else []
    if args.mode == "passphrase" and args.words is None:
        # Why auto: pick enough words for >= 77 bits regardless of list size
        # (roughly the strength of a 12-char fully random password).
        args.words = max(4, math.ceil(77 / math.log2(len(words))))
    if args.mode == "random":
        if args.length < len(pools):
            parser.error(f"--length must be >= {len(pools)} for the enabled classes")
        if args.length < 15:
            print("  [!] NIST SP 800-63B-4 requires >= 15 characters for passwords used "
                  "as a single factor (8 only alongside MFA).\n")
    if args.length > 1024 or args.count > 10000:
        parser.error("refusing absurd --length/--count")

    for _ in range(args.count):
        if args.mode == "passphrase":
            pw_str = generate_passphrase(args.words, args.separator, words)
            cs = len(words)
            entropy = args.words * math.log2(cs)
        elif args.mode == "pronounceable":
            try:
                pw_str, entropy = generate_pronounceable(args.length)
            except ValueError as exc:
                parser.error(str(exc))
            cs = len(CONSONANTS) + len(VOWELS) + 10 + 8
        else:
            pw_str = generate_random_password(
                args.length, use_upper, use_lower, use_digits, use_symbols,
                args.exclude_ambiguous,
            )
            cs = sum(len(p) for p in pools)
            entropy = random_password_entropy(args.length, pools)

        pw = GeneratedPassword(
            password=pw_str,
            length=len(pw_str),
            charset_size=cs,
            entropy_bits=round(entropy, 1),
            crack_time_online=crack_time_human(entropy, GUESS_RATES["online"]),
            crack_time_offline=crack_time_human(entropy, GUESS_RATES["offline_fast"]),
            strength_label=strength_label(entropy),
            crack_time_offline_slow=crack_time_human(entropy, GUESS_RATES["offline_slow"]),
        )
        passwords.append(pw)

    settings = {
        "mode": args.mode,
        "length": args.length if args.mode != "passphrase" else None,
        "words": args.words if args.mode == "passphrase" else None,
        "upper": use_upper, "lower": use_lower,
        "digits": use_digits, "symbols": use_symbols,
        "exclude_ambiguous": args.exclude_ambiguous,
    }

    result = GeneratorResult(
        mode=args.mode, count=args.count,
        passwords=passwords, settings=settings,
    )

    print_report(result)

    if args.copy and passwords:
        if copy_to_clipboard(passwords[0].password):
            print("  OK First password copied to clipboard!")
        else:
            print("  [!] Clipboard copy failed (install pyperclip for cross-platform support)")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2)
        print(f"\n  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
