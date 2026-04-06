"""
=============================================================================
 NetSentinel - Password Tools Module
=============================================================================
 This module provides educational tools for understanding password security,
 hash identification, and cryptographic concepts.

 WHAT YOU'LL LEARN:
 - How hashing works (one-way functions)
 - Why MD5 and SHA1 are no longer considered secure for passwords
 - What salting does and why it's critical
 - How bcrypt/scrypt/argon2 protect passwords
 - How password cracking works (without actually cracking)
 - What makes a password strong (entropy, length, complexity)
 - How password managers work

 TOOLS THIS RELATES TO:
 - Hashcat (GPU-accelerated hash cracking)
 - John the Ripper (CPU-based hash cracking)
 - CrackStation (rainbow table lookup)
 - Have I Been Pwned (breach database)

 🔐 This module is EDUCATIONAL ONLY. It teaches concepts but does not
    perform actual password cracking operations.
=============================================================================
"""

import hashlib
import math
import string
import re
import secrets
import time
from typing import Optional

# ─────────────────────────────────────────────────────────────────────
# MODULE INFO
# ─────────────────────────────────────────────────────────────────────
MODULE_INFO = {
    "name": "Password Tools",
    "description": "Understand hashing, password strength, and cryptographic concepts",
    "tools_used": ["hashlib (Python standard library)"],
    "concepts_covered": [
        "Hash functions and how they work",
        "Password storage best practices",
        "Salting and why it matters",
        "Password entropy and crack time estimation",
        "Common password attacks (dictionary, brute-force, rainbow tables)",
        "Modern password hashing (bcrypt, scrypt, argon2)",
    ],
}


# ─────────────────────────────────────────────────────────────────────
# HASH IDENTIFICATION SIGNATURES
# Each hash type has a specific length and character set
# ─────────────────────────────────────────────────────────────────────
HASH_SIGNATURES = [
    {
        "name": "MD5",
        "length": 32,
        "pattern": r"^[a-fA-F0-9]{32}$",
        "description": (
            "MD5 (Message Digest 5) — 128-bit hash. Created in 1991 by Ron Rivest. "
            "BROKEN for security: collision attacks found in 2004. Two different inputs "
            "can produce the same hash. Never use for passwords."
        ),
        "crack_tool": "hashcat -m 0 / john --format=raw-md5",
        "security": "Broken",
        "example": "5d41402abc4b2a76b9719d911017c592",
    },
    {
        "name": "SHA-1",
        "length": 40,
        "pattern": r"^[a-fA-F0-9]{40}$",
        "description": (
            "SHA-1 (Secure Hash Algorithm 1) — 160-bit hash. Created by NSA. "
            "Collision found by Google in 2017 (SHAttered attack). "
            "Deprecated for certificates. Not safe for passwords."
        ),
        "crack_tool": "hashcat -m 100 / john --format=raw-sha1",
        "security": "Weak",
        "example": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
    },
    {
        "name": "SHA-256",
        "length": 64,
        "pattern": r"^[a-fA-F0-9]{64}$",
        "description": (
            "SHA-256 (part of SHA-2 family) — 256-bit hash. Currently secure "
            "for integrity checks. Used in Bitcoin, TLS certificates. "
            "Fast to compute = still not ideal for passwords (use bcrypt instead)."
        ),
        "crack_tool": "hashcat -m 1400 / john --format=raw-sha256",
        "security": "Secure (but too fast for passwords)",
        "example": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    },
    {
        "name": "SHA-512",
        "length": 128,
        "pattern": r"^[a-fA-F0-9]{128}$",
        "description": (
            "SHA-512 (part of SHA-2 family) — 512-bit hash. Larger output, "
            "slightly slower than SHA-256 but still fast. Used in Linux shadow files. "
            "Secure for integrity, but use bcrypt/argon2 for passwords."
        ),
        "crack_tool": "hashcat -m 1700 / john --format=raw-sha512",
        "security": "Secure (but too fast for passwords)",
        "example": "3615f80c9d293ed7...(128 hex chars)",
    },
    {
        "name": "bcrypt",
        "length": 60,
        "pattern": r"^\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}$",
        "description": (
            "bcrypt — Blowfish-based adaptive hash. The GOLD STANDARD for password "
            "hashing. Has a cost factor that makes it intentionally SLOW. "
            "Includes salt automatically. Used by many web frameworks."
        ),
        "crack_tool": "hashcat -m 3200 (very slow!)",
        "security": "Strong ✅",
        "example": "$2b$12$LJ3m4ys3Rl6bN8ekH5WYDe...",
    },
    {
        "name": "scrypt",
        "length": None,  # Variable
        "pattern": r"^\$scrypt\$",
        "description": (
            "scrypt — Memory-hard hash function. Requires a LOT of RAM to compute, "
            "making GPU cracking very expensive. Used by some cryptocurrencies "
            "and modern password storage systems."
        ),
        "crack_tool": "hashcat -m 8900 (extremely resource-intensive)",
        "security": "Strong ✅",
        "example": "$scrypt$ln=17,r=8,p=1$...",
    },
    {
        "name": "Argon2",
        "length": None,  # Variable
        "pattern": r"^\$argon2(id?|d)\$",
        "description": (
            "Argon2 — Winner of the Password Hashing Competition (2015). "
            "The BEST choice for new projects. Configurable memory, time, and "
            "parallelism costs. Three variants: Argon2d, Argon2i, Argon2id (recommended)."
        ),
        "crack_tool": "Extremely hard to crack with proper settings",
        "security": "Best ✅✅",
        "example": "$argon2id$v=19$m=65536,t=3,p=4$...",
    },
    {
        "name": "NTLM",
        "length": 32,
        "pattern": r"^[a-fA-F0-9]{32}$",
        "description": (
            "NTLM (NT LAN Manager) — Used by Windows for password storage. "
            "It's just MD4 of the UTF-16LE password — no salt! "
            "Very fast to crack. Common in Active Directory attacks."
        ),
        "crack_tool": "hashcat -m 1000 / john --format=nt",
        "security": "Weak (same as MD5 in practice)",
        "example": "a4f49c406510bdcab6824ee7c30fd852",
    },
    {
        "name": "MySQL 4.x",
        "length": 16,
        "pattern": r"^[a-fA-F0-9]{16}$",
        "description": (
            "MySQL 4.x password hash — Very old and weak. "
            "Only 16 hex characters. Easily reversed."
        ),
        "crack_tool": "hashcat -m 200",
        "security": "Broken",
        "example": "606717496665bcba",
    },
    {
        "name": "MySQL 5.x+",
        "length": 40,
        "pattern": r"^\*[a-fA-F0-9]{40}$",
        "description": (
            "MySQL 5.x+ password hash — SHA1(SHA1(password)). "
            "Starts with '*'. Better than 4.x but still weak."
        ),
        "crack_tool": "hashcat -m 300",
        "security": "Weak",
        "example": "*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9",
    },
    {
        "name": "SHA-256 Crypt (Linux)",
        "length": None,
        "pattern": r"^\$5\$",
        "description": (
            "SHA-256 based Linux crypt() — Used in /etc/shadow. "
            "Format: $5$salt$hash. Includes rounds parameter for stretching."
        ),
        "crack_tool": "hashcat -m 7400",
        "security": "Moderate",
        "example": "$5$rounds=5000$salt$hash...",
    },
    {
        "name": "SHA-512 Crypt (Linux)",
        "length": None,
        "pattern": r"^\$6\$",
        "description": (
            "SHA-512 based Linux crypt() — Common in modern Linux /etc/shadow. "
            "Format: $6$salt$hash. Default on many distributions."
        ),
        "crack_tool": "hashcat -m 1800",
        "security": "Moderate-Good",
        "example": "$6$rounds=5000$salt$hash...",
    },
]


def identify_hash(hash_str: str) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ HASH TYPE IDENTIFICATION                                        │
    │                                                                 │
    │ Different hash algorithms produce different output formats.     │
    │ By looking at the LENGTH and CHARACTERS of a hash, we can      │
    │ usually identify what algorithm created it.                    │
    │                                                                 │
    │ WHY THIS MATTERS:                                               │
    │ To crack a hash (or defend against cracking), you need to      │
    │ know what algorithm was used. Each algorithm has different:     │
    │ • Cracking speed (MD5 is fast, bcrypt is slow)                 │
    │ • Vulnerabilities (MD5/SHA1 have collisions)                   │
    │ • Tools and modes (hashcat uses different -m numbers)          │
    │                                                                 │
    │ REAL TOOLS: hashid, hash-identifier, haiti                     │
    └─────────────────────────────────────────────────────────────────┘
    """
    hash_str = hash_str.strip()
    matches = []

    for sig in HASH_SIGNATURES:
        if re.match(sig["pattern"], hash_str):
            matches.append({
                "type": sig["name"],
                "confidence": _calculate_confidence(hash_str, sig),
                "description": sig["description"],
                "crack_tool": sig["crack_tool"],
                "security_level": sig["security"],
                "example": sig["example"],
            })

    if not matches:
        # Try to give helpful info even if we can't identify it
        matches.append({
            "type": "Unknown",
            "confidence": 0,
            "description": (
                f"Could not identify hash type. "
                f"Length: {len(hash_str)} characters. "
                f"Character set: {'hex' if all(c in '0123456789abcdefABCDEF' for c in hash_str) else 'mixed'}"
            ),
            "crack_tool": "Try hashid or hash-identifier for more options",
            "security_level": "Unknown",
        })

    # Sort by confidence
    matches.sort(key=lambda x: x["confidence"], reverse=True)
    return matches


def _calculate_confidence(hash_str: str, signature: dict) -> int:
    """Calculate confidence percentage for a hash identification."""
    score = 50  # Base score for pattern match

    # Exact length match increases confidence
    if signature.get("length") and len(hash_str) == signature["length"]:
        score += 30

    # Special prefixes are very reliable indicators
    if hash_str.startswith(("$2", "$5$", "$6$", "$argon2", "$scrypt", "*")):
        score += 40

    return min(100, score)


def check_password_strength(password: str) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ PASSWORD STRENGTH ANALYSIS                                      │
    │                                                                 │
    │ Password strength depends on ENTROPY — the number of possible  │
    │ combinations an attacker must try. Measured in bits.           │
    │                                                                 │
    │ ENTROPY FORMULA:                                                │
    │   entropy = length × log₂(character_pool_size)                 │
    │                                                                 │
    │ EXAMPLES:                                                       │
    │   "password"  = 8 × log₂(26) = ~37 bits (terrible)           │
    │   "P@ssw0rd!" = 9 × log₂(95) = ~59 bits (mediocre)          │
    │   "correct horse battery staple" = ~44 bits (XKCD method)     │
    │                                                                 │
    │ WHAT MATTERS MOST:                                              │
    │   1. LENGTH (most important!)                                   │
    │   2. Randomness (unpredictability)                             │
    │   3. Character variety (slightly helps)                        │
    │   4. NOT being in a dictionary/breach database                 │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "password_length": len(password),
        "character_analysis": {},
        "entropy_bits": 0,
        "strength_score": 0,  # 0-100
        "strength_label": "",
        "estimated_crack_times": {},
        "issues": [],
        "suggestions": [],
        "meets_requirements": {},
    }

    # ── Character Analysis ──
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^a-zA-Z0-9]", password))
    has_space = " " in password

    result["character_analysis"] = {
        "lowercase": {"present": has_lower, "count": sum(1 for c in password if c.islower())},
        "uppercase": {"present": has_upper, "count": sum(1 for c in password if c.isupper())},
        "digits": {"present": has_digit, "count": sum(1 for c in password if c.isdigit())},
        "special": {"present": has_special, "count": sum(1 for c in password if not c.isalnum())},
        "spaces": {"present": has_space, "count": password.count(" ")},
    }

    # ── Calculate Entropy ──
    # Character pool size = total possible characters based on types used
    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_special:
        pool_size += 33  # Common special characters
    if has_space:
        pool_size += 1

    pool_size = max(pool_size, 1)  # Prevent log(0)

    # Entropy = length × log2(pool_size)
    entropy = len(password) * math.log2(pool_size)
    result["entropy_bits"] = round(entropy, 1)

    # ── Estimate Crack Times ──
    # Based on different attack speeds
    total_combinations = pool_size ** len(password)

    crack_speeds = {
        "Online attack (10/sec)": 10,
        "Throttled online (100/sec)": 100,
        "Fast hash - MD5 (10B/sec)": 10_000_000_000,
        "Slow hash - bcrypt (10K/sec)": 10_000,
        "GPU cluster (100B/sec)": 100_000_000_000,
    }

    for attack_name, speed in crack_speeds.items():
        seconds = total_combinations / (2 * speed)  # Average = half keyspace
        result["estimated_crack_times"][attack_name] = _format_time(seconds)

    # ── Scoring ──
    score = 0

    # Length scoring (most important)
    if len(password) >= 16:
        score += 40
    elif len(password) >= 12:
        score += 30
    elif len(password) >= 8:
        score += 15
    elif len(password) >= 6:
        score += 5

    # Variety scoring
    variety_count = sum([has_lower, has_upper, has_digit, has_special])
    score += variety_count * 10

    # Entropy bonus
    if entropy >= 80:
        score += 20
    elif entropy >= 60:
        score += 15
    elif entropy >= 40:
        score += 10
    elif entropy >= 28:
        score += 5

    # ── Penalties ──
    # Common passwords check
    common_passwords = [
        "password", "123456", "12345678", "qwerty", "abc123",
        "monkey", "master", "dragon", "111111", "baseball",
        "iloveyou", "trustno1", "sunshine", "princess", "football",
        "shadow", "superman", "michael", "password1", "letmein",
        "admin", "welcome", "hello", "charlie", "donald",
    ]

    if password.lower() in common_passwords:
        score = max(0, score - 80)
        result["issues"].append({
            "severity": "critical",
            "issue": "This is one of the most common passwords in the world!",
            "detail": "It would be cracked INSTANTLY in any dictionary attack.",
        })

    # Repeated characters
    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 10)
        result["issues"].append({
            "severity": "medium",
            "issue": "Contains repeated characters (e.g., 'aaa')",
            "detail": "Repeated chars reduce effective entropy.",
        })

    # Sequential patterns
    sequences = ["123", "234", "345", "456", "567", "678", "789",
                  "abc", "bcd", "cde", "def", "xyz", "qwerty"]
    for seq in sequences:
        if seq in password.lower():
            score = max(0, score - 10)
            result["issues"].append({
                "severity": "medium",
                "issue": f"Contains sequential pattern: '{seq}'",
                "detail": "Sequential patterns are checked early in password attacks.",
            })
            break

    # Keyboard patterns
    keyboard_patterns = ["qwerty", "asdf", "zxcv", "1234", "qazwsx"]
    for pattern in keyboard_patterns:
        if pattern in password.lower():
            score = max(0, score - 15)
            result["issues"].append({
                "severity": "medium",
                "issue": "Contains keyboard pattern",
                "detail": "Keyboard walks are one of the first things attackers try.",
            })
            break

    # Too short
    if len(password) < 8:
        score = max(0, score - 20)
        result["issues"].append({
            "severity": "high",
            "issue": "Password is too short",
            "detail": f"At {len(password)} characters, brute-force is feasible. Use 12+ characters.",
        })

    # All same case
    if password.isalpha() and (password.islower() or password.isupper()):
        score = max(0, score - 10)
        result["issues"].append({
            "severity": "low",
            "issue": "All same case — mix upper and lowercase",
            "detail": "This limits the character pool, reducing entropy.",
        })

    result["strength_score"] = min(100, max(0, score))

    # Label
    if score >= 80:
        result["strength_label"] = "Very Strong 💪"
    elif score >= 60:
        result["strength_label"] = "Strong"
    elif score >= 40:
        result["strength_label"] = "Moderate"
    elif score >= 20:
        result["strength_label"] = "Weak ⚠️"
    else:
        result["strength_label"] = "Very Weak ❌"

    # ── Suggestions ──
    if len(password) < 12:
        result["suggestions"].append("Make it longer! Length is the #1 factor. Aim for 12-16+ characters.")
    if not has_upper:
        result["suggestions"].append("Add uppercase letters to increase the character pool.")
    if not has_digit:
        result["suggestions"].append("Add numbers to increase variety.")
    if not has_special:
        result["suggestions"].append("Add special characters (!@#$%^&*) for more entropy.")
    if not has_space:
        result["suggestions"].append("Consider a passphrase: 'correct horse battery staple' is easy to remember and strong!")

    result["suggestions"].append("Best approach: Use a password manager to generate random 20+ character passwords.")

    # ── Common Requirements Check ──
    result["meets_requirements"] = {
        "Minimum 8 characters": len(password) >= 8,
        "Contains uppercase": has_upper,
        "Contains lowercase": has_lower,
        "Contains number": has_digit,
        "Contains special character": has_special,
        "Minimum 12 characters (recommended)": len(password) >= 12,
        "Not a common password": password.lower() not in common_passwords,
    }

    return result


def _format_time(seconds: float) -> str:
    """Convert seconds to human-readable time."""
    if seconds < 0.001:
        return "Instant ⚡"
    if seconds < 1:
        return f"{seconds*1000:.0f} milliseconds"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds/60:.0f} minutes"
    if seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    if seconds < 31536000:
        return f"{seconds/86400:.0f} days"
    if seconds < 31536000 * 100:
        return f"{seconds/31536000:.1f} years"
    if seconds < 31536000 * 1000000:
        return f"{seconds/31536000:,.0f} years"
    if seconds < 31536000 * 1e9:
        return f"{seconds/31536000/1e6:,.0f} million years"
    if seconds < 31536000 * 1e12:
        return f"{seconds/31536000/1e9:,.0f} billion years"
    return "Longer than the age of the universe 🌌"


def generate_wordlist(params: dict) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ WORDLIST GENERATION (Educational)                               │
    │                                                                 │
    │ In password attacks, a WORDLIST is a list of candidate          │
    │ passwords to try. Types of wordlists:                          │
    │                                                                 │
    │ 1. DICTIONARY: Common words from a language                    │
    │ 2. BREACH LISTS: Passwords from real data breaches             │
    │    (RockYou.txt — 14M passwords from 2009 breach)             │
    │ 3. TARGETED: Custom words based on target info                 │
    │    (name, birthday, pets, company name, etc.)                  │
    │ 4. RULE-BASED: Base words + transformations                    │
    │    (password → P@ssw0rd, Password1!, p4$$w0rd)                │
    │                                                                 │
    │ REAL TOOLS: CeWL (scrape website for words),                   │
    │ Crunch (pattern-based), CUPP (targeted profile-based)          │
    │                                                                 │
    │ This generates a SMALL sample for educational demonstration.   │
    └─────────────────────────────────────────────────────────────────┘
    """
    words = []
    keywords = params.get("keywords", [])
    max_words = min(params.get("max_words", 100), 500)  # Cap at 500

    # Common substitutions (leet speak)
    leet_map = {
        "a": ["@", "4"],
        "e": ["3"],
        "i": ["1", "!"],
        "o": ["0"],
        "s": ["$", "5"],
        "t": ["7"],
        "l": ["1"],
    }

    # Common suffixes people add
    suffixes = ["", "1", "12", "123", "1234", "!", "!!", "?", "01", "2024", "2025", "2026"]

    # Common capitalizations
    def capitalize_variants(word):
        variants = [word.lower(), word.upper(), word.capitalize()]
        # Capitalize first and last
        if len(word) > 1:
            variants.append(word[0].upper() + word[1:].lower())
        return list(set(variants))

    for keyword in keywords:
        if len(words) >= max_words:
            break

        # Add base variants
        for variant in capitalize_variants(keyword):
            for suffix in suffixes:
                candidate = variant + suffix
                if candidate not in words:
                    words.append(candidate)
                if len(words) >= max_words:
                    break

        # Add leet speak variants
        leet_word = keyword.lower()
        for char, replacements in leet_map.items():
            for rep in replacements:
                leet_variant = leet_word.replace(char, rep)
                if leet_variant != leet_word and leet_variant not in words:
                    words.append(leet_variant)
                    # Also add with suffixes
                    for suffix in suffixes[:4]:
                        candidate = leet_variant + suffix
                        if candidate not in words:
                            words.append(candidate)

        # Combine keywords
        for other_keyword in keywords:
            if other_keyword != keyword:
                combinations = [
                    keyword + other_keyword,
                    keyword.capitalize() + other_keyword.capitalize(),
                    keyword + "_" + other_keyword,
                ]
                for combo in combinations:
                    if combo not in words and len(words) < max_words:
                        words.append(combo)

    return words[:max_words]


def explain_hash_algorithm(algorithm: str) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ HASH ALGORITHM DEEP DIVE                                        │
    │                                                                 │
    │ A hash function takes ANY input and produces a fixed-size      │
    │ output. Key properties:                                         │
    │                                                                 │
    │ 1. DETERMINISTIC: Same input → always same output              │
    │ 2. ONE-WAY: Cannot reverse the hash to get input               │
    │ 3. AVALANCHE: Tiny input change → completely different hash    │
    │ 4. FIXED SIZE: Output is always the same length                │
    │ 5. COLLISION RESISTANT: Hard to find two inputs with same hash │
    │                                                                 │
    │ ANALOGY: A hash is like a fingerprint for data. Just as you    │
    │ can't reconstruct a person from their fingerprint, you can't   │
    │ reconstruct data from its hash.                                │
    └─────────────────────────────────────────────────────────────────┘
    """
    algorithms = {
        "md5": {
            "name": "MD5 (Message Digest 5)",
            "created": "1991 by Ron Rivest",
            "output_size": "128 bits (32 hex characters)",
            "block_size": "512 bits",
            "how_it_works": (
                "1. Pad the message to a multiple of 512 bits\n"
                "2. Initialize 4 state variables (A, B, C, D) = 32 bits each\n"
                "3. Process each 512-bit block through 4 rounds of 16 operations\n"
                "4. Each round uses a different nonlinear function (F, G, H, I)\n"
                "5. The final state is the hash"
            ),
            "security_status": "BROKEN ❌",
            "vulnerabilities": [
                "Collision attack: Two different inputs producing same hash (Wang et al., 2004)",
                "Preimage attacks are feasible with enough compute",
                "Used to create malicious files with same hash as legitimate ones",
            ],
            "speed": "~10 billion hashes/sec on modern GPU",
            "use_cases": "File integrity checks (non-security), checksums. NEVER for passwords.",
        },
        "sha1": {
            "name": "SHA-1 (Secure Hash Algorithm 1)",
            "created": "1995 by NSA",
            "output_size": "160 bits (40 hex characters)",
            "block_size": "512 bits",
            "how_it_works": (
                "Similar to MD5 but with:\n"
                "1. 5 state variables instead of 4 (A, B, C, D, E)\n"
                "2. 80 rounds instead of 64\n"
                "3. Message schedule expansion step\n"
                "4. Different nonlinear functions"
            ),
            "security_status": "DEPRECATED ⚠️",
            "vulnerabilities": [
                "SHAttered attack (Google, 2017): First practical collision",
                "Cost ~$110,000 in cloud computing to find a collision",
                "Browsers no longer trust SHA-1 certificates",
            ],
            "speed": "~5 billion hashes/sec on modern GPU",
            "use_cases": "Legacy systems only. Migrate to SHA-256.",
        },
        "sha256": {
            "name": "SHA-256 (SHA-2 family)",
            "created": "2001 by NSA",
            "output_size": "256 bits (64 hex characters)",
            "block_size": "512 bits",
            "how_it_works": (
                "1. Pad message to multiple of 512 bits\n"
                "2. Initialize 8 state variables from prime number square roots\n"
                "3. 64 rounds of compression per block\n"
                "4. Uses 6 logical functions: Ch, Maj, Σ0, Σ1, σ0, σ1\n"
                "5. Each round adds constants derived from cube roots of primes"
            ),
            "security_status": "SECURE ✅",
            "vulnerabilities": [
                "No known practical attacks",
                "Theoretical attack slightly better than brute-force exists but infeasible",
                "Still too FAST for password hashing (use bcrypt/argon2)",
            ],
            "speed": "~3 billion hashes/sec on modern GPU",
            "use_cases": "Digital signatures, TLS certificates, Bitcoin, data integrity.",
        },
        "sha512": {
            "name": "SHA-512 (SHA-2 family)",
            "created": "2001 by NSA",
            "output_size": "512 bits (128 hex characters)",
            "block_size": "1024 bits",
            "how_it_works": "Same structure as SHA-256 but with 64-bit words, 80 rounds, and 1024-bit blocks.",
            "security_status": "SECURE ✅",
            "vulnerabilities": ["No known practical attacks"],
            "speed": "~1.5 billion hashes/sec on modern GPU",
            "use_cases": "High-security integrity checks, Linux password storage (/etc/shadow).",
        },
        "bcrypt": {
            "name": "bcrypt",
            "created": "1999 by Niels Provos and David Mazières",
            "output_size": "184 bits (encoded in 60-char string)",
            "block_size": "N/A (Blowfish-based)",
            "how_it_works": (
                "1. Derive an encryption key from the password using expensive key setup\n"
                "2. Use the key to encrypt the text 'OrpheanBeholderScryDoubt' 64 times\n"
                "3. The COST FACTOR (e.g., $2b$12$) controls how many iterations:\n"
                "   - Cost 10 = 2^10 = 1,024 iterations\n"
                "   - Cost 12 = 2^12 = 4,096 iterations (default)\n"
                "   - Cost 15 = 2^15 = 32,768 iterations\n"
                "4. Salt is generated automatically and embedded in the hash"
            ),
            "security_status": "STRONG ✅✅",
            "vulnerabilities": [
                "72-byte password length limit",
                "Can be parallelized on GPUs (but still very slow)",
            ],
            "speed": "~10,000 hashes/sec on modern GPU (at cost 12)",
            "use_cases": "Password storage. Used by Ruby on Rails, Laravel, Spring Security.",
        },
        "argon2": {
            "name": "Argon2",
            "created": "2015 by Alex Biryukov, Daniel Dinu, Dmitry Khovratovich",
            "output_size": "Configurable (default 256 bits)",
            "block_size": "1024 bytes per block",
            "how_it_works": (
                "1. Fill a large memory array with pseudo-random data derived from password\n"
                "2. Make multiple passes over the array, mixing blocks\n"
                "3. THREE PARAMETERS you can tune:\n"
                "   - Memory (m): How much RAM to use (e.g., 64 MB)\n"
                "   - Time (t): How many passes over memory\n"
                "   - Parallelism (p): How many threads\n"
                "4. THREE VARIANTS:\n"
                "   - Argon2d: GPU-resistant (data-dependent memory access)\n"
                "   - Argon2i: Side-channel resistant (data-independent)\n"
                "   - Argon2id: RECOMMENDED — best of both"
            ),
            "security_status": "BEST AVAILABLE ✅✅✅",
            "vulnerabilities": [
                "Dragonblood vulnerabilities (2019) in specific implementations, patched",
                "Security depends on choosing appropriate parameters",
            ],
            "speed": "Very configurable — can be made as slow as needed",
            "use_cases": "New password storage systems. The recommended choice for all new projects.",
        },
    }

    algo_key = algorithm.lower().replace("-", "").replace("_", "")
    info = algorithms.get(algo_key)

    if info:
        return info
    else:
        return {
            "name": algorithm,
            "error": f"Algorithm '{algorithm}' not in our educational database.",
            "available": list(algorithms.keys()),
        }


def hash_text(text: str, algorithm: str = "sha256") -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ HASH TEXT (Demonstration)                                       │
    │                                                                 │
    │ This hashes your input text so you can see:                    │
    │ 1. How different algorithms produce different outputs          │
    │ 2. How the AVALANCHE EFFECT works (tiny change = totally       │
    │    different hash)                                              │
    │ 3. How the same input always produces the same hash            │
    │                                                                 │
    │ TRY THIS:                                                       │
    │ Hash "hello" and "hellp" — see how completely different        │
    │ the outputs are! That's the avalanche effect.                  │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "input": text,
        "algorithm": algorithm,
        "hash": "",
        "hash_length": 0,
        "hex_length": 0,
        "computation_time_us": 0,
    }

    supported = {
        "md5": hashlib.md5,
        "sha1": hashlib.sha1,
        "sha224": hashlib.sha224,
        "sha256": hashlib.sha256,
        "sha384": hashlib.sha384,
        "sha512": hashlib.sha512,
        "sha3_256": hashlib.sha3_256,
        "sha3_512": hashlib.sha3_512,
        "blake2b": hashlib.blake2b,
        "blake2s": hashlib.blake2s,
    }

    algo_key = algorithm.lower().replace("-", "").replace("_", "")

    # Normalize some common names
    algo_map = {
        "sha3256": "sha3_256",
        "sha3512": "sha3_512",
    }
    algo_key = algo_map.get(algo_key, algo_key)

    hash_func = supported.get(algo_key)

    if hash_func:
        start = time.perf_counter()
        h = hash_func(text.encode("utf-8"))
        elapsed = time.perf_counter() - start

        result["hash"] = h.hexdigest()
        result["hash_length"] = h.digest_size * 8  # bits
        result["hex_length"] = len(h.hexdigest())
        result["computation_time_us"] = round(elapsed * 1_000_000, 2)

        # Also show the avalanche effect
        if len(text) > 0:
            # Flip one character
            modified = text[:-1] + chr(ord(text[-1]) ^ 1)
            h2 = hash_func(modified.encode("utf-8"))
            result["avalanche_demo"] = {
                "original_input": text,
                "modified_input": modified,
                "original_hash": h.hexdigest(),
                "modified_hash": h2.hexdigest(),
                "bits_different": _count_different_bits(h.digest(), h2.digest()),
                "total_bits": h.digest_size * 8,
                "explanation": (
                    "Notice how changing just ONE character produces a COMPLETELY "
                    "different hash. This is called the 'avalanche effect' — a "
                    "critical property that makes hashes useful for integrity checking."
                ),
            }
    else:
        result["error"] = f"Unsupported algorithm: {algorithm}"
        result["supported"] = list(supported.keys())

    return result


def _count_different_bits(digest1: bytes, digest2: bytes) -> int:
    """Count how many bits differ between two digests."""
    diff_bits = 0
    for b1, b2 in zip(digest1, digest2):
        xor = b1 ^ b2
        diff_bits += bin(xor).count("1")
    return diff_bits
