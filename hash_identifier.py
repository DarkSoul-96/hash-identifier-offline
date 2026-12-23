#!/usr/bin/env python3
"""Identify the likely type of a hash string — 100% offline, no dependencies.

Built with AI assistance and published under Mohamed's (Dark Soul)
supervision and review — not hand-written by him.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

# Hex digest length -> candidate algorithms (most common first).
HEX_CANDIDATES: dict[int, list[tuple[str, str]]] = {
    32: [("MD5", "128-bit; broken for security, still seen for checksums"),
         ("NTLM", "Windows password hash, same length as MD5")],
    40: [("SHA-1", "160-bit; deprecated for security"),
         ("RIPEMD-160", "160-bit, used in some crypto wallets")],
    56: [("SHA-224", "224-bit member of the SHA-2 family")],
    64: [("SHA-256", "256-bit; the common modern default"),
         ("SHA3-256", "256-bit SHA-3, same length as SHA-256"),
         ("BLAKE2s-256", "256-bit BLAKE2 variant")],
    96: [("SHA-384", "384-bit member of the SHA-2 family")],
    128: [("SHA-512", "512-bit member of the SHA-2 family"),
          ("SHA3-512", "512-bit SHA-3, same length as SHA-512"),
          ("BLAKE2b-512", "512-bit BLAKE2 variant")],
}

# Prefixed / structured formats: (regex, name, note)
STRUCTURED: list[tuple[str, str, str]] = [
    (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt",
     "password hash with cost factor and salt built in"),
    (r"^\$argon2(i|d|id)\$.*", "Argon2",
     "modern password hash; variant is in the prefix"),
    (r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$", "MD5-crypt ($1$)",
     "old Unix password hash"),
    (r"^\$5\$.*\$[./A-Za-z0-9]{43}$", "SHA-256-crypt ($5$)",
     "Unix password hash"),
    (r"^\$6\$.*\$[./A-Za-z0-9]{86}$", "SHA-512-crypt ($6$)",
     "Unix password hash, common on Linux"),
    (r"^\$7\$.*", "scrypt ($7$)", "Unix scrypt password hash"),
    (r"^\{SSHA\}[A-Za-z0-9+/=]+$", "SSHA (LDAP)",
     "salted SHA-1 as stored by LDAP directories"),
    (r"^[a-f0-9]{32}:[a-z0-9_.-]+$", "MD5 with salt (hash:salt)",
     "32 hex chars, a colon, then a likely salt"),
]


def identify(value: str) -> dict:
    """Return likely candidates for one hash string.

    Identification is by shape only (length, charset, prefix) — several
    algorithms share a shape, so the result is a shortlist, never proof.
    """
    text = value.strip()
    if not text:
        return {"input_length": 0, "candidates": [],
                "note": "empty input"}
    for pattern, name, note in STRUCTURED:
        if re.match(pattern, text):
            return {"input_length": len(text),
                    "candidates": [{"name": name, "note": note}],
                    "note": "matched a structured/prefixed format"}
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        candidates = HEX_CANDIDATES.get(len(text))
        if candidates:
            return {"input_length": len(text),
                    "candidates": [{"name": n, "note": note}
                                   for n, note in candidates],
                    "note": "hex digest; length alone cannot separate "
                            "algorithms that share it"}
        return {"input_length": len(text), "candidates": [],
                "note": f"hex string of {len(text)} chars matches no "
                        "common digest length"}
    return {"input_length": len(text), "candidates": [],
            "note": "not a recognised hash shape (not hex, no known prefix)"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Identify the likely type of a hash string, offline.")
    parser.add_argument("hash", nargs="?",
                        help="the hash string (omit to read from stdin)")
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable JSON")
    args = parser.parse_args(argv)

    value = args.hash if args.hash is not None else sys.stdin.read()
    result = identify(value)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result["candidates"]:
        print(f"Likely type(s) | النوع المرجح ({result['input_length']} chars):")
        for cand in result["candidates"]:
            print(f"  - {cand['name']}: {cand['note']}")
        print(f"Note | ملحوظة: {result['note']}")
    else:
        print(f"Unknown | غير معروف: {result['note']}")
    return 0 if result["candidates"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
