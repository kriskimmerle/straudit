#!/usr/bin/env python3
"""straudit — Text/Encoding File Inspector

Inspect files and strings for encoding issues, invisible characters, BOM,
line endings, homoglyphs, mixed scripts, and non-printable bytes.

Zero dependencies (stdlib only).

Usage:
    straudit file.txt                    # Full audit of a file
    straudit --encoding file.txt         # Detect encoding only
    straudit --invisible file.txt        # Find invisible/zero-width characters
    straudit --line-endings file.txt     # Show line ending types
    straudit --homoglyphs file.txt       # Detect look-alike characters
    straudit --explain "café"            # Explain Unicode codepoints in a string
    echo "hello" | straudit -            # Read from stdin
    straudit -o json file.txt            # JSON output
"""

__version__ = "1.0.0"

import argparse
import json
import os
import re
import sys
import unicodedata
from collections import Counter, defaultdict

# ─── Colors ──────────────────────────────────────────────────────────────────

USE_COLOR = sys.stdout.isatty()


def color(text, code):
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def red(t): return color(t, "31")
def green(t): return color(t, "32")
def yellow(t): return color(t, "33")
def blue(t): return color(t, "34")
def cyan(t): return color(t, "36")
def magenta(t): return color(t, "35")
def bold(t): return color(t, "1")
def dim(t): return color(t, "2")


# ─── Unicode Data ────────────────────────────────────────────────────────────

# Invisible / zero-width characters
INVISIBLE_CHARS = {
    0x0000: "NULL",
    0x00A0: "NO-BREAK SPACE",
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x061C: "ARABIC LETTER MARK",
    0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER",
    0x17B4: "KHMER VOWEL INHERENT AQ",
    0x17B5: "KHMER VOWEL INHERENT AA",
    0x180B: "MONGOLIAN FREE VARIATION SELECTOR ONE",
    0x180C: "MONGOLIAN FREE VARIATION SELECTOR TWO",
    0x180D: "MONGOLIAN FREE VARIATION SELECTOR THREE",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x180F: "MONGOLIAN FREE VARIATION SELECTOR FOUR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0x206A: "INHIBIT SYMMETRIC SWAPPING",
    0x206B: "ACTIVATE SYMMETRIC SWAPPING",
    0x206C: "INHIBIT ARABIC FORM SHAPING",
    0x206D: "ACTIVATE ARABIC FORM SHAPING",
    0x206E: "NATIONAL DIGIT SHAPES",
    0x206F: "NOMINAL DIGIT SHAPES",
    0xFE00: "VARIATION SELECTOR-1",
    0xFE0F: "VARIATION SELECTOR-16",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0xFFF9: "INTERLINEAR ANNOTATION ANCHOR",
    0xFFFA: "INTERLINEAR ANNOTATION SEPARATOR",
    0xFFFB: "INTERLINEAR ANNOTATION TERMINATOR",
    0xFFFC: "OBJECT REPLACEMENT CHARACTER",
}

# BiDi override characters (security risk — Trojan Source attacks)
BIDI_OVERRIDES = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}

# Common homoglyph pairs (Latin ↔ Cyrillic/Greek)
HOMOGLYPHS = {
    # Cyrillic look-alikes for Latin
    '\u0410': ('A', 'Cyrillic А'),    # А → A
    '\u0412': ('B', 'Cyrillic В'),    # В → B
    '\u0421': ('C', 'Cyrillic С'),    # С → C
    '\u0415': ('E', 'Cyrillic Е'),    # Е → E
    '\u041D': ('H', 'Cyrillic Н'),    # Н → H
    '\u041A': ('K', 'Cyrillic К'),    # К → K
    '\u041C': ('M', 'Cyrillic М'),    # М → M
    '\u041E': ('O', 'Cyrillic О'),    # О → O
    '\u0420': ('P', 'Cyrillic Р'),    # Р → P
    '\u0422': ('T', 'Cyrillic Т'),    # Т → T
    '\u0425': ('X', 'Cyrillic Х'),    # Х → X
    '\u0430': ('a', 'Cyrillic а'),    # а → a
    '\u0435': ('e', 'Cyrillic е'),    # е → e
    '\u043E': ('o', 'Cyrillic о'),    # о → o
    '\u0440': ('p', 'Cyrillic р'),    # р → p
    '\u0441': ('c', 'Cyrillic с'),    # с → c
    '\u0443': ('y', 'Cyrillic у'),    # у → y
    '\u0445': ('x', 'Cyrillic х'),    # х → x
    '\u0455': ('s', 'Cyrillic ѕ'),    # ѕ → s
    '\u0456': ('i', 'Cyrillic і'),    # і → i
    '\u0458': ('j', 'Cyrillic ј'),    # ј → j
    '\u04BB': ('h', 'Cyrillic һ'),    # һ → h
    '\u04CF': ('l', 'Cyrillic ӏ'),    # ӏ → l
    # Greek look-alikes
    '\u0391': ('A', 'Greek Α'),       # Α → A
    '\u0392': ('B', 'Greek Β'),       # Β → B
    '\u0395': ('E', 'Greek Ε'),       # Ε → E
    '\u0396': ('Z', 'Greek Ζ'),       # Ζ → Z
    '\u0397': ('H', 'Greek Η'),       # Η → H
    '\u0399': ('I', 'Greek Ι'),       # Ι → I
    '\u039A': ('K', 'Greek Κ'),       # Κ → K
    '\u039C': ('M', 'Greek Μ'),       # Μ → M
    '\u039D': ('N', 'Greek Ν'),       # Ν → N
    '\u039F': ('O', 'Greek Ο'),       # Ο → O
    '\u03A1': ('P', 'Greek Ρ'),       # Ρ → P
    '\u03A4': ('T', 'Greek Τ'),       # Τ → T
    '\u03A5': ('Y', 'Greek Υ'),       # Υ → Y
    '\u03A7': ('X', 'Greek Χ'),       # Χ → X
    '\u03BF': ('o', 'Greek ο'),       # ο → o
    # Fullwidth Latin
    '\uFF21': ('A', 'Fullwidth Ａ'),
    '\uFF22': ('B', 'Fullwidth Ｂ'),
    '\uFF23': ('C', 'Fullwidth Ｃ'),
}

# BOM signatures
BOMS = {
    b'\xef\xbb\xbf': ('UTF-8 BOM', 'utf-8-sig'),
    b'\xff\xfe': ('UTF-16 LE BOM', 'utf-16-le'),
    b'\xfe\xff': ('UTF-16 BE BOM', 'utf-16-be'),
    b'\xff\xfe\x00\x00': ('UTF-32 LE BOM', 'utf-32-le'),
    b'\x00\x00\xfe\xff': ('UTF-32 BE BOM', 'utf-32-be'),
}

# Script categories for mixed-script detection
def get_script(char):
    """Get the Unicode script of a character (simplified)."""
    cp = ord(char)
    if 0x0000 <= cp <= 0x007F:
        return "Latin"  # ASCII (Basic Latin)
    if 0x0080 <= cp <= 0x024F:
        return "Latin"  # Latin Extended
    if 0x0250 <= cp <= 0x02AF:
        return "Latin"  # IPA Extensions
    if 0x0370 <= cp <= 0x03FF:
        return "Greek"
    if 0x0400 <= cp <= 0x04FF:
        return "Cyrillic"
    if 0x0500 <= cp <= 0x052F:
        return "Cyrillic"  # Cyrillic Supplement
    if 0x0530 <= cp <= 0x058F:
        return "Armenian"
    if 0x0590 <= cp <= 0x05FF:
        return "Hebrew"
    if 0x0600 <= cp <= 0x06FF:
        return "Arabic"
    if 0x0900 <= cp <= 0x097F:
        return "Devanagari"
    if 0x3000 <= cp <= 0x303F:
        return "CJK"
    if 0x3040 <= cp <= 0x309F:
        return "Hiragana"
    if 0x30A0 <= cp <= 0x30FF:
        return "Katakana"
    if 0x4E00 <= cp <= 0x9FFF:
        return "CJK"
    if 0xAC00 <= cp <= 0xD7AF:
        return "Hangul"
    if 0xFF00 <= cp <= 0xFFEF:
        return "Fullwidth"
    cat = unicodedata.category(char)
    if cat.startswith("L"):
        return "Other"
    return "Common"  # punctuation, symbols, etc.


# ─── Encoding Detection ─────────────────────────────────────────────────────

def detect_bom(data):
    """Detect BOM at the start of raw bytes."""
    # Check longer BOMs first
    for bom_bytes in sorted(BOMS.keys(), key=len, reverse=True):
        if data.startswith(bom_bytes):
            return BOMS[bom_bytes]
    return None


def detect_encoding(data):
    """
    Heuristic encoding detection from raw bytes.
    Returns (encoding_name, confidence, details).
    """
    if not data:
        return ("empty", 1.0, "File is empty")

    # Check for BOM
    bom = detect_bom(data)
    if bom:
        return (bom[1], 1.0, f"Detected {bom[0]}")

    # Check for NULL bytes (binary or UTF-16/32 without BOM)
    null_count = data.count(b'\x00')

    if null_count > 0:
        # Check for UTF-16 without BOM
        if len(data) >= 2:
            # UTF-16 LE: every other byte is 0x00 for ASCII content
            even_nulls = sum(1 for i in range(1, len(data), 2) if data[i] == 0)
            odd_nulls = sum(1 for i in range(0, len(data), 2) if data[i] == 0)

            if even_nulls > len(data) * 0.3:
                return ("utf-16-le", 0.7, "Likely UTF-16 LE (no BOM, frequent null bytes at even positions)")
            if odd_nulls > len(data) * 0.3:
                return ("utf-16-be", 0.7, "Likely UTF-16 BE (no BOM, frequent null bytes at odd positions)")

        if null_count > len(data) * 0.1:
            return ("binary", 0.8, f"Likely binary file ({null_count} null bytes in {len(data)} bytes)")

    # Check if valid ASCII
    if all(b < 128 for b in data):
        return ("ascii", 1.0, "Pure ASCII (all bytes < 128)")

    # Check if valid UTF-8
    try:
        data.decode("utf-8")
        # Count non-ASCII UTF-8 sequences
        non_ascii = sum(1 for b in data if b >= 128)
        return ("utf-8", 0.95, f"Valid UTF-8 ({non_ascii} non-ASCII bytes)")
    except UnicodeDecodeError:
        pass

    # Check for Latin-1 / Windows-1252
    # These accept all byte values, so check for typical patterns
    high_bytes = sum(1 for b in data if b >= 128)
    if high_bytes > 0:
        # Try Windows-1252 (superset of Latin-1 with smart quotes etc.)
        try:
            data.decode("cp1252")
            return ("cp1252", 0.5, f"Possibly Windows-1252/Latin-1 ({high_bytes} high bytes)")
        except UnicodeDecodeError:
            pass

    # Try ISO-8859-1 (accepts all byte values 0-255)
    return ("iso-8859-1", 0.3, f"Fallback: ISO-8859-1 ({high_bytes} high bytes, encoding uncertain)")


# ─── Analysis Functions ──────────────────────────────────────────────────────

def analyze_line_endings(text):
    """Analyze line ending types in text."""
    crlf = text.count('\r\n')
    # Count standalone CR (not followed by LF)
    cr = sum(1 for i, c in enumerate(text) if c == '\r' and (i + 1 >= len(text) or text[i + 1] != '\n'))
    # Count standalone LF (not preceded by CR)
    lf = sum(1 for i, c in enumerate(text) if c == '\n' and (i == 0 or text[i - 1] != '\r'))

    results = {}
    if crlf:
        results["CRLF"] = crlf
    if lf:
        results["LF"] = lf
    if cr:
        results["CR"] = cr

    mixed = len(results) > 1
    total = crlf + cr + lf

    return {
        "types": results,
        "total_lines": total,
        "mixed": mixed,
        "dominant": max(results, key=results.get) if results else "none",
    }


def find_invisible_chars(text):
    """Find invisible and zero-width characters."""
    findings = []

    for line_num, line in enumerate(text.split('\n'), 1):
        for col, char in enumerate(line, 1):
            cp = ord(char)

            # Known invisible characters
            if cp in INVISIBLE_CHARS:
                findings.append({
                    "line": line_num,
                    "col": col,
                    "char": char,
                    "codepoint": f"U+{cp:04X}",
                    "name": INVISIBLE_CHARS[cp],
                    "category": "invisible",
                    "security": cp in BIDI_OVERRIDES,
                })
                continue

            # General Unicode categories that are invisible
            cat = unicodedata.category(char)

            # Cf = Format characters (most are invisible)
            if cat == "Cf" and cp not in (0x0009, 0x000A, 0x000D):  # Exclude tab, LF, CR
                name = unicodedata.name(char, f"UNKNOWN U+{cp:04X}")
                findings.append({
                    "line": line_num,
                    "col": col,
                    "char": char,
                    "codepoint": f"U+{cp:04X}",
                    "name": name,
                    "category": "format",
                    "security": cp in BIDI_OVERRIDES,
                })

            # Cc = Control characters (except common ones)
            elif cat == "Cc" and cp not in (0x09, 0x0A, 0x0D):  # Exclude tab, LF, CR
                name = INVISIBLE_CHARS.get(cp, f"CONTROL U+{cp:04X}")
                findings.append({
                    "line": line_num,
                    "col": col,
                    "char": char,
                    "codepoint": f"U+{cp:04X}",
                    "name": name,
                    "category": "control",
                    "security": False,
                })

    return findings


def find_homoglyphs(text):
    """Find homoglyph characters that look like other characters."""
    findings = []

    for line_num, line in enumerate(text.split('\n'), 1):
        for col, char in enumerate(line, 1):
            if char in HOMOGLYPHS:
                latin, desc = HOMOGLYPHS[char]
                findings.append({
                    "line": line_num,
                    "col": col,
                    "char": char,
                    "codepoint": f"U+{ord(char):04X}",
                    "looks_like": latin,
                    "description": desc,
                })

    return findings


def detect_mixed_scripts(text):
    """Detect mixed Unicode scripts in the text."""
    # Analyze per-word script usage
    word_pattern = re.compile(r'\b\w+\b')
    mixed_words = []

    for line_num, line in enumerate(text.split('\n'), 1):
        for match in word_pattern.finditer(line):
            word = match.group()
            scripts = set()
            for char in word:
                s = get_script(char)
                if s not in ("Common",):
                    scripts.add(s)

            if len(scripts) > 1:
                mixed_words.append({
                    "line": line_num,
                    "col": match.start() + 1,
                    "word": word,
                    "scripts": sorted(scripts),
                })

    # Overall script distribution
    script_counter = Counter()
    for char in text:
        if unicodedata.category(char).startswith("L"):
            s = get_script(char)
            if s != "Common":
                script_counter[s] += 1

    return {
        "scripts": dict(script_counter.most_common()),
        "mixed_words": mixed_words,
    }


def analyze_non_printable(data):
    """Analyze non-printable bytes in raw data.
    
    Only flags actual control characters, not UTF-8 continuation bytes.
    UTF-8 continuation bytes (0x80-0xBF) that are part of valid multi-byte
    sequences are excluded.
    """
    byte_counts = Counter()

    # First check if the data is valid UTF-8 — if so, skip high-byte analysis
    is_utf8 = True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        is_utf8 = False

    i = 0
    while i < len(data):
        b = data[i]

        # C0 control characters (except tab, LF, CR)
        if b < 0x20 and b not in (0x09, 0x0A, 0x0D):
            byte_counts[b] += 1
            i += 1
        elif b == 0x7F:  # DEL
            byte_counts[b] += 1
            i += 1
        elif is_utf8 and b >= 0x80:
            # Skip valid UTF-8 multi-byte sequences
            if b < 0xC0:
                # Orphan continuation byte (shouldn't happen in valid UTF-8)
                i += 1
            elif b < 0xE0:
                i += 2  # 2-byte sequence
            elif b < 0xF0:
                i += 3  # 3-byte sequence
            else:
                i += 4  # 4-byte sequence
        elif not is_utf8 and 0x80 <= b <= 0x9F:
            # C1 control characters (only flag in non-UTF-8 data)
            byte_counts[b] += 1
            i += 1
        else:
            i += 1

    findings = []
    for byte_val, count in byte_counts.most_common():
        findings.append({
            "byte": f"0x{byte_val:02X}",
            "decimal": byte_val,
            "count": count,
            "name": INVISIBLE_CHARS.get(byte_val, f"Control 0x{byte_val:02X}"),
        })

    return findings


def explain_string(text):
    """Explain each character's Unicode properties."""
    chars = []
    for i, char in enumerate(text):
        cp = ord(char)
        try:
            name = unicodedata.name(char)
        except ValueError:
            name = f"UNKNOWN (U+{cp:04X})"

        cat = unicodedata.category(char)
        script = get_script(char)

        info = {
            "position": i,
            "char": char if unicodedata.category(char)[0] != "C" else "·",
            "codepoint": f"U+{cp:04X}",
            "name": name,
            "category": cat,
            "script": script,
            "bytes_utf8": len(char.encode("utf-8")),
        }

        # Add extra info for special chars
        if char in HOMOGLYPHS:
            info["homoglyph_of"] = HOMOGLYPHS[char][0]
        if cp in INVISIBLE_CHARS:
            info["invisible"] = True
        if cp in BIDI_OVERRIDES:
            info["security_risk"] = "BiDi override (Trojan Source)"

        chars.append(info)

    return chars


# ─── Full Audit ──────────────────────────────────────────────────────────────

def full_audit(data, text, filepath=None):
    """Run a complete audit on file data."""
    results = {
        "file": filepath or "<stdin>",
        "size_bytes": len(data),
    }

    # Encoding
    enc_name, confidence, details = detect_encoding(data)
    results["encoding"] = {
        "detected": enc_name,
        "confidence": round(confidence, 2),
        "details": details,
    }

    # BOM
    bom = detect_bom(data)
    results["bom"] = {
        "present": bom is not None,
        "type": bom[0] if bom else None,
    }

    # Line endings
    results["line_endings"] = analyze_line_endings(text)

    # Character stats
    total_chars = len(text)
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    unicode_chars = total_chars - ascii_chars
    results["char_stats"] = {
        "total": total_chars,
        "ascii": ascii_chars,
        "non_ascii": unicode_chars,
        "non_ascii_pct": round(unicode_chars / total_chars * 100, 1) if total_chars else 0,
    }

    # Invisible characters
    invisible = find_invisible_chars(text)
    security_risks = [f for f in invisible if f.get("security")]
    results["invisible_chars"] = {
        "count": len(invisible),
        "security_risks": len(security_risks),
        "findings": invisible[:50],  # Cap at 50
    }

    # Homoglyphs
    homoglyphs = find_homoglyphs(text)
    results["homoglyphs"] = {
        "count": len(homoglyphs),
        "findings": homoglyphs[:50],
    }

    # Mixed scripts
    scripts = detect_mixed_scripts(text)
    results["scripts"] = scripts

    # Non-printable bytes
    non_print = analyze_non_printable(data)
    results["non_printable"] = {
        "count": sum(f["count"] for f in non_print),
        "types": len(non_print),
        "findings": non_print,
    }

    # Overall health
    issues = 0
    warnings = 0
    if results["line_endings"]["mixed"]:
        issues += 1
    if results["bom"]["present"] and enc_name not in ("utf-8-sig", "utf-16-le", "utf-16-be"):
        warnings += 1
    if results["invisible_chars"]["security_risks"] > 0:
        issues += 1
    if results["invisible_chars"]["count"] > 0:
        warnings += 1
    if results["homoglyphs"]["count"] > 0:
        warnings += 1
    if scripts["mixed_words"]:
        warnings += 1
    if results["non_printable"]["count"] > 0:
        warnings += 1

    if issues == 0 and warnings == 0:
        health = "clean"
    elif issues == 0:
        health = "warnings"
    else:
        health = "issues"

    results["health"] = {
        "status": health,
        "issues": issues,
        "warnings": warnings,
    }

    return results


# ─── Text Output ─────────────────────────────────────────────────────────────

def print_audit(results):
    """Print human-readable audit report."""
    print()
    print(bold(f"═══ straudit — {results['file']} ═══"))
    print()

    # File info
    size = results["size_bytes"]
    if size < 1024:
        size_str = f"{size} B"
    elif size < 1024 * 1024:
        size_str = f"{size / 1024:.1f} KB"
    else:
        size_str = f"{size / 1024 / 1024:.1f} MB"
    print(f"  Size: {size_str}")

    # Encoding
    enc = results["encoding"]
    conf_str = f"{enc['confidence'] * 100:.0f}%"
    if enc["confidence"] >= 0.9:
        enc_colored = green(enc["detected"])
    elif enc["confidence"] >= 0.5:
        enc_colored = yellow(enc["detected"])
    else:
        enc_colored = red(enc["detected"])
    print(f"  Encoding: {enc_colored} ({conf_str} confidence)")
    print(f"    {dim(enc['details'])}")

    # BOM
    bom = results["bom"]
    if bom["present"]:
        print(f"  BOM: {yellow(bom['type'])}")
    else:
        print(f"  BOM: {dim('none')}")

    # Line endings
    le = results["line_endings"]
    if le["total_lines"] > 0:
        le_parts = [f"{t}: {c}" for t, c in le["types"].items()]
        le_str = ", ".join(le_parts)
        if le["mixed"]:
            print(f"  Line endings: {red('MIXED')} — {le_str}")
        else:
            print(f"  Line endings: {green(le['dominant'])} ({le['total_lines']} lines)")
    else:
        print(f"  Line endings: {dim('none (single line or empty)')}")

    # Character stats
    cs = results["char_stats"]
    print(f"  Characters: {cs['total']:,} total, {cs['ascii']:,} ASCII, {cs['non_ascii']:,} non-ASCII ({cs['non_ascii_pct']}%)")

    # Scripts
    scripts = results["scripts"]
    if scripts["scripts"]:
        script_parts = [f"{s}: {c}" for s, c in scripts["scripts"].items()]
        print(f"  Scripts: {', '.join(script_parts)}")

    print()

    # Issues section
    health = results["health"]
    invisible = results["invisible_chars"]
    homoglyphs = results["homoglyphs"]
    non_print = results["non_printable"]
    mixed_words = scripts.get("mixed_words", [])

    has_findings = (invisible["count"] > 0 or homoglyphs["count"] > 0 or
                    non_print["count"] > 0 or le.get("mixed") or mixed_words)

    if has_findings:
        print(bold("  Findings:"))
        print()

        # Security risks (BiDi overrides)
        if invisible["security_risks"] > 0:
            sec_count = invisible["security_risks"]
            print(f"  {red('⚠ SECURITY')}  {red(f'{sec_count} BiDi override character(s) detected')}")
            print(f"    {dim('These can be used for Trojan Source attacks (CVE-2021-42574)')}")
            for f in invisible["findings"]:
                if f.get("security"):
                    print(f"    Line {f['line']}:{f['col']}  {red(f['codepoint'])}  {f['name']}")
            print()

        # Invisible characters
        non_security = [f for f in invisible["findings"] if not f.get("security")]
        if non_security:
            print(f"  {yellow('⚠ INVISIBLE')}  {yellow(f'{len(non_security)} invisible/zero-width character(s)')}")
            for f in non_security[:20]:
                print(f"    Line {f['line']}:{f['col']}  {cyan(f['codepoint'])}  {f['name']}")
            if len(non_security) > 20:
                print(f"    {dim(f'... and {len(non_security) - 20} more')}")
            print()

        # Homoglyphs
        if homoglyphs["count"] > 0:
            hg_count = homoglyphs["count"]
            print(f"  {yellow('⚠ HOMOGLYPHS')}  {yellow(f'{hg_count} look-alike character(s)')}")
            for f in homoglyphs["findings"][:20]:
                print(f"    Line {f['line']}:{f['col']}  '{f['char']}' ({cyan(f['codepoint'])})  looks like '{f['looks_like']}'  ({f['description']})")
            if hg_count > 20:
                extra = hg_count - 20
                print(f"    {dim(f'... and {extra} more')}")
            print()

        # Mixed scripts in words
        if mixed_words:
            print(f"  {yellow('⚠ MIXED SCRIPTS')}  {yellow(f'{len(mixed_words)} word(s) with mixed Unicode scripts')}")
            for f in mixed_words[:10]:
                print(f"    Line {f['line']}:{f['col']}  '{f['word']}'  scripts: {', '.join(f['scripts'])}")
            if len(mixed_words) > 10:
                print(f"    {dim(f'... and {len(mixed_words) - 10} more')}")
            print()

        # Mixed line endings
        if le.get("mixed"):
            print(f"  {yellow('⚠ MIXED LINE ENDINGS')}  {yellow('File has multiple line ending types')}")
            for t, c in le["types"].items():
                print(f"    {t}: {c} lines")
            print()

        # Non-printable
        if non_print["count"] > 0:
            np_count = non_print["count"]
            print(f"  {yellow('⚠ NON-PRINTABLE')}  {yellow(f'{np_count} non-printable byte(s)')}")
            for f in non_print["findings"][:10]:
                print(f"    {f['byte']}  {f['name']}  ×{f['count']}")
            print()

    # Health summary
    if health["status"] == "clean":
        print(f"  {green('✓ Clean')} — no issues found")
    elif health["status"] == "warnings":
        warn_count = health["warnings"]
        print(f"  {yellow(f'⚠ {warn_count} warning(s)')}")
    else:
        issue_count = health["issues"]
        warn_count = health["warnings"]
        print(f"  {red(f'✗ {issue_count} issue(s)')}, {yellow(f'{warn_count} warning(s)')}")

    print()


def print_explain(chars):
    """Print character-by-character explanation."""
    print()
    print(bold("  Pos  Char  Codepoint  UTF-8  Script     Category  Name"))
    print(dim("  " + "─" * 75))

    for c in chars:
        pos = f"{c['position']:>3d}"
        char_display = c["char"] if len(c["char"]) == 1 else "·"
        cp = c["codepoint"]
        utf8_bytes = c["bytes_utf8"]
        script = f"{c['script']:<10}"
        cat = c["category"]
        name = c["name"]

        # Color based on type
        if c.get("security_risk"):
            line = red(f"  {pos}  {char_display:>4s}  {cp:<9s}  {utf8_bytes}B     {script}  {cat}    {name}")
            print(line)
            print(f"       {red('↑ ' + c['security_risk'])}")
        elif c.get("invisible"):
            print(yellow(f"  {pos}  {char_display:>4s}  {cp:<9s}  {utf8_bytes}B     {script}  {cat}    {name}"))
        elif c.get("homoglyph_of"):
            print(magenta(f"  {pos}  {char_display:>4s}  {cp:<9s}  {utf8_bytes}B     {script}  {cat}    {name}  (looks like '{c['homoglyph_of']}')"))
        else:
            print(f"  {pos}  {char_display:>4s}  {cp:<9s}  {utf8_bytes}B     {script}  {cat}    {name}")

    print()


# ─── File Reading ────────────────────────────────────────────────────────────

def read_file(filepath):
    """Read a file as raw bytes and as decoded text."""
    if filepath == "-":
        if sys.stdin.isatty():
            print("Reading from stdin (Ctrl+D to end)...", file=sys.stderr)
        data = sys.stdin.buffer.read()
    else:
        with open(filepath, "rb") as f:
            data = f.read()

    # Detect encoding and decode
    enc_name, _, _ = detect_encoding(data)

    # Try decoding with detected encoding
    encoding_to_try = enc_name
    if encoding_to_try == "binary":
        encoding_to_try = "latin-1"  # Fallback for binary
    elif encoding_to_try == "empty":
        return data, ""
    elif encoding_to_try == "ascii":
        encoding_to_try = "utf-8"  # ASCII is valid UTF-8

    try:
        text = data.decode(encoding_to_try)
    except (UnicodeDecodeError, LookupError):
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:
            text = data.decode("latin-1")

    return data, text


# ─── CLI ─────────────────────────────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(
        prog="straudit",
        description="Text/Encoding File Inspector — find invisible characters, encoding issues, homoglyphs, and more.",
        epilog="Examples:\n"
               "  straudit file.txt                    Full audit\n"
               "  straudit --encoding file.txt         Detect encoding only\n"
               "  straudit --invisible file.txt        Find invisible characters\n"
               "  straudit --line-endings file.txt     Show line endings\n"
               "  straudit --homoglyphs file.txt       Detect look-alikes\n"
               "  straudit --explain 'café'            Explain characters\n"
               "  straudit -o json file.txt            JSON output\n"
               "  echo 'text' | straudit -             Read from stdin\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    p.add_argument("files", nargs="*", default=[],
                    help="Files to inspect (use - for stdin)")
    p.add_argument("-V", "--version", action="version", version=f"straudit {__version__}")

    # Mode
    mode = p.add_argument_group("mode")
    mode.add_argument("--explain", metavar="STRING",
                       help="Explain Unicode codepoints in a string")
    mode.add_argument("--encoding", action="store_true",
                       help="Detect encoding only")
    mode.add_argument("--invisible", action="store_true",
                       help="Find invisible/zero-width characters only")
    mode.add_argument("--line-endings", action="store_true",
                       help="Analyze line endings only")
    mode.add_argument("--homoglyphs", action="store_true",
                       help="Detect homoglyph characters only")
    mode.add_argument("--scripts", action="store_true",
                       help="Detect mixed Unicode scripts only")
    mode.add_argument("--non-printable", action="store_true",
                       help="Find non-printable bytes only")

    # Output
    output = p.add_argument_group("output")
    output.add_argument("-o", "--output", choices=["text", "json"],
                        default="text", help="Output format (default: text)")
    output.add_argument("--no-color", action="store_true",
                        help="Disable colored output")
    output.add_argument("--check", action="store_true",
                        help="CI mode: exit 1 if issues found")

    return p


def run():
    parser = build_parser()
    args = parser.parse_args()

    global USE_COLOR
    if args.no_color:
        USE_COLOR = False

    # --explain mode: explain a string
    if args.explain is not None:
        chars = explain_string(args.explain)
        if args.output == "json":
            print(json.dumps(chars, indent=2, ensure_ascii=False))
        else:
            print_explain(chars)
        return 0

    # Need files
    if not args.files:
        parser.error("Provide file(s) to inspect, or use --explain STRING")
        return 1

    any_specific = (args.encoding or args.invisible or args.line_endings or
                    args.homoglyphs or args.scripts or args.non_printable)

    all_results = []
    exit_code = 0

    for filepath in args.files:
        try:
            data, text = read_file(filepath)
        except (IOError, OSError) as e:
            print(f"Error reading {filepath}: {e}", file=sys.stderr)
            exit_code = 1
            continue

        if any_specific:
            # Run only requested checks
            result = {"file": filepath, "size_bytes": len(data)}

            if args.encoding:
                enc_name, confidence, details = detect_encoding(data)
                bom = detect_bom(data)
                result["encoding"] = {
                    "detected": enc_name,
                    "confidence": round(confidence, 2),
                    "details": details,
                }
                result["bom"] = {
                    "present": bom is not None,
                    "type": bom[0] if bom else None,
                }

            if args.invisible:
                findings = find_invisible_chars(text)
                result["invisible_chars"] = {
                    "count": len(findings),
                    "security_risks": sum(1 for f in findings if f.get("security")),
                    "findings": findings[:50],
                }

            if args.line_endings:
                result["line_endings"] = analyze_line_endings(text)

            if args.homoglyphs:
                findings = find_homoglyphs(text)
                result["homoglyphs"] = {
                    "count": len(findings),
                    "findings": findings[:50],
                }

            if args.scripts:
                result["scripts"] = detect_mixed_scripts(text)

            if args.non_printable:
                findings = analyze_non_printable(data)
                result["non_printable"] = {
                    "count": sum(f["count"] for f in findings),
                    "types": len(findings),
                    "findings": findings,
                }

            all_results.append(result)

            if args.output == "text":
                # Print specific results
                print(bold(f"\n═══ {filepath} ═══\n"))

                if "encoding" in result:
                    enc = result["encoding"]
                    print(f"  Encoding: {enc['detected']} ({enc['confidence'] * 100:.0f}%)")
                    print(f"  {dim(enc['details'])}")
                    if result.get("bom", {}).get("present"):
                        print(f"  BOM: {result['bom']['type']}")

                if "line_endings" in result:
                    le = result["line_endings"]
                    if le["mixed"]:
                        print(f"  Line endings: {red('MIXED')}")
                    else:
                        print(f"  Line endings: {green(le['dominant'])} ({le['total_lines']} lines)")
                    for t, c in le["types"].items():
                        print(f"    {t}: {c}")

                if "invisible_chars" in result:
                    inv = result["invisible_chars"]
                    if inv["count"] == 0:
                        print(f"  Invisible: {green('none found')}")
                    else:
                        print(f"  Invisible: {yellow(str(inv['count']))} found")
                        for f in inv["findings"][:20]:
                            sec = red(" [SECURITY]") if f.get("security") else ""
                            print(f"    L{f['line']}:{f['col']}  {cyan(f['codepoint'])}  {f['name']}{sec}")

                if "homoglyphs" in result:
                    hg = result["homoglyphs"]
                    if hg["count"] == 0:
                        print(f"  Homoglyphs: {green('none found')}")
                    else:
                        print(f"  Homoglyphs: {yellow(str(hg['count']))} found")
                        for f in hg["findings"][:20]:
                            print(f"    L{f['line']}:{f['col']}  '{f['char']}' ({f['codepoint']}) → '{f['looks_like']}'  {f['description']}")

                if "scripts" in result:
                    sc = result["scripts"]
                    if sc["scripts"]:
                        print(f"  Scripts: {', '.join(f'{s}: {c}' for s, c in sc['scripts'].items())}")
                    if sc["mixed_words"]:
                        print(f"  Mixed-script words: {yellow(str(len(sc['mixed_words'])))}")
                        for f in sc["mixed_words"][:10]:
                            print(f"    L{f['line']}:{f['col']}  '{f['word']}'  ({', '.join(f['scripts'])})")

                if "non_printable" in result:
                    np_res = result["non_printable"]
                    if np_res["count"] == 0:
                        print(f"  Non-printable: {green('none found')}")
                    else:
                        print(f"  Non-printable: {yellow(str(np_res['count']))} bytes")
                        for f in np_res["findings"][:10]:
                            print(f"    {f['byte']}  {f['name']}  ×{f['count']}")

                print()
        else:
            # Full audit
            result = full_audit(data, text, filepath)
            all_results.append(result)

            if args.output == "text":
                print_audit(result)

            if args.check:
                h = result["health"]
                if h["issues"] > 0:
                    exit_code = 1

    if args.output == "json":
        if len(all_results) == 1:
            print(json.dumps(all_results[0], indent=2, ensure_ascii=False, default=str))
        else:
            print(json.dumps(all_results, indent=2, ensure_ascii=False, default=str))

    return exit_code


if __name__ == "__main__":
    sys.exit(run())
