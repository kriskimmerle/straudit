# straudit

**Text/Encoding File Inspector** — find invisible characters, encoding issues, homoglyphs, BiDi attacks, mixed scripts, and line ending problems.

Zero dependencies. Pure Python (stdlib only). Single file.

## Why?

Encoding bugs are among the hardest to debug:

- **Invisible characters** (zero-width spaces, soft hyphens) break string comparisons silently
- **BiDi override characters** enable [Trojan Source attacks](https://trojansource.codes/) (CVE-2021-42574)
- **Homoglyphs** (Cyrillic "а" vs Latin "a") bypass security filters and confuse code review
- **Mixed line endings** cause diffs to show every line as changed
- **BOM** bytes cause mysterious parsing failures
- **Wrong encoding** turns text into mojibake

No single tool checks for all of these. `file` detects encoding. `cat -v` shows some control chars. `chardet` is a library, not a CLI. **straudit** checks everything in one pass.

## Install

```bash
curl -o straudit.py https://raw.githubusercontent.com/kriskimmerle/straudit/main/straudit.py
chmod +x straudit.py
```

Requires Python 3.7+.

## Quick Start

```bash
# Full audit of a file
straudit file.txt

# Find invisible/zero-width characters
straudit --invisible source_code.py

# Detect encoding
straudit --encoding mystery_file.dat

# Check for homoglyphs (Cyrillic/Greek look-alikes)
straudit --homoglyphs important_config.yml

# Analyze line endings
straudit --line-endings script.sh

# Explain characters in a string
straudit --explain "café résumé naïve"

# JSON output for automation
straudit -o json file.txt

# CI mode: exit 1 if issues found
straudit --check file.txt

# Read from stdin
echo "suspicious text" | straudit -

# Multiple files
straudit *.py *.txt
```

## What It Detects

### 🔴 Security Issues

| Issue | Description |
|-------|-------------|
| **BiDi overrides** | Characters that reverse text direction — enables [Trojan Source](https://trojansource.codes/) attacks where code looks different than it executes |
| **Homoglyphs** | Characters from other scripts (Cyrillic, Greek) that look identical to Latin letters — used in phishing, credential theft, and code obfuscation |
| **Mixed scripts** | Words containing characters from multiple Unicode scripts — strong indicator of spoofing |

### 🟡 Warnings

| Issue | Description |
|-------|-------------|
| **Invisible characters** | Zero-width spaces, joiners, soft hyphens, word joiners — silently break string matching |
| **Mixed line endings** | File contains both LF and CRLF (or CR) — causes spurious diffs and shell script failures |
| **Non-printable bytes** | Control characters that shouldn't be in text files |
| **BOM presence** | Byte Order Mark that may cause parsing issues |

### ℹ️ Informational

| Info | Description |
|------|-------------|
| **Encoding detection** | Identifies ASCII, UTF-8, UTF-16, Windows-1252, Latin-1, with confidence score |
| **Character statistics** | ASCII vs non-ASCII ratio |
| **Script distribution** | Which Unicode scripts are present (Latin, Cyrillic, Greek, CJK, etc.) |

## Modes

### Full Audit (default)

```bash
$ straudit file.txt

═══ straudit — file.txt ═══

  Size: 168 B
  Encoding: utf-8 (95% confidence)
  BOM: none
  Line endings: LF (5 lines)
  Characters: 157 total, 151 ASCII, 6 non-ASCII (3.8%)
  Scripts: Latin: 120

  Findings:

  ⚠ SECURITY  2 BiDi override character(s) detected
    These can be used for Trojan Source attacks (CVE-2021-42574)
    Line 3:14  U+202E  RIGHT-TO-LEFT OVERRIDE

  ⚠ INVISIBLE  4 invisible/zero-width character(s)
    Line 1:12  U+200B  ZERO WIDTH SPACE
    Line 2:13  U+200D  ZERO WIDTH JOINER

  ✗ 1 issue(s), 1 warning(s)
```

### Explain Mode

```bash
$ straudit --explain "pаssword"

  Pos  Char  Codepoint  UTF-8  Script     Category  Name
  ───────────────────────────────────────────────────────────────────────────
    0     p  U+0070     1B     Latin       Ll    LATIN SMALL LETTER P
    1     а  U+0430     2B     Cyrillic    Ll    CYRILLIC SMALL LETTER A  (looks like 'a')
    2     s  U+0073     1B     Latin       Ll    LATIN SMALL LETTER S
    ...
```

Instantly reveals that the "a" in "password" is actually a Cyrillic character.

## Usage

```
straudit [OPTIONS] [FILES...]

Modes:
  --explain STRING      Explain Unicode codepoints in a string
  --encoding            Detect encoding only
  --invisible           Find invisible/zero-width characters only
  --line-endings        Analyze line endings only
  --homoglyphs          Detect homoglyph characters only
  --scripts             Detect mixed Unicode scripts only
  --non-printable       Find non-printable bytes only

Output:
  -o, --output FORMAT   text (default) or json
  --no-color            Disable colored output
  --check               CI mode: exit 1 if issues found
```

## CI Integration

```yaml
# .github/workflows/text-audit.yml
- name: Check for text issues
  run: |
    python straudit.py --check src/ config/ README.md
```

Exit codes:
- `0` — Clean, no issues
- `1` — Issues found (BiDi attacks, mixed line endings)

## Comparison

| Feature | straudit | file | cat -v | chardet |
|---------|----------|------|--------|---------|
| Zero dependencies | ✅ | ✅ | ✅ | ❌ |
| Encoding detection | ✅ | ✅ | ❌ | ✅ |
| Invisible chars | ✅ | ❌ | partial | ❌ |
| BiDi attack detection | ✅ | ❌ | ❌ | ❌ |
| Homoglyphs | ✅ | ❌ | ❌ | ❌ |
| Mixed scripts | ✅ | ❌ | ❌ | ❌ |
| Line endings | ✅ | ❌ | ❌ | ❌ |
| BOM detection | ✅ | ✅ | ❌ | ❌ |
| JSON output | ✅ | ❌ | ❌ | ❌ |
| CI mode | ✅ | ❌ | ❌ | ❌ |
| Explain mode | ✅ | ❌ | ❌ | ❌ |

## License

MIT
