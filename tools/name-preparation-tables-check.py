"""Check reference/name-preparation-tables.mjs against an independent source.

Usage: python -I tools/name-preparation-tables-check.py

The nine tables are computed here from the Python standard library only (stringprep and unicodedata.ucd_3_2_0, which
follow RFC 3454 and Unicode 3.2), with the exceptions of RFC 4518 listed below one code point at a time. Neither the
generator tools/name-preparation-tables.mjs nor any RFC text is read. The committed tables are read by running node on
reference/name-preparation-tables.mjs and expanding its runs. The script compares the two code point by code point,
prints the Python version and, for each table, its count and the sha256 of its digest input, and exits nonzero on any
difference.

Digest input: the code points of a table in ascending order, one lower-case hexadecimal number per line, each line
ended by LF. For B2 each line is the source code point, then each code point of its mapping, separated by one space.
The node test reference/name-preparation-tables-independent.test.mjs pins these values.
"""
import hashlib
import json
import pathlib
import stringprep
import subprocess
import sys
import unicodedata

UCD = unicodedata.ucd_3_2_0
ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLES = ROOT / 'reference' / 'name-preparation-tables.mjs'
ALL = range(0x110000)

# RFC 4518 section 2.2: characters mapped to SPACE beyond Unicode 3.2 category Z.
SPACE_ADDED = [
    0x0009,  # RFC 4518 section 2.2: CHARACTER TABULATION
    0x000A,  # RFC 4518 section 2.2: LINE FEED
    0x000B,  # RFC 4518 section 2.2: LINE TABULATION
    0x000C,  # RFC 4518 section 2.2: FORM FEED
    0x000D,  # RFC 4518 section 2.2: CARRIAGE RETURN
    0x0085,  # RFC 4518 section 2.2: NEXT LINE
]
# RFC 4518 section 2.2: ZERO WIDTH SPACE (category Zs in Unicode 3.2) is mapped to nothing, not to SPACE.
SPACE_REMOVED = [
    0x200B,  # RFC 4518 section 2.2: ZERO WIDTH SPACE
]
# RFC 4518 section 2.2: characters mapped to nothing beyond Unicode 3.2 categories Cc and Cf.
NOTHING_ADDED = [
    0x00AD,  # RFC 4518 section 2.2: SOFT HYPHEN
    0x034F,  # RFC 4518 section 2.2: COMBINING GRAPHEME JOINER
    0x1806,  # RFC 4518 section 2.2: MONGOLIAN TODO SOFT HYPHEN
    0x180B,  # RFC 4518 section 2.2: MONGOLIAN FREE VARIATION SELECTOR ONE
    0x180C,  # RFC 4518 section 2.2: MONGOLIAN FREE VARIATION SELECTOR TWO
    0x180D,  # RFC 4518 section 2.2: MONGOLIAN FREE VARIATION SELECTOR THREE
    0x200B,  # RFC 4518 section 2.2: ZERO WIDTH SPACE
    0xFE00,  # RFC 4518 section 2.2 (FE00-FE0F, erratum 860): VARIATION SELECTOR-1
    0xFE01,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-2
    0xFE02,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-3
    0xFE03,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-4
    0xFE04,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-5
    0xFE05,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-6
    0xFE06,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-7
    0xFE07,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-8
    0xFE08,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-9
    0xFE09,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-10
    0xFE0A,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-11
    0xFE0B,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-12
    0xFE0C,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-13
    0xFE0D,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-14
    0xFE0E,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-15
    0xFE0F,  # RFC 4518 section 2.2 (erratum 860): VARIATION SELECTOR-16
    0xFFFC,  # RFC 4518 section 2.2: OBJECT REPLACEMENT CHARACTER
]
# RFC 4518 section 2.2: the control characters mapped to SPACE instead of to nothing.
NOTHING_REMOVED = [
    0x0009,  # RFC 4518 section 2.2: mapped to SPACE
    0x000A,  # RFC 4518 section 2.2: mapped to SPACE
    0x000B,  # RFC 4518 section 2.2: mapped to SPACE
    0x000C,  # RFC 4518 section 2.2: mapped to SPACE
    0x000D,  # RFC 4518 section 2.2: mapped to SPACE
    0x0085,  # RFC 4518 section 2.2: mapped to SPACE
]
# RFC 4518 Appendix A beyond Unicode 3.2 category M: 093E-094F is listed whole, and 094E, 094F are unassigned there.
COMBINING_ADDED = [
    0x094E,  # RFC 4518 Appendix A (range 093E-094F)
    0x094F,  # RFC 4518 Appendix A (range 093E-094F)
]
# RFC 4518 Appendix A lists 05BB-05BC and then 05BF, so HEBREW POINT METEG (category Mn) is not in it.
COMBINING_REMOVED = [
    0x05BD,  # RFC 4518 Appendix A (not listed)
]
# RFC 3454 table B.2 is case folding under Unicode 3.2. Python's map_table_b2 lower-cases these by its own, later Unicode
# version, so they are left out of the comparison (they are not A.1 code points; the A.1 ones are left out by rule).
B2_PYTHON_LATER_UNICODE = (
    [0x04C0, 0x2132, 0x2183]
    + [0x10A0, 0x10A1, 0x10A2, 0x10A3, 0x10A4, 0x10A5, 0x10A6, 0x10A7, 0x10A8, 0x10A9, 0x10AA, 0x10AB, 0x10AC, 0x10AD,
       0x10AE, 0x10AF, 0x10B0, 0x10B1, 0x10B2, 0x10B3, 0x10B4, 0x10B5, 0x10B6, 0x10B7, 0x10B8, 0x10B9, 0x10BA, 0x10BB,
       0x10BC, 0x10BD, 0x10BE, 0x10BF, 0x10C0, 0x10C1, 0x10C2, 0x10C3, 0x10C4, 0x10C5]
    + [0x13A0, 0x13A1, 0x13A2, 0x13A3, 0x13A4, 0x13A5, 0x13A6, 0x13A7, 0x13A8, 0x13A9, 0x13AA, 0x13AB, 0x13AC, 0x13AD,
       0x13AE, 0x13AF, 0x13B0, 0x13B1, 0x13B2, 0x13B3, 0x13B4, 0x13B5, 0x13B6, 0x13B7, 0x13B8, 0x13B9, 0x13BA, 0x13BB,
       0x13BC, 0x13BD, 0x13BE, 0x13BF, 0x13C0, 0x13C1, 0x13C2, 0x13C3, 0x13C4, 0x13C5, 0x13C6, 0x13C7, 0x13C8, 0x13C9,
       0x13CA, 0x13CB, 0x13CC, 0x13CD, 0x13CE, 0x13CF, 0x13D0, 0x13D1, 0x13D2, 0x13D3, 0x13D4, 0x13D5, 0x13D6, 0x13D7,
       0x13D8, 0x13D9, 0x13DA, 0x13DB, 0x13DC, 0x13DD, 0x13DE, 0x13DF, 0x13E0, 0x13E1, 0x13E2, 0x13E3, 0x13E4, 0x13E5,
       0x13E6, 0x13E7, 0x13E8, 0x13E9, 0x13EA, 0x13EB, 0x13EC, 0x13ED, 0x13EE, 0x13EF, 0x13F0, 0x13F1, 0x13F2, 0x13F3,
       0x13F4]
)


def category(cp):
    return UCD.category(chr(cp))


def independent():
    a1 = {cp for cp in ALL if stringprep.in_table_a1(chr(cp))}
    tables = {
        'NOTHING': ({cp for cp in ALL if category(cp) in ('Cc', 'Cf')} - set(NOTHING_REMOVED)) | set(NOTHING_ADDED),
        'SPACE': ({cp for cp in ALL if category(cp).startswith('Z')} - set(SPACE_REMOVED)) | set(SPACE_ADDED),
        'COMBINING': ({cp for cp in ALL if category(cp).startswith('M')} - set(COMBINING_REMOVED)) | set(COMBINING_ADDED),
        'A1': a1,
        'C3': {cp for cp in ALL if stringprep.in_table_c3(chr(cp))},
        'C4': {cp for cp in ALL if stringprep.in_table_c4(chr(cp))},
        'C5': {cp for cp in ALL if stringprep.in_table_c5(chr(cp))},
        'C8': {cp for cp in ALL if stringprep.in_table_c8(chr(cp))},
    }
    later = set(B2_PYTHON_LATER_UNICODE)
    b2 = {}
    for cp in ALL:
        if cp in a1 or cp in later or 0xD800 <= cp <= 0xDFFF:
            continue
        mapped = stringprep.map_table_b2(chr(cp))
        if mapped != chr(cp):
            b2[cp] = tuple(ord(c) for c in mapped)
    tables['B2'] = b2
    return tables


def committed():
    script = ('import * as T from ' + json.dumps(TABLES.as_uri()) + ';'
              'process.stdout.write(JSON.stringify(T));')
    out = subprocess.run(['node', '--input-type=module', '-e', script], capture_output=True, check=True, text=True).stdout
    raw = json.loads(out)
    tables = {}
    for name, runs in raw.items():
        if name == 'B2':
            tables[name] = {cp: tuple(mapping) for cp, mapping in runs}
        else:
            points = set()
            for first, last in runs:
                points.update(range(first, last + 1))
            tables[name] = points
    return tables


def digest_input(name, table):
    if name == 'B2':
        lines = [' '.join(format(x, 'x') for x in (cp, *table[cp])) for cp in sorted(table)]
    else:
        lines = [format(cp, 'x') for cp in sorted(table)]
    return ''.join(line + '\n' for line in lines).encode('ascii')


def main():
    print(f'python {sys.version.split()[0]}, unicodedata.ucd_3_2_0 {UCD.unidata_version}')
    ours, theirs = independent(), committed()
    failed = False
    if sorted(theirs) != sorted(ours):
        print(f'table names differ: {sorted(theirs)} against {sorted(ours)}')
        failed = True
    for name in ['NOTHING', 'SPACE', 'COMBINING', 'A1', 'B2', 'C3', 'C4', 'C5', 'C8']:
        a, b = ours[name], theirs.get(name, {} if name == 'B2' else set())
        if name == 'B2':
            diff = sorted(cp for cp in set(a) | set(b) if a.get(cp) != b.get(cp))
        else:
            diff = sorted(a ^ b)
        status = 'equal' if not diff else 'DIFFERENT at ' + ' '.join(format(cp, 'x') for cp in diff[:20])
        print(f'{name} count {len(a)} sha256 {hashlib.sha256(digest_input(name, a)).hexdigest()} {status}')
        failed = failed or bool(diff)
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
