"""Check BGP announcements against ROA records (RPKI route origin validation).

FAKE DATA ONLY: this script just reads two CSV files. It never connects to a
router, a network, or any internet service.

For each announcement, the result is one of:
    Valid      At least one ROA covers the prefix, has the same origin AS,
               and allows a prefix this long.
    Invalid    One or more ROAs cover the prefix, but none of them match.
    Not Found  No ROA covers the prefix at all.

These are the rules from RFC 6811. The script works out every result itself,
using only the prefix and origin_asn of each announcement. It never reads the
expected_rpki_result column.

Exit codes (a number the script hands back when it finishes):
    0  no Invalid announcements were found
    1  at least one Invalid announcement was found
    2  an input file is missing or contains a bad row

How to run it (from the northlake-routing folder):
    python scripts/validator.py
    python scripts/validator.py --show-all     (also list the Valid ones)
    python scripts/validator.py --data-dir tests/fixtures/demo_with_problems
"""

import argparse
import csv
import ipaddress
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

# The data/ folder, found relative to this script's own location.
DATA_DIR = Path(__file__).resolve().parent.parent / "data"

VALID = "Valid"
INVALID = "Invalid"
NOT_FOUND = "Not Found"

# Short labels for the two kinds of problem, used in the summary.
WRONG_ORIGIN = "wrong origin AS"
TOO_LONG = "prefix longer than max length"

HIGHEST_ASN = 4_294_967_295  # AS numbers are 32-bit


class DataError(Exception):
    """Raised when an input file is missing or has a bad row."""


@dataclass(frozen=True)
class Roa:
    roa_id: str
    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    origin_asn: int
    max_length: int


@dataclass(frozen=True)
class Announcement:
    announcement_id: str
    customer_name: str
    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    origin_asn: int


@dataclass
class Outcome:
    announcement: Announcement
    result: str               # Valid, Invalid or Not Found
    reasons: list[str]        # plain-English explanation lines
    problem_kinds: set[str]   # WRONG_ORIGIN and/or TOO_LONG (for Invalid)


# ---------------------------------------------------------------------------
# Reading the CSV files
# ---------------------------------------------------------------------------

def read_rows(path, required_columns):
    """Read a CSV file and return (line_number, row) pairs.

    Stops with a DataError if the file or a needed column is missing.
    """
    if not path.is_file():
        raise DataError(f"File not found: {path}")
    with open(path, newline="", encoding="utf-8-sig") as csv_file:
        reader = csv.DictReader(csv_file)
        missing = [c for c in required_columns if c not in (reader.fieldnames or [])]
        if missing:
            raise DataError(f"{path.name} is missing column(s): {', '.join(missing)}")
        # Line 1 is the headings, so the first data row is line 2.
        return [(line_number, row) for line_number, row in enumerate(reader, start=2)]


def parse_prefix(text, where):
    """Turn text like '192.0.2.0/28' or '2001:db8::/48' into a network object."""
    try:
        return ipaddress.ip_network(text.strip(), strict=True)
    except ValueError:
        raise DataError(f"{where}: '{text}' is not a valid IP prefix") from None


def parse_number(text, where, column, lowest, highest):
    """Turn text into a whole number and make sure it is in range."""
    try:
        value = int(text.strip())
    except ValueError:
        raise DataError(f"{where}: {column} '{text}' is not a whole number") from None
    if not lowest <= value <= highest:
        raise DataError(f"{where}: {column} {value} must be between {lowest} and {highest}")
    return value


def load_roas(path):
    roas = []
    for line_number, row in read_rows(path, ["roa_id", "prefix", "origin_asn", "max_length"]):
        where = f"{path.name} line {line_number}"
        prefix = parse_prefix(row["prefix"], where)
        roas.append(Roa(
            roa_id=row["roa_id"].strip(),
            prefix=prefix,
            origin_asn=parse_number(row["origin_asn"], where, "origin_asn", 0, HIGHEST_ASN),
            # Max length can't be shorter than the ROA's own prefix, or longer
            # than the biggest possible prefix (/32 for IPv4, /128 for IPv6).
            max_length=parse_number(row["max_length"], where, "max_length",
                                    prefix.prefixlen, prefix.max_prefixlen),
        ))
    return roas


def load_announcements(path):
    announcements = []
    for line_number, row in read_rows(path, ["announcement_id", "prefix", "origin_asn"]):
        where = f"{path.name} line {line_number}"
        announcements.append(Announcement(
            announcement_id=row["announcement_id"].strip(),
            customer_name=(row.get("customer_name") or "").strip(),
            prefix=parse_prefix(row["prefix"], where),
            origin_asn=parse_number(row["origin_asn"], where, "origin_asn", 0, HIGHEST_ASN),
        ))
    return announcements


# ---------------------------------------------------------------------------
# The RPKI check
# ---------------------------------------------------------------------------

def covers(roa, prefix):
    """True if the ROA's block contains the announced prefix.

    An IPv4 ROA can only cover an IPv4 prefix, and IPv6 only IPv6.
    """
    return roa.prefix.version == prefix.version and prefix.subnet_of(roa.prefix)


def validate(announcement, roas):
    """Work out Valid / Invalid / Not Found for one announcement."""
    covering_roas = [roa for roa in roas if covers(roa, announcement.prefix)]

    if not covering_roas:
        return Outcome(announcement, NOT_FOUND, ["No ROA covers this prefix."], set())

    # Look at EVERY covering ROA before deciding.
    matching_roas = []
    reasons = []
    problem_kinds = set()

    for roa in covering_roas:
        problems = []
        if roa.origin_asn == 0:
            # AS0 in a ROA means "nobody should announce this", so it never matches.
            problems.append("the ROA is for AS0, which means this block should not be announced")
            problem_kinds.add(WRONG_ORIGIN)
        elif announcement.origin_asn != roa.origin_asn:
            problems.append(f"announced by AS{announcement.origin_asn}, "
                            f"but the ROA only allows AS{roa.origin_asn}")
            problem_kinds.add(WRONG_ORIGIN)
        if announcement.prefix.prefixlen > roa.max_length:
            problems.append(f"prefix length /{announcement.prefix.prefixlen} is longer "
                            f"than the ROA max length /{roa.max_length}")
            problem_kinds.add(TOO_LONG)

        if problems:
            reasons.append(f"ROA {roa.roa_id} ({roa.prefix}): " + "; ".join(problems) + ".")
        else:
            matching_roas.append(roa)

    if matching_roas:
        ids = ", ".join(roa.roa_id for roa in matching_roas)
        return Outcome(announcement, VALID, [f"Matches ROA {ids}."], set())

    return Outcome(announcement, INVALID, reasons, problem_kinds)


# ---------------------------------------------------------------------------
# Printing the report
# ---------------------------------------------------------------------------

def show_path(path):
    """Show a path relative to the current folder when possible (shorter)."""
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def print_outcome(outcome):
    a = outcome.announcement
    print(f"  {a.announcement_id:<6} {str(a.prefix):<20} AS{a.origin_asn:<11} {a.customer_name}")
    for reason in outcome.reasons:
        print(f"         - {reason}")


def print_group(title, outcomes):
    print(f"{title} ({len(outcomes)})")
    if not outcomes:
        print("  none")
    for outcome in outcomes:
        print_outcome(outcome)
    print()


def print_summary(outcomes):
    results = Counter(o.result for o in outcomes)
    print("Summary")
    print("-------")
    for result in (VALID, INVALID, NOT_FOUND):
        print(f"  {result:<10} {results[result]:>4}")
    print(f"  {'Total':<10} {len(outcomes):>4}")
    print()

    print("By IP version")
    for version in (4, 6):
        group = [o for o in outcomes if o.announcement.prefix.version == version]
        counts = Counter(o.result for o in group)
        print(f"  IPv{version}: {len(group):>3} announcements  "
              f"(Valid {counts[VALID]}, Invalid {counts[INVALID]}, Not Found {counts[NOT_FOUND]})")
    print()

    invalid = [o for o in outcomes if o.result == INVALID]
    if invalid:
        print("Why the Invalid ones failed")
        reason_counts = Counter(" + ".join(sorted(o.problem_kinds)) for o in invalid)
        width = max(len(reason) for reason in reason_counts)
        for reason, count in reason_counts.most_common():
            print(f"  {reason:<{width}}  {count:>4}")
        print()


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Check fake BGP announcements against fake ROA records.")
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR,
                        help="folder that holds announcements.csv and roas.csv (default: data/)")
    parser.add_argument("--announcements", type=Path,
                        help="announcements CSV file (default: <data-dir>/announcements.csv)")
    parser.add_argument("--roas", type=Path,
                        help="ROA CSV file (default: <data-dir>/roas.csv)")
    parser.add_argument("--show-all", action="store_true",
                        help="also list every Valid announcement")
    args = parser.parse_args(argv)
    args.announcements = args.announcements or args.data_dir / "announcements.csv"
    args.roas = args.roas or args.data_dir / "roas.csv"

    print("Northlake Fiber - RPKI route origin validation")
    print("Fake data only. No routers or networks are contacted.")
    print()

    try:
        roas = load_roas(args.roas)
        announcements = load_announcements(args.announcements)
    except DataError as error:
        print(f"ERROR: {error}")
        return 2

    print(f"Read {len(roas)} ROA records from {show_path(args.roas)}")
    print(f"Read {len(announcements)} announcements from {show_path(args.announcements)}")
    print()

    outcomes = [validate(a, roas) for a in announcements]

    if args.show_all:
        print_group("VALID announcements", [o for o in outcomes if o.result == VALID])
    print_group("INVALID announcements", [o for o in outcomes if o.result == INVALID])
    print_group("NOT FOUND announcements", [o for o in outcomes if o.result == NOT_FOUND])
    print_summary(outcomes)

    invalid_count = sum(o.result == INVALID for o in outcomes)
    if invalid_count:
        print(f"Result: FAIL - {invalid_count} invalid announcement(s) found (exit code 1)")
        return 1
    print("Result: PASS - no invalid announcements found (exit code 0)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
