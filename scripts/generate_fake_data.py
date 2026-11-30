"""Create fake BGP, ROA, route filter and anti-spoofing data for Northlake Fiber.

This script uses FAKE DATA ONLY. It never connects to a real router or network.
- Every IP address comes from ranges reserved for documentation and examples.
- Every customer network number (ASN) comes from the private-use range.

Northlake Fiber has 60 business customers. Each customer owns 3 or 4 IP
blocks (200 in total), and each block has one ROA and one announcement.

It can make two different sets of data:

    clean   The normal configuration, with NO problems. Written to data/.
            This is what the GitHub workflow checks on every pull request.

    demo    The same customers with intentional problems, for demonstrations
            and tests. Written to tests/fixtures/demo_with_problems/.
              - announcements.csv: 160 valid, 20 wrong origin AS, 20 too long
              - 12 customers with route filter or anti-spoofing problems
              - planted_problems.csv: the answer key for those 12

Files it writes:
    announcements.csv            200 BGP announcements
    roas.csv                     200 ROA records
    customer_assignments.csv     which IP blocks each customer was given
    customer_route_filters.csv   what Northlake's routers accept from each customer
    customer_bgp_routes.csv      what each customer actually announces to Northlake
    customer_interfaces.csv      anti-spoofing settings on each customer's router port
    planted_problems.csv         (demo only) answer key; the checks never read it

There is no randomness, so the same mode always gives exactly the same files.
To protect your edits, it will not replace existing files unless you add --force.

How to run it (from the northlake-routing folder):
    python scripts/generate_fake_data.py clean
    python scripts/generate_fake_data.py demo
    python scripts/generate_fake_data.py clean --output some/other/folder --force

The GitHub workflow never runs this script: it checks the files as they are
in the pull request.
"""

import argparse
import csv
import ipaddress
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = {
    "clean": PROJECT_DIR / "data",
    "demo": PROJECT_DIR / "tests" / "fixtures" / "demo_with_problems",
}

# Number of business customers Northlake Fiber has.
CUSTOMER_COUNT = 60

# How many announcements to create in each group, for each mode (200 in total).
ANNOUNCEMENT_GROUPS = {
    "clean": {"valid": 200, "wrong_origin": 0, "too_long": 0},
    "demo": {"valid": 160, "wrong_origin": 20, "too_long": 20},
}

# IP ranges reserved for documentation, so they never belong to anyone real.
IPV4_RANGES = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]  # RFC 5737
IPV6_RANGE = "2001:db8::/32"                                        # RFC 3849

# Size of each IP block, and the smallest piece the ROA allows.
IPV4_BLOCK_SIZE = 28   # a /28 is 16 IPv4 addresses
IPV6_BLOCK_SIZE = 48   # a /48 is a common size for one IPv6 customer site

# For the "too_long" group, announce a piece smaller than the ROA allows.
IPV4_TOO_LONG_SIZE = 29
IPV6_TOO_LONG_SIZE = 56

# Customer ASNs start here. 64512-65534 is the private-use range (RFC 6996).
FIRST_CUSTOMER_ASN = 64512

# "Wrong" origin ASNs come from the documentation range (RFC 5398), so they
# are easy to spot. 64500 is skipped because Northlake Fiber itself uses it.
WRONG_ASNS = [asn for asn in range(64496, 64512) if asn != 64500] + list(range(65536, 65552))

# Customer names are built by combining one word from each list.
# 12 x 5 = 60 different names.
NAME_WORDS = [
    "Alder", "Aspen", "Beacon", "Bluebird", "Brookside", "Copper",
    "Crescent", "Driftwood", "Granite", "Harbor", "Juniper", "Willow",
]
BUSINESS_TYPES = ["Bakery", "Clinic", "Hardware", "Law Office", "Dental"]

# One block that is NOT given to any customer (used for one planted problem).
UNASSIGNED_BLOCK = ipaddress.ip_network("2001:db8:ffff::/48")

# Problems put in on purpose (demo mode only), so we can show the checks
# catch them. Every other customer is set up correctly.
PLANTED_PROBLEMS = {
    5:  ("route filter", "No route filter is configured at all."),
    10: ("route filter", "Route filter is missing one of the customer's own blocks."),
    15: ("route filter + announcements",
         "Route filter allows customer 16's block, and customer 15 announces it (route leak)."),
    20: ("route filter", "Route filter max length is too loose (allows pieces down to /32)."),
    25: ("announcements", "Announces customer 26's block (the route filter blocks it)."),
    30: ("announcements", "Announces a smaller piece of its own block than allowed (the filter blocks it)."),
    35: ("announcements", "Announces a block that is not assigned to anyone (the filter blocks it)."),
    40: ("anti-spoofing", "uRPF is off and the source address filter is disabled."),
    45: ("anti-spoofing", "uRPF is in loose mode instead of strict mode."),
    50: ("anti-spoofing", "Source address filter also allows customer 51's block."),
    55: ("anti-spoofing", "Source address filter is missing one of the customer's own blocks."),
    60: ("anti-spoofing", "No customer-facing interface is recorded for this customer."),
}


def customer_name(customer_number):
    """Return a fake business name for customer number 1 to 60."""
    word = NAME_WORDS[(customer_number - 1) % len(NAME_WORDS)]
    business = BUSINESS_TYPES[(customer_number - 1) // len(NAME_WORDS)]
    return f"{word} {business}"


def customer_id(customer_number):
    return f"C{customer_number:02d}"


def customer_for(announcement_number):
    """Hand out IP blocks to customers in turn: 1, 2, ... 60, 1, 2, ...

    With 200 blocks and 60 customers, customers 1-20 get 4 blocks each
    and customers 21-60 get 3 blocks each.
    """
    return (announcement_number - 1) % CUSTOMER_COUNT + 1


def scenario_for(announcement_number, groups):
    """Decide which group an announcement number belongs to."""
    if announcement_number <= groups["valid"]:
        return "valid"
    if announcement_number <= groups["valid"] + groups["wrong_origin"]:
        return "wrong_origin"
    return "too_long"


def smaller_piece(block):
    """A piece of the block that is too small: /28 -> /29, /48 -> /56."""
    extra_bits = 1 if block.version == 4 else 8
    return next(block.subnets(prefixlen_diff=extra_bits))


# ---------------------------------------------------------------------------
# RPKI data: announcements and ROAs
# ---------------------------------------------------------------------------

def build_rpki_rows(groups):
    """Build the ROA rows and the announcement rows."""
    # All the /28 blocks inside the three IPv4 documentation ranges (48 in total).
    ipv4_blocks = iter(
        block
        for big_range in IPV4_RANGES
        for block in ipaddress.ip_network(big_range).subnets(new_prefix=IPV4_BLOCK_SIZE)
    )
    # The /48 blocks inside the IPv6 documentation range (handed out one by one).
    ipv6_blocks = ipaddress.ip_network(IPV6_RANGE).subnets(new_prefix=IPV6_BLOCK_SIZE)

    total = sum(groups.values())
    roa_rows = []
    announcement_rows = []
    wrong_asn_index = 0

    for number in range(1, total + 1):
        customer_number = customer_for(number)
        name = customer_name(customer_number)
        customer_asn = FIRST_CUSTOMER_ASN + customer_number - 1

        # Every 5th block is IPv4 (40 in total); the rest are IPv6.
        if number % 5 == 0:
            block = next(ipv4_blocks)
            too_long_size = IPV4_TOO_LONG_SIZE
        else:
            block = next(ipv6_blocks)
            too_long_size = IPV6_TOO_LONG_SIZE

        # The ROA: this customer may announce this block, down to its own size.
        roa_id = f"R{number:03d}"
        max_length = block.prefixlen
        roa_rows.append({
            "roa_id": roa_id,
            "customer_name": name,
            "prefix": str(block),
            "origin_asn": customer_asn,
            "max_length": max_length,
        })

        # The announcement: start with a correct one, then break it if needed.
        scenario = scenario_for(number, groups)
        announced_prefix = block
        origin_asn = customer_asn

        if scenario == "wrong_origin":
            origin_asn = WRONG_ASNS[wrong_asn_index]
            wrong_asn_index += 1
        elif scenario == "too_long":
            # Take the first smaller piece of the block, e.g. /28 -> /29.
            announced_prefix = next(block.subnets(new_prefix=too_long_size))

        announcement_rows.append({
            "announcement_id": f"A{number:03d}",
            "scenario": scenario,
            "customer_name": name,
            "prefix": str(announced_prefix),
            "origin_asn": origin_asn,
            "roa_id": roa_id,
            "roa_prefix": str(block),
            "roa_origin_asn": customer_asn,
            "roa_max_length": max_length,
            "expected_rpki_result": "Valid" if scenario == "valid" else "Invalid",
        })

    return roa_rows, announcement_rows


# ---------------------------------------------------------------------------
# Security data: route filters and anti-spoofing
# ---------------------------------------------------------------------------

def build_security_rows(roa_rows, with_problems):
    """Build the route filter and anti-spoofing data for all 60 customers."""
    # Collect each customer's blocks, in order. The ROA rows already say
    # which customer owns which block.
    blocks = {n: [] for n in range(1, CUSTOMER_COUNT + 1)}
    for row in roa_rows:
        number = row["origin_asn"] - FIRST_CUSTOMER_ASN + 1
        blocks[number].append(ipaddress.ip_network(row["prefix"]))

    assignments, filters, routes, interfaces, planted = [], [], [], [], []

    for number in range(1, CUSTOMER_COUNT + 1):
        cid = customer_id(number)
        name = customer_name(number)
        asn = FIRST_CUSTOMER_ASN + number - 1
        own = blocks[number]
        who = {"customer_id": cid, "customer_name": name}
        # Which planted problem (if any) this customer gets. None = all correct.
        problem = number if with_problems and number in PLANTED_PROBLEMS else None

        # 1. Assignments: the "source of truth" for who owns what.
        for block in own:
            assignments.append({**who, "customer_asn": asn, "assigned_prefix": str(block)})

        # 2. Route filter: by default, exactly the customer's own blocks.
        filter_entries = [(block, block.prefixlen) for block in own]
        if problem == 5:
            filter_entries = []
        elif problem == 10:
            filter_entries = filter_entries[:-1]
        elif problem == 15:
            filter_entries.append((blocks[16][0], blocks[16][0].prefixlen))
        elif problem == 20:
            filter_entries[0] = (own[0], own[0].max_prefixlen)
        for block, max_length in filter_entries:
            filters.append({**who, "allowed_prefix": str(block), "max_length": max_length})

        # 3. BGP routes: by default, the customer announces its own blocks.
        announced = list(own)
        if problem == 15:
            announced.append(blocks[16][0])
        elif problem == 25:
            announced.append(blocks[26][0])
        elif problem == 30:
            announced.append(smaller_piece(own[0]))
        elif problem == 35:
            announced.append(UNASSIGNED_BLOCK)
        for prefix in announced:
            routes.append({**who, "prefix": str(prefix)})

        # 4. Interface: by default, strict uRPF and a source filter that
        #    allows exactly the customer's own blocks.
        urpf_mode, source_filter, sources = "strict", "enabled", list(own)
        if problem == 40:
            urpf_mode, source_filter = "off", "disabled"
        elif problem == 45:
            urpf_mode = "loose"
        elif problem == 50:
            sources.append(blocks[51][0])
        elif problem == 55:
            sources = sources[:-1]
        if problem != 60:
            interfaces.append({
                "router": f"nlf-edge-{(number - 1) // 10 + 1:02d}",
                "interface": f"port-{(number - 1) % 10 + 1}",
                **who,
                "urpf_mode": urpf_mode,
                "source_filter": source_filter,
                # Several prefixes in one cell, separated by spaces.
                "allowed_source_prefixes": " ".join(str(p) for p in sources),
            })

        if problem:
            area, text = PLANTED_PROBLEMS[problem]
            planted.append({**who, "check_area": area, "planted_problem": text})

    return assignments, filters, routes, interfaces, planted


# ---------------------------------------------------------------------------
# Writing the files
# ---------------------------------------------------------------------------

def build_files(mode):
    """Return {file name: rows} for the chosen mode ("clean" or "demo")."""
    roa_rows, announcement_rows = build_rpki_rows(ANNOUNCEMENT_GROUPS[mode])
    assignments, filters, routes, interfaces, planted = build_security_rows(
        roa_rows, with_problems=(mode == "demo"))
    files = {
        "announcements.csv": announcement_rows,
        "roas.csv": roa_rows,
        "customer_assignments.csv": assignments,
        "customer_route_filters.csv": filters,
        "customer_bgp_routes.csv": routes,
        "customer_interfaces.csv": interfaces,
    }
    if mode == "demo":
        files["planted_problems.csv"] = planted
    return files


def write_csv(path, rows):
    """Write a list of rows to a CSV file, with column headings on the first line."""
    with open(path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create fake Northlake Fiber network data.")
    parser.add_argument("mode", choices=["clean", "demo"],
                        help="clean = no problems (data/); demo = intentional problems (test fixture)")
    parser.add_argument("--output", type=Path,
                        help="folder to write to (default: data/ for clean, "
                             "tests/fixtures/demo_with_problems/ for demo)")
    parser.add_argument("--force", action="store_true",
                        help="replace files that already exist")
    args = parser.parse_args(argv)

    output = args.output or DEFAULT_OUTPUT[args.mode]
    files = build_files(args.mode)

    existing = [name for name in files if (output / name).exists()]
    if existing and not args.force:
        print(f"Not writing anything: these files already exist in {output}:")
        for name in existing:
            print(f"  {name}")
        print("Add --force if you really want to replace them.")
        return 1

    output.mkdir(parents=True, exist_ok=True)
    for name, rows in files.items():
        write_csv(output / name, rows)
        print(f"Wrote {len(rows):>3} rows to {name}")
    print(f"Mode: {args.mode}. Folder: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
