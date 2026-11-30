"""Check customer route filters and anti-spoofing settings for Northlake Fiber.

FAKE DATA ONLY: this script just reads CSV files. It never connects to a
router, a network, or any internet service.

It reads four files from the data/ folder:
    customer_assignments.csv    which IP blocks each customer was given
                                (the "source of truth")
    customer_route_filters.csv  what Northlake's routers accept from each customer
    customer_bgp_routes.csv     what each customer actually announces to Northlake
    customer_interfaces.csv     anti-spoofing settings on each customer's router port

It does NOT read planted_problems.csv (the answer key). It finds every
problem by itself.

Three areas are checked for every customer:
    route filter    Is there a filter? Does it allow exactly the customer's own
                    blocks, no more and no less, at the right size?
    announcements   Is the customer announcing anything that isn't theirs?
                    If so, would the route filter stop it?
    anti-spoofing   Does the customer's router port have strict uRPF and a
                    source address filter that matches the customer's blocks?

Exit codes:
    0  no security problems found
    1  at least one security problem found
    2  an input file is missing or contains a bad row

How to run it (from the northlake-routing folder):
    python scripts/security_checks.py
    python scripts/security_checks.py --data-dir tests/fixtures/demo_with_problems
"""

import argparse
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# Reuse the CSV-reading helpers from the RPKI validator in the same folder.
from validator import DataError, parse_number, parse_prefix, read_rows, show_path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

ROUTE_FILTER = "route filter"
ANNOUNCEMENTS = "announcements"
ANTI_SPOOFING = "anti-spoofing"
AREAS = (ROUTE_FILTER, ANNOUNCEMENTS, ANTI_SPOOFING)

URPF_MODES = ("strict", "loose", "off")
SOURCE_FILTER_STATES = ("enabled", "disabled")


@dataclass
class Customer:
    customer_id: str
    name: str
    asn: int
    assigned: list = field(default_factory=list)   # IP blocks given to this customer

    def label(self):
        return f"{self.customer_id} {self.name}"


@dataclass(frozen=True)
class FilterEntry:
    prefix: object        # an IPv4Network or IPv6Network
    max_length: int


@dataclass(frozen=True)
class Interface:
    router: str
    interface: str
    urpf_mode: str
    source_filter: str
    allowed_sources: tuple


@dataclass(frozen=True)
class Problem:
    area: str
    text: str


# ---------------------------------------------------------------------------
# Reading the CSV files
# ---------------------------------------------------------------------------

def load_customers(path):
    """Read customer_assignments.csv into {customer_id: Customer}."""
    customers = {}
    for line_number, row in read_rows(path, ["customer_id", "customer_name", "customer_asn", "assigned_prefix"]):
        where = f"{path.name} line {line_number}"
        cid = row["customer_id"].strip()
        asn = parse_number(row["customer_asn"], where, "customer_asn", 0, 4_294_967_295)
        customer = customers.setdefault(cid, Customer(cid, row["customer_name"].strip(), asn))
        if customer.asn != asn:
            raise DataError(f"{where}: {cid} has two different ASNs ({customer.asn} and {asn})")
        customer.assigned.append(parse_prefix(row["assigned_prefix"], where))
    return customers


def known_customer(row, customers, where):
    cid = row["customer_id"].strip()
    if cid not in customers:
        raise DataError(f"{where}: customer_id {cid} is not in customer_assignments.csv")
    return cid


def load_filters(path, customers):
    """Read customer_route_filters.csv into {customer_id: [FilterEntry, ...]}."""
    filters = {cid: [] for cid in customers}
    for line_number, row in read_rows(path, ["customer_id", "allowed_prefix", "max_length"]):
        where = f"{path.name} line {line_number}"
        cid = known_customer(row, customers, where)
        prefix = parse_prefix(row["allowed_prefix"], where)
        max_length = parse_number(row["max_length"], where, "max_length",
                                  prefix.prefixlen, prefix.max_prefixlen)
        filters[cid].append(FilterEntry(prefix, max_length))
    return filters


def load_routes(path, customers):
    """Read customer_bgp_routes.csv into {customer_id: [prefix, ...]}."""
    routes = {cid: [] for cid in customers}
    for line_number, row in read_rows(path, ["customer_id", "prefix"]):
        where = f"{path.name} line {line_number}"
        cid = known_customer(row, customers, where)
        routes[cid].append(parse_prefix(row["prefix"], where))
    return routes


def load_interfaces(path, customers):
    """Read customer_interfaces.csv into {customer_id: [Interface, ...]}."""
    interfaces = {cid: [] for cid in customers}
    columns = ["router", "interface", "customer_id", "urpf_mode", "source_filter", "allowed_source_prefixes"]
    for line_number, row in read_rows(path, columns):
        where = f"{path.name} line {line_number}"
        cid = known_customer(row, customers, where)
        urpf_mode = row["urpf_mode"].strip().lower()
        if urpf_mode not in URPF_MODES:
            raise DataError(f"{where}: urpf_mode '{row['urpf_mode']}' must be one of {', '.join(URPF_MODES)}")
        source_filter = row["source_filter"].strip().lower()
        if source_filter not in SOURCE_FILTER_STATES:
            raise DataError(f"{where}: source_filter '{row['source_filter']}' must be enabled or disabled")
        # Several prefixes can be in one cell, separated by spaces.
        sources = tuple(parse_prefix(text, where) for text in row["allowed_source_prefixes"].split())
        interfaces[cid].append(Interface(row["router"].strip(), row["interface"].strip(),
                                         urpf_mode, source_filter, sources))
    return interfaces


# ---------------------------------------------------------------------------
# Small helpers for comparing IP blocks
# ---------------------------------------------------------------------------

def inside(prefix, block):
    """True if prefix fits inside block (and both are IPv4 or both are IPv6)."""
    return prefix.version == block.version and prefix.subnet_of(block)


def inside_any(prefix, blocks):
    return any(inside(prefix, block) for block in blocks)


def owner_of(prefix, customers):
    """Return the customer whose assigned block contains prefix, or None."""
    for customer in customers.values():
        if inside_any(prefix, customer.assigned):
            return customer
    return None


def ownership_text(prefix, customers):
    owner = owner_of(prefix, customers)
    if owner is None:
        return "which is not assigned to any customer"
    return f"which is assigned to {owner.label()}"


def filter_accepts(entries, prefix):
    """True if the route filter would let this prefix through."""
    return any(inside(prefix, e.prefix) and prefix.prefixlen <= e.max_length for e in entries)


def customer_may_announce(customer, prefix):
    """Customers may announce their own blocks, but not smaller pieces of them."""
    return any(inside(prefix, block) and prefix.prefixlen <= block.prefixlen
               for block in customer.assigned)


# ---------------------------------------------------------------------------
# The three checks
# ---------------------------------------------------------------------------

def check_route_filter(customer, entries, customers):
    if not entries:
        return [Problem(ROUTE_FILTER, "No route filter is configured, so Northlake would "
                                      "accept anything this customer announces.")]
    problems = []
    for block in customer.assigned:
        if not filter_accepts(entries, block):
            problems.append(Problem(ROUTE_FILTER, f"Filter is missing assigned block {block}, "
                                                  "so the customer's own route would be rejected."))
    for entry in entries:
        home_blocks = [b for b in customer.assigned if inside(entry.prefix, b)]
        if not home_blocks:
            problems.append(Problem(ROUTE_FILTER, f"Filter allows {entry.prefix}, "
                                                  f"{ownership_text(entry.prefix, customers)}."))
        elif entry.max_length > home_blocks[0].prefixlen:
            problems.append(Problem(ROUTE_FILTER, f"Filter entry {entry.prefix} allows pieces down to "
                                                  f"/{entry.max_length}, but should stop at "
                                                  f"/{home_blocks[0].prefixlen}."))
    return problems


def check_announcements(customer, routes, entries, customers):
    problems = []
    for prefix in routes:
        if customer_may_announce(customer, prefix):
            continue
        if inside_any(prefix, customer.assigned):
            what = f"Announces {prefix}, a smaller piece of its own block than allowed"
        else:
            what = f"Announces {prefix}, {ownership_text(prefix, customers)}"
        if not entries:
            outcome = "with no route filter, Northlake would ACCEPT it"
        elif filter_accepts(entries, prefix):
            outcome = "the route filter ACCEPTS it, so this route leak would get through"
        else:
            outcome = "the route filter blocks it"
        problems.append(Problem(ANNOUNCEMENTS, f"{what}; {outcome}."))
    return problems


def check_anti_spoofing(customer, interfaces, customers):
    if not interfaces:
        return [Problem(ANTI_SPOOFING, "No customer-facing interface is recorded, so anti-spoofing "
                                       "protection cannot be confirmed.")]
    problems = []
    for iface in interfaces:
        port = f"{iface.router} {iface.interface}"
        if iface.urpf_mode == "off":
            problems.append(Problem(ANTI_SPOOFING, f"{port}: uRPF is off."))
        elif iface.urpf_mode == "loose":
            problems.append(Problem(ANTI_SPOOFING, f"{port}: uRPF is in loose mode; "
                                                   "customer ports need strict mode."))
        if iface.source_filter == "disabled":
            problems.append(Problem(ANTI_SPOOFING, f"{port}: source address filter is disabled."))
            continue
        # The source filter should allow exactly the customer's own blocks.
        for source in iface.allowed_sources:
            if not inside_any(source, customer.assigned):
                problems.append(Problem(ANTI_SPOOFING, f"{port}: source filter allows {source}, "
                                                       f"{ownership_text(source, customers)}."))
        for block in customer.assigned:
            if not inside_any(block, iface.allowed_sources):
                problems.append(Problem(ANTI_SPOOFING, f"{port}: source filter does not allow {block}, "
                                                       "so the customer's real traffic from it would be dropped."))
    return problems


def check_customer(customer, filters, routes, interfaces, customers):
    entries = filters[customer.customer_id]
    return (check_route_filter(customer, entries, customers)
            + check_announcements(customer, routes[customer.customer_id], entries, customers)
            + check_anti_spoofing(customer, interfaces[customer.customer_id], customers))


# ---------------------------------------------------------------------------
# Printing the report
# ---------------------------------------------------------------------------

def print_report(customers, results):
    failed = [c for c in customers.values() if results[c.customer_id]]
    passed = [c for c in customers.values() if not results[c.customer_id]]

    print(f"FAILED customers ({len(failed)})")
    if not failed:
        print("  none")
    for customer in failed:
        print(f"  {customer.label()} (AS{customer.asn})")
        for problem in results[customer.customer_id]:
            print(f"     [{problem.area}] {problem.text}")
    print()

    print(f"PASSED customers ({len(passed)})")
    if not passed:
        print("  none")
    for start in range(0, len(passed), 3):
        print("  " + "".join(f"{c.label():<26}" for c in passed[start:start + 3]).rstrip())
    print()

    all_problems = [p for problems in results.values() for p in problems]
    by_area = Counter(p.area for p in all_problems)
    customers_by_area = Counter(area for problems in results.values()
                                for area in {p.area for p in problems})
    print("Summary")
    print("-------")
    print(f"  Customers checked  {len(customers):>3}")
    print(f"  Passed             {len(passed):>3}")
    print(f"  Failed             {len(failed):>3}")
    print()
    print("  Problems by area     problems  customers")
    for area in AREAS:
        print(f"    {area:<18} {by_area[area]:>8}  {customers_by_area[area]:>9}")
    print(f"    {'total':<18} {len(all_problems):>8}")
    print()
    return len(all_problems)


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Check fake customer route filters and anti-spoofing settings.")
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR,
                        help="folder that holds the CSV files (default: data/)")
    args = parser.parse_args(argv)
    paths = {name: args.data_dir / f"{name}.csv" for name in (
        "customer_assignments", "customer_route_filters", "customer_bgp_routes", "customer_interfaces")}

    print("Northlake Fiber - customer route filter and anti-spoofing checks")
    print("Fake data only. No routers or networks are contacted.")
    print()

    try:
        customers = load_customers(paths["customer_assignments"])
        filters = load_filters(paths["customer_route_filters"], customers)
        routes = load_routes(paths["customer_bgp_routes"], customers)
        interfaces = load_interfaces(paths["customer_interfaces"], customers)
    except DataError as error:
        print(f"ERROR: {error}")
        return 2

    print(f"Read {len(customers)} customers ({sum(len(c.assigned) for c in customers.values())} "
          f"assigned blocks) from {show_path(paths['customer_assignments'])}")
    print(f"Read {sum(map(len, filters.values()))} route filter entries from "
          f"{show_path(paths['customer_route_filters'])}")
    print(f"Read {sum(map(len, routes.values()))} customer BGP routes from "
          f"{show_path(paths['customer_bgp_routes'])}")
    print(f"Read {sum(map(len, interfaces.values()))} customer interfaces from "
          f"{show_path(paths['customer_interfaces'])}")
    print()

    results = {cid: check_customer(c, filters, routes, interfaces, customers)
               for cid, c in customers.items()}
    problem_count = print_report(customers, results)

    if problem_count:
        failed = sum(1 for problems in results.values() if problems)
        print(f"Result: FAIL - {problem_count} security problem(s) found "
              f"for {failed} customer(s) (exit code 1)")
        return 1
    print("Result: PASS - no security problems found (exit code 0)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
