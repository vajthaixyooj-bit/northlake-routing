"""Tests for scripts/security_checks.py (route filters and anti-spoofing).

Each test starts from a small CLEAN fake dataset with three customers, breaks
one thing on purpose, and checks that the script notices. The files are
written to a temporary folder (pytest's tmp_path). The last test uses the
demonstration fixture with its 12 intentional problems
(tests/fixtures/demo_with_problems/). No test reads the clean configuration
in data/.
"""

import csv
from pathlib import Path

import pytest

import security_checks as sc

DEMO_DIR = Path(__file__).resolve().parent / "fixtures" / "demo_with_problems"

FILES = {
    "customer_assignments": ["customer_id", "customer_name", "customer_asn", "assigned_prefix"],
    "customer_route_filters": ["customer_id", "customer_name", "allowed_prefix", "max_length"],
    "customer_bgp_routes": ["customer_id", "customer_name", "prefix"],
    "customer_interfaces": ["router", "interface", "customer_id", "customer_name",
                            "urpf_mode", "source_filter", "allowed_source_prefixes"],
}

# Three fake customers. C01 has one IPv4 and one IPv6 block.
CUSTOMERS = {
    "C01": ("Alder Bakery", 64512, ["192.0.2.0/28", "2001:db8:1::/48"]),
    "C02": ("Aspen Clinic", 64513, ["2001:db8:2::/48"]),
    "C03": ("Beacon Dental", 64514, ["198.51.100.0/28"]),
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def clean_data():
    """Return a dataset where every customer is set up correctly."""
    data = {name: [] for name in FILES}
    for port, (cid, (name, asn, blocks)) in enumerate(CUSTOMERS.items(), start=1):
        for block in blocks:
            length = block.split("/")[1]
            data["customer_assignments"].append([cid, name, asn, block])
            data["customer_route_filters"].append([cid, name, block, length])
            data["customer_bgp_routes"].append([cid, name, block])
        data["customer_interfaces"].append(
            ["nlf-edge-01", f"port-{port}", cid, name, "strict", "enabled", " ".join(blocks)])
    return data


def write_data(folder, data):
    for name, headings in FILES.items():
        with open(folder / f"{name}.csv", "w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(headings)
            writer.writerows(data[name])
    return folder


def problems_for(folder, customer_id):
    """Load the files in folder and return the problems found for one customer."""
    customers = sc.load_customers(folder / "customer_assignments.csv")
    filters = sc.load_filters(folder / "customer_route_filters.csv", customers)
    routes = sc.load_routes(folder / "customer_bgp_routes.csv", customers)
    interfaces = sc.load_interfaces(folder / "customer_interfaces.csv", customers)
    return sc.check_customer(customers[customer_id], filters, routes, interfaces, customers)


def only_problem(folder, customer_id):
    """Check the customer has exactly one problem, and return it."""
    problems = problems_for(folder, customer_id)
    assert len(problems) == 1, problems
    return problems[0]


def rows_without(rows, customer_id, column_index):
    return [row for row in rows if row[column_index] != customer_id]


def set_interface(data, customer_id, **changes):
    columns = FILES["customer_interfaces"]
    for row in data["customer_interfaces"]:
        if row[2] == customer_id:
            for column, value in changes.items():
                row[columns.index(column)] = value


# ---------------------------------------------------------------------------
# Clean data
# ---------------------------------------------------------------------------

def test_clean_data_has_no_problems(tmp_path, capsys):
    write_data(tmp_path, clean_data())
    for cid in CUSTOMERS:
        assert problems_for(tmp_path, cid) == []
    assert sc.main(["--data-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "FAILED customers (0)" in out
    assert "PASSED customers (3)" in out
    assert "Result: PASS" in out


# ---------------------------------------------------------------------------
# Missing or incorrect route filters
# ---------------------------------------------------------------------------

def test_missing_route_filter(tmp_path):
    data = clean_data()
    data["customer_route_filters"] = rows_without(data["customer_route_filters"], "C02", 0)
    problem = only_problem(write_data(tmp_path, data), "C02")
    assert problem.area == sc.ROUTE_FILTER
    assert "No route filter is configured" in problem.text


def test_route_filter_missing_an_assigned_block(tmp_path):
    data = clean_data()
    data["customer_route_filters"].remove(["C01", "Alder Bakery", "2001:db8:1::/48", "48"])
    problem = only_problem(write_data(tmp_path, data), "C01")
    assert problem.area == sc.ROUTE_FILTER
    assert "missing assigned block 2001:db8:1::/48" in problem.text


def test_route_filter_allows_another_customers_block(tmp_path):
    data = clean_data()
    data["customer_route_filters"].append(["C01", "Alder Bakery", "2001:db8:2::/48", "48"])
    problem = only_problem(write_data(tmp_path, data), "C01")
    assert problem.area == sc.ROUTE_FILTER
    assert "allows 2001:db8:2::/48, which is assigned to C02 Aspen Clinic" in problem.text


def test_route_filter_allows_unassigned_block(tmp_path):
    data = clean_data()
    data["customer_route_filters"].append(["C01", "Alder Bakery", "203.0.113.0/24", "24"])
    problem = only_problem(write_data(tmp_path, data), "C01")
    assert "not assigned to any customer" in problem.text


def test_route_filter_max_length_too_loose(tmp_path):
    data = clean_data()
    data["customer_route_filters"][0][3] = "32"     # C01's 192.0.2.0/28 entry
    problem = only_problem(write_data(tmp_path, data), "C01")
    assert problem.area == sc.ROUTE_FILTER
    assert "allows pieces down to /32, but should stop at /28" in problem.text


# ---------------------------------------------------------------------------
# Unauthorized customer announcements
# ---------------------------------------------------------------------------

def test_announcing_another_customers_block_is_caught_and_blocked(tmp_path):
    data = clean_data()
    data["customer_bgp_routes"].append(["C03", "Beacon Dental", "2001:db8:2::/48"])
    problem = only_problem(write_data(tmp_path, data), "C03")
    assert problem.area == sc.ANNOUNCEMENTS
    assert "assigned to C02 Aspen Clinic" in problem.text
    assert "the route filter blocks it" in problem.text


def test_route_leak_when_filter_also_allows_it(tmp_path):
    data = clean_data()
    data["customer_route_filters"].append(["C03", "Beacon Dental", "2001:db8:2::/48", "48"])
    data["customer_bgp_routes"].append(["C03", "Beacon Dental", "2001:db8:2::/48"])
    problems = problems_for(write_data(tmp_path, data), "C03")
    assert {p.area for p in problems} == {sc.ROUTE_FILTER, sc.ANNOUNCEMENTS}
    leak = next(p for p in problems if p.area == sc.ANNOUNCEMENTS)
    assert "ACCEPTS it, so this route leak would get through" in leak.text


def test_unauthorized_announcement_with_no_filter_would_be_accepted(tmp_path):
    data = clean_data()
    data["customer_route_filters"] = rows_without(data["customer_route_filters"], "C03", 0)
    data["customer_bgp_routes"].append(["C03", "Beacon Dental", "203.0.113.0/24"])
    problems = problems_for(write_data(tmp_path, data), "C03")
    assert len(problems) == 2
    assert "with no route filter, Northlake would ACCEPT it" in problems[1].text


def test_announcing_too_small_a_piece_of_own_block(tmp_path):
    data = clean_data()
    data["customer_bgp_routes"].append(["C03", "Beacon Dental", "198.51.100.0/29"])
    problem = only_problem(write_data(tmp_path, data), "C03")
    assert "a smaller piece of its own block than allowed" in problem.text


def test_announcing_unassigned_block(tmp_path):
    data = clean_data()
    data["customer_bgp_routes"].append(["C02", "Aspen Clinic", "2001:db8:ffff::/48"])
    problem = only_problem(write_data(tmp_path, data), "C02")
    assert "not assigned to any customer" in problem.text


# ---------------------------------------------------------------------------
# Missing anti-spoofing protection
# ---------------------------------------------------------------------------

def test_urpf_off(tmp_path):
    data = clean_data()
    set_interface(data, "C02", urpf_mode="off")
    problem = only_problem(write_data(tmp_path, data), "C02")
    assert problem.area == sc.ANTI_SPOOFING
    assert "uRPF is off" in problem.text


def test_urpf_loose(tmp_path):
    data = clean_data()
    set_interface(data, "C02", urpf_mode="loose")
    assert "loose mode" in only_problem(write_data(tmp_path, data), "C02").text


def test_source_filter_disabled(tmp_path):
    data = clean_data()
    set_interface(data, "C02", source_filter="disabled")
    assert "source address filter is disabled" in only_problem(write_data(tmp_path, data), "C02").text


def test_no_protection_at_all_reports_both_problems(tmp_path):
    data = clean_data()
    set_interface(data, "C02", urpf_mode="off", source_filter="disabled")
    problems = problems_for(write_data(tmp_path, data), "C02")
    assert len(problems) == 2


def test_missing_interface(tmp_path):
    data = clean_data()
    data["customer_interfaces"] = rows_without(data["customer_interfaces"], "C03", 2)
    problem = only_problem(write_data(tmp_path, data), "C03")
    assert problem.area == sc.ANTI_SPOOFING
    assert "No customer-facing interface is recorded" in problem.text


# ---------------------------------------------------------------------------
# Incorrect source address filters
# ---------------------------------------------------------------------------

def test_source_filter_allows_another_customers_block(tmp_path):
    data = clean_data()
    set_interface(data, "C03", allowed_source_prefixes="198.51.100.0/28 2001:db8:2::/48")
    problem = only_problem(write_data(tmp_path, data), "C03")
    assert "source filter allows 2001:db8:2::/48, which is assigned to C02 Aspen Clinic" in problem.text


def test_source_filter_missing_an_assigned_block(tmp_path):
    data = clean_data()
    set_interface(data, "C01", allowed_source_prefixes="192.0.2.0/28")
    problem = only_problem(write_data(tmp_path, data), "C01")
    assert "does not allow 2001:db8:1::/48" in problem.text


def test_source_filter_empty(tmp_path):
    data = clean_data()
    set_interface(data, "C01", allowed_source_prefixes="")
    assert len(problems_for(write_data(tmp_path, data), "C01")) == 2


# ---------------------------------------------------------------------------
# Report and exit codes
# ---------------------------------------------------------------------------

def test_one_problem_gives_exit_code_1_and_names_the_failed_customer(tmp_path, capsys):
    data = clean_data()
    set_interface(data, "C02", urpf_mode="loose")
    assert sc.main(["--data-dir", str(write_data(tmp_path, data))]) == 1
    out = capsys.readouterr().out
    assert "FAILED customers (1)" in out
    assert "C02 Aspen Clinic (AS64513)" in out
    assert "PASSED customers (2)" in out
    assert "Result: FAIL - 1 security problem(s) found for 1 customer(s)" in out


# ---------------------------------------------------------------------------
# Broken or missing data files
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("file_name", list(FILES))
def test_missing_file_gives_exit_code_2(tmp_path, capsys, file_name):
    write_data(tmp_path, clean_data())
    (tmp_path / f"{file_name}.csv").unlink()
    assert sc.main(["--data-dir", str(tmp_path)]) == 2
    assert "File not found" in capsys.readouterr().out


def test_bad_urpf_value_gives_exit_code_2(tmp_path, capsys):
    data = clean_data()
    set_interface(data, "C01", urpf_mode="strcit")
    assert sc.main(["--data-dir", str(write_data(tmp_path, data))]) == 2
    assert "urpf_mode 'strcit' must be one of" in capsys.readouterr().out


def test_bad_source_filter_value_gives_exit_code_2(tmp_path):
    data = clean_data()
    set_interface(data, "C01", source_filter="maybe")
    assert sc.main(["--data-dir", str(write_data(tmp_path, data))]) == 2


def test_bad_prefix_gives_exit_code_2(tmp_path, capsys):
    data = clean_data()
    data["customer_bgp_routes"][0][2] = "192.0.2.999/28"
    assert sc.main(["--data-dir", str(write_data(tmp_path, data))]) == 2
    assert "not a valid IP prefix" in capsys.readouterr().out


def test_unknown_customer_gives_exit_code_2(tmp_path, capsys):
    data = clean_data()
    data["customer_bgp_routes"].append(["C99", "Nobody", "192.0.2.0/28"])
    assert sc.main(["--data-dir", str(write_data(tmp_path, data))]) == 2
    assert "C99 is not in customer_assignments.csv" in capsys.readouterr().out


def test_customer_with_two_asns_gives_exit_code_2(tmp_path, capsys):
    data = clean_data()
    data["customer_assignments"][1][2] = 64999      # C01's second block
    assert sc.main(["--data-dir", str(write_data(tmp_path, data))]) == 2
    assert "two different ASNs" in capsys.readouterr().out


def test_missing_column_gives_exit_code_2(tmp_path, capsys):
    write_data(tmp_path, clean_data())
    (tmp_path / "customer_route_filters.csv").write_text(
        "customer_id,allowed_prefix\nC01,192.0.2.0/28\n", encoding="utf-8")
    assert sc.main(["--data-dir", str(tmp_path)]) == 2
    assert "missing column(s): max_length" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# The demonstration fixture (the original data with 12 planted problems)
# ---------------------------------------------------------------------------

def test_demo_fixture_finds_exactly_the_planted_problems(capsys):
    customers = sc.load_customers(DEMO_DIR / "customer_assignments.csv")
    filters = sc.load_filters(DEMO_DIR / "customer_route_filters.csv", customers)
    routes = sc.load_routes(DEMO_DIR / "customer_bgp_routes.csv", customers)
    interfaces = sc.load_interfaces(DEMO_DIR / "customer_interfaces.csv", customers)
    failed = {cid for cid, c in customers.items() if sc.check_customer(c, filters, routes, interfaces, customers)}

    with open(DEMO_DIR / "planted_problems.csv", newline="", encoding="utf-8") as csv_file:
        planted = {row["customer_id"] for row in csv.DictReader(csv_file)}

    assert len(customers) == 60
    assert len(planted) == 12
    assert failed == planted
    assert sc.main(["--data-dir", str(DEMO_DIR)]) == 1
    out = capsys.readouterr().out
    assert "Result: FAIL - 14 security problem(s) found for 12 customer(s)" in out
