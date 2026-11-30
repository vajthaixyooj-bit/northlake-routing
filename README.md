# Northlake Routing Checks

A learning project that checks the routing setup of **Northlake Fiber**, a
fictional internet service provider.

> **Safety note:** This project uses **fake data only**. It never connects to
> real routers, networks, or internet services. All IP addresses come from
> ranges reserved for documentation and examples. Network numbers (ASNs) come
> from the ranges reserved for documentation or private use, so none of them
> belong to anyone real.

## What this project checks

| Check | What it means |
|-------|---------------|
| **BGP announcements** | BGP is how networks tell the internet "send traffic for these IP addresses to me." We check the announcements Northlake Fiber makes. |
| **ROA records** | A ROA (Route Origin Authorization) is a record saying which network is allowed to announce which IP addresses. |
| **RPKI validation** | RPKI compares each announcement against the ROAs and labels it **Valid**, **Invalid**, or **Not Found**. |
| **Customer route filters** | Lists of the IP addresses each customer is allowed to announce through Northlake Fiber. We make sure customers stay within their lists. |
| **Anti-spoofing settings** | Rules that block traffic using fake "from" addresses. We check that they are turned on where they should be. |

## Folder layout

```
northlake-routing/
├── .github/workflows/
│   └── network-checks.yml      GitHub Actions workflow: runs all checks on every pull request
├── data/                       The CLEAN configuration (no problems). Pull requests change these files.
├── scripts/
│   ├── generate_fake_data.py   Makes the fake data (clean or demo)
│   ├── validator.py            RPKI validator
│   └── security_checks.py      Route filter and anti-spoofing checks
├── tests/
│   ├── fixtures/
│   │   ├── demo_with_problems/     The original data WITH intentional problems (for demos and tests)
│   │   └── hand_written_examples/  The first small hand-written JSON examples (not used by the scripts)
│   ├── test_validator.py
│   ├── test_security_checks.py
│   └── test_generate_fake_data.py
├── .flake8                     Settings for flake8 (the linter)
├── .gitignore                  Files Git should not save (like .venv)
├── pytest.ini                  Settings for pytest (the test runner)
├── README.md                   This file
└── requirements.txt            Extra Python packages the project needs
```

## Getting started

You need [Python](https://www.python.org/downloads/) 3.10 or newer.
(GitHub uses Python 3.12.)

1. Open a terminal in the `northlake-routing` folder.
2. Create a virtual environment (a private space for this project's packages):

   ```powershell
   python -m venv .venv
   ```

3. Turn on the virtual environment:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

4. Install the packages the project needs:

   ```powershell
   pip install -r requirements.txt
   ```

## The two sets of fake data

Both sets describe the same 60 fictional business customers, with 200 IP
blocks (3 or 4 per customer), 200 BGP announcements and 200 ROA records.

| Folder | Problems? | Used by |
|--------|-----------|---------|
| `data/` | **None.** Every check passes. | The scripts by default, and the GitHub workflow on every pull request |
| `tests/fixtures/demo_with_problems/` | **Yes, on purpose.** | The tests, and live demonstrations |

The demonstration fixture has these intentional problems:

- `announcements.csv`: rows 1–160 are valid, rows 161–180 have the **wrong
  origin AS**, and rows 181–200 are **longer than the ROA max length**.
- 12 customers have route filter, announcement or anti-spoofing problems.
  They are listed in `planted_problems.csv`, the answer key. The checks never
  read the answer key; they find the problems by themselves.

The files in each folder:

| File | What it holds |
|------|---------------|
| `announcements.csv` | BGP announcements |
| `roas.csv` | ROA records |
| `customer_assignments.csv` | The IP blocks each customer was given (the "source of truth") |
| `customer_route_filters.csv` | What Northlake's routers accept from each customer |
| `customer_bgp_routes.csv` | What each customer actually announces to Northlake |
| `customer_interfaces.csv` | Anti-spoofing settings on each customer's router port |
| `planted_problems.csv` | (demo only) Answer key for the 12 planted problems |

### Making the data again

You normally don't need to. The script won't replace files that already
exist unless you add `--force`, so your edits are safe.

```powershell
python scripts/generate_fake_data.py clean
```

```powershell
python scripts/generate_fake_data.py demo
```

The GitHub workflow **never** runs this script. It checks `data/` exactly as
it is in the pull request.

## Checking announcements (RPKI validator)

```powershell
python scripts/validator.py
```

The validator reads `announcements.csv` and `roas.csv` and marks each
announcement **Valid**, **Invalid**, or **Not Found**, explaining why the
Invalid ones failed. It works out every result itself and does not read the
`expected_rpki_result` column. Add `--show-all` to also list the Valid ones.

To see it catch the intentional problems:

```powershell
python scripts/validator.py --data-dir tests/fixtures/demo_with_problems
```

| Exit code | Meaning |
|-----------|---------|
| 0 | No Invalid announcements |
| 1 | At least one Invalid announcement |
| 2 | An input file is missing or has a bad row |

## Checking route filters and anti-spoofing (security checks)

```powershell
python scripts/security_checks.py
```

For each of the 60 customers, the script checks three things:

| Area | What is checked |
|------|-----------------|
| Route filter | A filter exists, and it allows exactly the customer's own blocks at the right size: nothing missing, nothing extra, nothing too loose. |
| Announcements | The customer only announces its own blocks. If it announces something else, the report says whether the route filter would stop it. |
| Anti-spoofing | The customer's router port has strict uRPF turned on, plus a source address filter that allows exactly the customer's own blocks. |

The report lists the customers that **failed** (with a reason for each
problem), then the customers that **passed**, then a summary.

To see it catch the intentional problems:

```powershell
python scripts/security_checks.py --data-dir tests/fixtures/demo_with_problems
```

| Exit code | Meaning |
|-----------|---------|
| 0 | No security problems found |
| 1 | At least one security problem found |
| 2 | An input file is missing or has a bad row |

## Running the tests and the linter

Turn on the virtual environment first (see *Getting started*). Then:

| Command | What it does |
|---------|--------------|
| `pytest` | Runs every test in the `tests/` folder and shows how many passed or failed |
| `pytest -v` | Same, but lists each test by name |
| `flake8` | Checks all the Python files for coding mistakes and messy formatting. It prints nothing when there are no problems. |

If Windows won't let you run `Activate.ps1` (an "execution policy" error),
run the tools straight from the virtual environment instead:

```powershell
.venv\Scripts\python.exe -m pytest
```

```powershell
.venv\Scripts\python.exe -m flake8
```

What the tests cover:

- `tests/test_validator.py`: valid announcements, wrong origin AS, prefix
  too long, missing ROAs (Not Found), multiple covering ROAs, broken files,
  and exit codes.
- `tests/test_security_checks.py`: missing and incorrect route filters,
  unauthorized announcements and route leaks, missing anti-spoofing
  protection, incorrect source address filters, clean data, broken files,
  and exit codes.
- `tests/test_generate_fake_data.py`: clean mode has no problems, demo mode
  recreates the demonstration fixture exactly, and existing files are not
  replaced without `--force`.

The tests use their own small temporary files and the demonstration fixture.
They **never read `data/`**. That way, a pull request with a bad
configuration fails the RPKI and security checks, but not the tests, so it's
clear what went wrong.

Settings for the tools are in `pytest.ini` (pytest) and `.flake8` (flake8).

## Automatic checks on GitHub (GitHub Actions)

The file `.github/workflows/network-checks.yml` tells GitHub to run four
checks **every time a pull request is opened or updated**. A pull request is
a proposed change that people review before it is accepted.

GitHub starts a fresh Ubuntu Linux computer (a "runner"), installs Python 3.12
and the packages in `requirements.txt`, and then runs:

| Check | Command | Fails when |
|-------|---------|------------|
| RPKI validator | `python scripts/validator.py` | Any announcement in `data/` is Invalid |
| Security checks | `python scripts/security_checks.py` | Any customer in `data/` has a security problem |
| Tests (pytest) | `python -m pytest -v` | Any test fails |
| Linter (flake8) | `python -m flake8` | The code has errors or formatting problems |

- **Every check always runs.** Each check is its own job, so one failing
  doesn't stop the others.
- **Red or green.** The pull request page shows each check with a green tick
  (passed) or a red cross (failed). If any check fails, the whole workflow is
  marked as failed.
- **Clear results.** Each check writes its full report to the run's
  **Summary** page on GitHub, so you can show the results without digging
  through logs.
- **It checks what the pull request proposes.** The workflow never
  regenerates or overwrites `data/`.
- You can also start it by hand from the **Actions** tab ("Run workflow").

### Demonstrating a passing and a failing pull request

1. **Passing:** open a pull request that makes a harmless change, such as
   editing this README. All four checks turn green.
2. **Failing:** open a pull request that copies a file with problems into
   `data/`. For example, replace `data/customer_interfaces.csv` with
   `tests/fixtures/demo_with_problems/customer_interfaces.csv`. The
   Security checks job turns red and lists the 5 customers with
   anti-spoofing problems. The other checks still run.

### Known limitation: merging is not blocked

GitHub Actions **detects** unsafe configuration changes automatically, but in
this repository it does not **stop** them from being merged.

Normally, a rule called **"Require status checks to pass before merging"**
(set up with branch protection or a ruleset on `main`) would make the
**Merge pull request** button unusable until all four checks are green. On
GitHub's free plan, these rules are not enforced on **private**
repositories, and this repository is private. So a pull request with failing
checks shows a clear warning ("Some checks were not successful"), but GitHub
still allows it to be merged.

Until that rule can be turned on, the person reviewing a pull request must
check that all four checks are green before merging. To turn the rule on,
either move to a GitHub plan that enforces rules on private repositories, or
make the repository public.

## Project status

The project is complete and uploaded to a private GitHub repository.

- Done: fake data (clean and demo), the RPKI validator, the route filter and
  anti-spoofing security checks, 62 automated tests, flake8 linting, and the
  GitHub Actions workflow.
- All four checks pass on `main`.
- Both pull request demonstrations worked. GitHub Actions ran automatically
  when each pull request was opened:

| Pull request | Change | Result |
|--------------|--------|--------|
| #1 `demo-failing-checks` | Copies demo files with problems into `data/` | ❌ RPKI validator and security checks fail (40 invalid announcements; 10 security problems for 9 customers). ✅ pytest and flake8 pass, because the code did not change. |
| #2 `demo-passing-checks` | Adds one correctly configured IPv6 block for customer C01 | ✅ All four checks pass |

Both demonstration pull requests are left open on purpose and should
**not** be merged.
