# subenum

Subdomain enumeration toolkit extracted from [reconFTW](https://github.com/six2dez/reconftw):
a standalone enumerator (`subenum.sh`), a streaming pipeline wrapper (`script.sh`),
an installer/repair script (`install.sh`), and a headless-browser response capture
utility (`httpx.py`).

> **Authorized testing only.** Use this tool exclusively against targets you have
> explicit permission to test, and follow all applicable laws.

## Components

| Path | Purpose |
|---|---|
| [`subenum.sh`](subenum.sh) | Subdomain enumeration CLI: 14 methods, normal and deep profiles |
| [`script.sh`](script.sh) | Pipeline wrapper: subenum → anew → httpx → katana → nuclei → notify |
| [`httpx.py`](httpx.py) | Headless-browser HTTP response capture for the wrapper's target files |
| [`install.sh`](install.sh) | Installs/repairs the toolchain, massdns, regulator, wordlists and nuclei templates |
| `modules/`, `lib/` | Enumeration modules, UI, DNS helpers, parallelism |
| `resources/` | Config, resolver/TLS-port lists, bundled wordlists |
| `tests/` | Offline regression suite |

## Requirements

- Linux (Debian/Ubuntu, RHEL or Arch) or macOS; Bash 4+
- Go toolchain, `python3`, `uv`, `git`, `curl`, `jq`
- massdns (built by the installer) and a regulator virtualenv for deep regex permutations
- Playwright + Chromium for `httpx.py` (installed by `install.sh`)

## Installation

```bash
git clone git@github.com:rabahnaceri2020/subenum.git
cd subenum
./install.sh
```

| Option | Effect |
|---|---|
| `./install.sh` | Install/update everything (system packages, Go tools, uv tools, massdns, regulator, resolvers, wordlists, nuclei templates) |
| `--tools` | Only install/upgrade the tools |
| `--templates` | Only set up `/opt/nuclei-templates` and its nightly pull cron |
| `--repair-deps` | Repair OS build dependencies plus the existing massdns/regulator clones only |
| `--log <file>` | Append installer output to a specific log |
| `--verbose` | Show command output |
| `--dry-run` | Print what would run without changing anything |

The full install also downloads the SecLists top-5,000 list (normal mode) and the
3,000,000-entry n0kovo list (deep mode), installs a nightly **02:00**
`nuclei-templates` pull cron (flock-protected), installs **Playwright + Chromium**
(with the OS libraries Chromium needs) for `httpx.py`, and creates the capture
directory **`/opt/response`**. `--tools` performs the same browser setup. See
[resources/wordlists/README.md](resources/wordlists/README.md) for wordlist details.

## Quick start

```bash
# Fast profile (default)
./subenum.sh -d example.com

# Thorough profile (permutations, DNS recon, NS/AXFR, huge wordlist)
./subenum.sh -d example.com --deep

# Deep profile and every method switch forced on
./subenum.sh -d example.com --deep --only all

# Multiple targets
./subenum.sh -l targets.txt -o /tmp/recon

# Pick specific methods
./subenum.sh -d example.com --only sub_passive,sub_crt,sub_brute
```

Methods: `sub_passive`, `sub_crt`, `sub_active`, `sub_tls`, `sub_noerror`,
`sub_srv`, `sub_dns`, `sub_brute`, `sub_permut`, `sub_regex_permut`,
`sub_ia_permut`, `sub_recursive_passive`, `sub_recursive_brute`,
`sub_ns_delegation`.

`sub_dns`, `sub_permut`, `sub_regex_permut`, `sub_ia_permut` and
`sub_ns_delegation` require `--deep`. `--only all` enables every method switch,
including methods disabled by default in `subenum.cfg`.

Useful flags: `--force` (ignore cached method markers), `--check-tools`
(exit when a dependency is missing), `--dry-run`, `--quiet`, `--verbose`,
`--show-cache`, `--no-color`, `-q <rate>` (DNS rate limit), `-f <config>`.

## Scan profiles and performance

| Setting | Normal | `--deep` |
|---|---|---|
| DNS resolver | dnsx | puredns on a public VPS, dnsx behind NAT |
| Brute wordlist | 5,000 (SecLists) | 3,000,000 (n0kovo) |
| DNS brute budget | 90 s | 6 h |
| DNS resolve budget | 60 s | 4 h |
| TLS budget | 30 s | 5 min |
| Passive budget | 2 min | 180 min |
| Wildcard tests | 5 | 30 |
| DNS query timeout | 1 s | 3 s |
| Permutations | off | on, capped |
| DNS recon | off | on for ≤ 2,000 subdomains |

Expensive stages are deliberately bounded so a huge target cannot stall a run for
hours. All values live in [`subenum.cfg`](subenum.cfg):

| Key | Default | Meaning |
|---|---|---|
| `DNS_NOERROR_TIMEOUT` | `15m` | Hard cap for the NOERROR check. It always uses the normal 5,000-entry list |
| `PERMUTATIONS_MAX_CANDIDATES` | `500000` | Maximum gotator candidates resolved per round (`0` = no count cap) |
| `PERMUTATION_INPUT_MAX_SUBS` | `1000` | Hostname sample fed to the O(n²) engines (regulator, subwiz) |
| `REGULATOR_TIMEOUT` | `5m` | Wall-time cap for regex permutations; on timeout the stage is skipped |
| `SUBWIZ_TIMEOUT` | `5m` | Wall-time cap for AI permutations |
| `DNS_RECON_MAX_SUBS` | `2000` | Skip `dnsx -recon` above this subdomain count (`0` = always run) |
| `RECURSIVE_BRUTE_USE_BIG` | `false` | Use the huge wordlist in recursive brute force (slow) |
| `DEEP_*` | see config | Deep-mode budgets for subfinder, brute, resolve, TLS, wildcards and dnsx |

The cut-off values are configurable: raise them for maximum coverage, lower them
for faster runs. Regulator is single-threaded and roughly quadratic, which is why
it is sampled and time-boxed by default.

## Pipeline wrapper (`script.sh`)

Runs subenum for each domain in a target list, tracks new subdomains, then probes
and scans them:

```bash
bash script.sh                       # uses domains.txt next to the script
bash script.sh -l targets.txt
bash script.sh -l targets.txt --deep
```

`--deep` invokes `subenum.sh --deep --only all --check-tools`. The wrapper:

- refuses to start when another pipeline run is active (flock on `.pipeline.lock`);
- streams subenum output to the terminal and to `/var/log/recon.log`
  (falls back to `logs/recon.log` when `/var/log` is not writable);
- prints a heartbeat with elapsed time and the **current enumeration stage**;
- stops a target when enumeration fails instead of scanning stale results;
- runs httpx → Katana (JS URLs) → Nuclei credentials + full scan, and sends the
  results through `notify` (channels `httpx`, `tokens`, `bugs`);
- runs `git pull` in the repository after the domain loop (`GIT_PULL_AFTER_RUN`).

Environment overrides: `HEARTBEAT_INTERVAL` (seconds, default `30`).
Notification IDs, timeouts, Nuclei options and the templates path are set at the
top of the script; subenum's DNS heartbeat is `DNS_HEARTBEAT_INTERVAL_SECONDS`
in the config.

## Headless response capture (`httpx.py`)

Captures the full HTTP response (status line, headers, body) of every host that
the wrapper recorded, using a headless Chromium browser.

**Input:** `data/*.txt.all` files written by `script.sh` — one hostname per line.
The script tries `https://` first, falls back to `http://`, captures the first
response plus **one redirect**, and skips hosts whose capture already exists.

**Paths:** resolved from the script's own directory, so it works from any
checkout. No hardcoded host paths:

| Path | Default | Override |
|---|---|---|
| Input directory | `<repo>/data` | `HTTPX_DATA_DIR` |
| Output directory | **`/opt/response`** | `HTTPX_RESPONSE_DIR` |

Both environment variables accept absolute or `~` paths.

**Output layout:** `/opt/response/<domain>/<host>` — a text file containing:

```text
HTTP/1.1 302 Found

location: https://example.com/login
content-type: text/html
...

<html>...</html>

https://example.com/

============================================================
REDIRECT 1
============================================================

HTTP/1.1 200 OK
...
```

**Setup (once per machine):**

```bash
python3 -m pip install playwright
python3 -m playwright install --with-deps chromium
```

If the system Python is externally managed (PEP 668), install into a virtualenv
and activate it before running the script.

**Run:**

```bash
cd subenum
python3 httpx.py
```

`install.sh` provides this setup automatically. If Playwright is missing, the
script prints the install hint and exits with status 1 the first time a capture
starts. If Chromium is installed but cannot start (usually missing system
libraries), the script reports the underlying error, prints the install command
and stops with status 2 instead of failing once per host. Captures can take
several seconds per host; they are written outside the repository
(`/opt/response`), and `__pycache__/` is ignored by Git.

## Output layout

```text
Recon/<domain>/subdomains/subdomains.txt       all discovered subdomains
Recon/<domain>/subdomains/subdomains_new.txt   new since the previous run
Recon/<domain>/subdomains/*.txt                per-method artifacts
Recon/<domain>/.log/                           per-run and debug logs
Recon/<domain>/.tmp/                           per-run scratch data

data/<domain>.txt.all     every subdomain the wrapper has seen
data/<domain>.txt.new     subdomains new to this run
data/<domain>.httpx       live HTTPX results
data/<domain>.jsurls      unique JavaScript URLs from Katana
data/<domain>.tokens      credential findings
data/<domain>.nuclei      full Nuclei findings

/opt/response/<domain>/<host>  headless-browser captures (httpx.py)
```

## Configuration

Everything is controlled by [`subenum.cfg`](subenum.cfg): wordlists, resolvers,
parallelism, timeouts, method switches and rate limits. Pass an alternate file
with `-f <file>`. Environment variables such as `GOPATH`, `GOROOT` and
`DNS_RESOLVER` (`auto|puredns|dnsx`) can be set before running.

## Tests

The suite runs fully offline (mocked tools in temporary directories):

```bash
python3 -B -m unittest discover -s tests -p 'test_*.py' -q
```

Coverage includes CLI output, DNS resolution and brute-force helpers, deep-only
stages, pipeline streaming, installer guarantees, wordlist integrity, wrapper
arguments, and `httpx.py` paths plus browser launch-error handling. Real-tool
smoke tests are opt-in and run the installed binaries against loopback fixtures:

```bash
SUBENUM_REAL_TOOL_SMOKE=1 python3 -B -m unittest discover -s tests -p 'test_toolchain_smoke.py' -v
```

Run those inside a network namespace with loopback up, e.g.
`unshare --net bash -c 'ip link set lo up; SUBENUM_REAL_TOOL_SMOKE=1 python3 -B -m unittest discover -s tests -p test_toolchain_smoke.py -v'`.

## Troubleshooting

- **`ERROR: another subenum pipeline run is already active`** — a wrapper is
  running and holds `.pipeline.lock`. Check who holds it and stop the whole
  process tree; orphaned children inherit the lock, so killing only the wrapper
  is not enough:

  ```bash
  for p in /proc/[0-9]*; do for f in "$p"/fd/*; do
    [ "$(readlink "$f" 2>/dev/null)" = "$PWD/.pipeline.lock" ] && echo "holder: ${p##*/}"
  done; done
  ```

- **Deep runs are slow on very large targets** — tune the bounded stages above:
  lower `PERMUTATION_INPUT_MAX_SUBS`, `PERMUTATIONS_MAX_CANDIDATES` and
  `REGULATOR_TIMEOUT`, raise `PUREDNS_PUBLIC_LIMIT` on a dedicated VPS, and run
  one pipeline at a time (the lock enforces this).
- **Missing tools** — run
  `./subenum.sh -d example.com --check-tools --dry-run` to list what is missing
  without scanning, then `./install.sh` or `./install.sh --repair-deps`.
- **Nuclei scan skipped** — the wrapper expects templates in
  `/opt/nuclei-templates/`; install them with `./install.sh --templates`.
- **`httpx.py` stops with the Playwright hint** — install Playwright and
  Chromium as shown above.

## Legal

This tool is intended for authorized security testing and research only. You are
responsible for ensuring you have permission to test the targets you provide and
for complying with the laws that apply to you.
