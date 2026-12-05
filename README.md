# nakata-bench

Open, auditable **Harbor 0.27.0 / Terminal-Bench 2.1** evaluation harness, validators, and verified benchmark results for **Nakata** (a local-first, closed-source AI coding CLI & native Tauri desktop workspace).

> **Closed-Source Core, Open Proof:** Nakata's CLI and Desktop binaries are proprietary closed-source software (Free Forever single-agent BYOK, zero cloud VM hosting). This repository publishes the exact Harbor 0.27.0 adapters, ELF SHA-256 verifier, official ATIF-v1.8 trajectory validator, and reproducible results so anyone can verify claims independently without exposing proprietary source code or prompts.

## Download Nakata Desktop (macOS Apple Silicon, Apple Notarized)

- **Homebrew Cask:** `brew tap nakata-app/tap && brew trust nakata-app/tap && brew install --cask nakata` ([`nakata-app/homebrew-tap`](https://github.com/nakata-app/homebrew-tap))
- **Latest Release (`v0.1.34`):** [`Nakata_0.1.34_aarch64.dmg`](https://github.com/nakata-app/nakata-releases/releases/latest/download/Nakata_0.1.34_aarch64.dmg) (`56,781,996` bytes, SHA-256 `8f59cf006c8f37f203b2d1ceaca0edd411e749182e9ee9e9d3697250c67fa8a7`, Apple Notary `Accepted` ID `2c517aef-a37a-400d-9c12-b50938f006d0`, Gatekeeper `source=Notarized Developer ID`)
- **Release Notes & Verification:** https://github.com/nakata-app/nakata-releases/releases/latest

---

## Verified Terminal-Bench 2.1 Results (2026-12-02 to 2026-12-03)

- **Harness:** Harbor `0.27.0` (`terminal-bench-2-1`, `linux/amd64` Docker containers under Rosetta on Apple Silicon)
- **Model:** `deepseek-v4.1-flash` (identical OpenAI-compatible model endpoint across all agents)
- **Nakata v3 Closed-Source Linux x64 glibc ELF SHA-256:** `4e2d436e813f00323fa71846d97723ecb7e727c88c5feaf6aa59b546f6981e93` (`closed_source: true`, `privacy_audit_passed: true`, `symbol_table_removed: true`)
- **Nakata v4 Closed-Source Linux x64 glibc ELF SHA-256:** `e3d9d65193b2c056bf57eb22f5b62dfb92b47b204851c1b9d0044c3251bc66c5` (`closed_source: true`, `privacy_audit_passed: true`, `symbol_table_removed: true`)

> **Methodology & Transparency Note:** These are local reproducible evaluation runs (not an official blind full-dataset leaderboard submission). Private prompt sidecars used an operator-signed local Ed25519 bundle (not third-party attestation). Machine-readable records are in [`results/tb21-20261202-summary.json`](results/tb21-20261202-summary.json).

### 1. Head-to-Head 5-Task Comparison (Same Model, Same Harbor 0.27.0)

| Agent | Distribution | Pass Rate | Avg Setup Time | Avg Exec (3 shared wins) | ATIF Schema | Notes |
|---|---|---:|---:|---:|---|---|
| **Nakata v2** (closed-source ELF) | Single stripped glibc ELF | **4 / 5 (80.0%)*** | **31.1s** (~25x faster) | **~170s** (2.7x faster) | **ATIF-v1.8 PASS** | Passed `cancel-async-tasks` **6/6** (where OpenCode failed 5/6) |
| **OpenCode** (`OpenCodeReaped`) | Node/NVM install per container | **4 / 5 (80.0%)** | 769.9s (12m 50s) | 453.0s | ATIF-v1.7 | Given `setup_mult=3.0` + `SIGKILL` post-stop reaper for fair run |
| **Hermes Agent** (Harbor 0.27 upstream) | Python installer | 0 / 1 | 966.6s (exit 2) | - | - | Upstream install bug: `hermes: 'version' is not a hermes command` |
| **OpenClaw** (Harbor 0.27 upstream) | Node/NVM installer | 0 / 1 | 298.3s | 20.5s (exit 1) | - | Upstream adapter bug: `/logs/agent/openclaw.upload.json` missing |

*\*Nakata v1 scored `3/5` (`fix-git`, `git-leak-recovery`, `sqlite-db-truncate`); after fixing POSIX heredoc tokenization and Harbor timeout post-run handling, re-running the 2 failures on v2 flipped `cancel-async-tasks` to `1.0` (`4/5`).*

### 2. Extended 10-Task Diverse Suite (Nakata v3 ELF, `run-tb21.sh`)

| Task | Domain / Container Profile | Reward | Setup | Exec | Tokens (In / Out) | ATIF-v1.8 |
|---|---|---:|---:|---:|---:|---|
| `fix-git` | Git recovery & merge conflict | **1.0** | 20.2s | 300.6s | 102,336 / 2,654 | PASS (18 steps) |
| `git-leak-recovery` | Git forensics (no `python3`, core-Perl verifier) | **1.0** | 34.7s | 225.5s | 70,800 / 2,485 | PASS (15 steps) |
| `break-filter-js-from-html` | Web security / XSS audit | **1.0** | 46.7s | 222.8s | 36,439 / 1,187 | PASS (9 steps) |
| `custom-memory-heap-crash` | C/C++ heap corruption debugging | **1.0** | 31.5s | 628.7s | 818,901 / 14,703 | PASS (47 steps) |
| `pypi-server` | Packaging / PyPI server integration | **1.0** | 18.5s | 480.9s | 58,129 / 2,910 | PASS (14 steps) |
| `cancel-async-tasks` | Python `asyncio` + SIGINT cancellation | 0.0 | 46.7s | 403.7s | 163,889 / 4,703 | PASS (25 steps) |
| `overfull-hbox` | LaTeX build debugging (no `python3`, core-Perl verifier) | 0.0 | 19.4s | 51.1s | 18,317 / 304 | PASS (5 steps) |
| `build-cython-ext` | Cython C extension build | 0.0 | 46.7s | 900.3s | timeout | omitted on cancel |
| `polyglot-c-py` | C/Python polyglot (no `python3`, core-Perl verifier) | 0.0 | 31.5s | 900.3s | timeout | omitted on cancel |
| `sqlite-db-truncate` | Binary SQLite page recovery | 0.0 | 20.0s | 900.4s | timeout | omitted on cancel |

- **Total v3 10-Task Score:** **5 / 10 (50.0%)** (`7/10` unique within-timeout tasks solved across v1-v3 runs on `deepseek-v4.1-flash`)
- **Container Reliability:** **0 / 10 install failures**, **31.6s** average setup across all 10 containers (including minimal Debian images with no `python3` and no `Digest::SHA`), **0** malformed-command false positives, **7 / 7** completed trajectories validated `PASS` under official Harbor 0.27.0 **ATIF-v1.8**.

### 3. Targeted Premature-Stop Fix Verification (`v4` ELF, `overfull-hbox`, 2026-12-03)

On `v3`, `overfull-hbox` stopped prematurely at **51.1s (5 steps)** after emitting `"now writing a search script..."`. In `v4`, the agent observer's continuation detector (`assertsContinuation`) was updated to catch clause-initial `now <gerund>` and `let me <verb>` announcements.

| Build | Outcome | Steps / Tool Calls | Policy Blocks | Verifier (`/tests/test.sh`) | ATIF-v1.8 | Timing / Caveat |
|---|---|---:|---:|---|---|---|
| **Nakata v3** (`4e2d436e...`) | Premature stop (`0.0`) | 5 steps | 0 | Failed | PASS (5 steps) | Stopped at 51.1s |
| **Nakata v4** (`e3d9d651...`) | Completed (`exit=0`) | 32 steps / 42 tool calls | 0 | **4 / 4 pytest PASS (`reward=1`)** | **PASS (32 steps)** | **Caveat:** ~1,098s wall time under Rosetta emulation (> `750.0s` default `agent.timeout_sec`) because the host Harbor process died mid-run on terminal disconnect; official verifier was executed directly inside the completed container. Reported as functional fix verification only (not added to within-timeout pass rate). |

---

## Key Technical Components in This Repo

- [`run-tb21.sh`](run-tb21.sh): One-command reproducible Terminal-Bench 2.1 runner with pre-run ELF SHA-256 verification and post-run official ATIF-v1.8 validation.
- [`adapters/nakata_tb_agent.py`](adapters/nakata_tb_agent.py): Harbor 0.27.0 installed-agent adapter with provider-env allowlisting, immutable snapshot staging, and clean cancellation/failure isolation so single-trial failures never abort sibling trials.
- [`adapters/nakata_private_prompt_remote.py`](adapters/nakata_private_prompt_remote.py): Descriptor-bound (`O_NOFOLLOW`, `O_DIRECTORY`, `fchdir`, `fstat`, `fchown`, `fchmod`) remote verifier using isolated `python3 -I -S` with a zero-dependency taint-mode `perl -T -MFcntl` + pure-Perl SHA-256 fallback for minimal containers without `python3`.
- [`adapters/nakata_atif.py`](adapters/nakata_atif.py): Deterministic stream-json to `ATIF-v1.8` converter.
- [`adapters/opencode_tb_agent.py`](adapters/opencode_tb_agent.py): Fair-comparison `OpenCodeReaped` Harbor 0.27.0 adapter (`SIGTERM -> 2s -> SIGKILL` post-stop idle reaper).
- [`validators/verify_elf.py`](validators/verify_elf.py) & [`validators/validate_atif_official.py`](validators/validate_atif_official.py): Offline ELF provenance verifier and Harbor SDK ATIF-v1.8 schema validator.

---

## Quick Start

```bash
# 1. Install Harbor >= 0.27.0
uv tool install harbor

# 2. Verify ELF + provenance without starting Docker (--dry-run)
bash run-tb21.sh \
  --binary /path/to/nakata-linux-x64-glibc \
  --dataset /path/to/terminal-bench-2-1 \
  --model deepseek/deepseek-v4.1-flash \
  --tasks "fix-git,git-leak-recovery,sqlite-db-truncate" \
  --ae "DEEPSEEK_API_KEY=$DEEPSEEK_API_KEY" \
  --out ./tb21-out \
  --dry-run

# 3. Validate any emitted ATIF-v1.8 trajectory
~/.local/share/uv/tools/harbor/bin/python validators/validate_atif_official.py path/to/trajectory.json
```
