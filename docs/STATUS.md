# agent-autopilot — Live Status & Handoff

- **Branch**: `master` (sole production branch; deploy only from merged `master`) · **Updated**: 2027-01-02
- **Latest Gate**: `./check.sh` (`mypy --strict`, `ruff`, `check_code_hygiene.py`, `check_install.py`, `check_private.py`, `check_docs.py`, `config/` offline validation, and every `tests/test_*.py` module). CI runs the same suite in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).
- **Normative Spec**: [`SPEC.md`](SPEC.md) · **History**: [`CHANGELOG.md`](CHANGELOG.md) · **Roadmap**: [`ROADMAP.md`](ROADMAP.md)

## 1. Current State on `master` (Verified)

- **Engineering gate & OS isolation** (`autopilot/kernel/`, `autopilot/gate/`, `install/`): 4-room privilege separation (`gate`, `workspace`, `exec`, `review`) plus per-environment verification identities; stdin/stdout patch streaming via `install/launch.py`; covered by unit tests (`tests/test_isolation_launcher.py`) and the host-side checks `install/service_check.py` and `install/probe_deps_cache.py`.
- **Pre-work analysis & investigation** (`autopilot/gate/`): scope feasibility, acceptance contract, and read-only owner-command investigation before writing code.
- **Review, dispute & recovery loops**: cross-family independent review, `DISPUTE` adjudication, `writer_family_reset` before deadlock, cost pre-check before family reset, active worker stop on `hold_labels` or issue close, `adopted_branch_head` multi-host handoff, and automatic `writer_format`.
- **Local review release** (`autopilot/gate/local_review.py`, wired in `autopilot/gate/flow.py`): optional host-configured local check runner with optional `release_comment` and rework cap (`max_reworks`).
- **Post-merge quality & calibration**: leak-rate reporting (`gate/report.py`, PR #50 separated `handed_off_to_acceptance` from delivered counts), live site browser verification (`gate/live.py`, reference runner `install/live_browser.py`), rule tickets (`gate/rules.py`, default off), and review exam runner (`gate/exam.py`).
- **Read-only coordinator kernel** (`autopilot/coordinator/`): custom web Command Deck UI retired in PR #52 in favor of external orchestration/chat UIs; read-only package stays disabled by default ([ADR-0003](adr/0003-retire-command-deck-keep-readonly-coordinator.md)).
- **Portable multi-client agent config** (`config/`): pure-stdlib validator, manifest checker, transactional installer (`sync.py`), rollback receipts, shared rules, and 6 MIT skills integrated separately from `install/app.sh` ([ADR-0002](adr/0002-portable-config-separation.md)).

## 2. Next TODOs (In Order)

This list sets the execution order; milestone IDs in brackets point to [`ROADMAP.md`](ROADMAP.md).

- [ ] **`[TODO-1]` Calibrate review quality with private exam** (N2): Run `autopilot exam` against a private set of historical leaked/clean issues (kept outside this repo) to measure recall vs false positives before tuning blocking severities.
- [ ] **`[TODO-2]` Validate `acceptance.live` `enforce` mode** (N1): Verify end-to-end post-merge fix-forward in a controlled target repo (currently only stub-tested in unit tests).
- [ ] **`[TODO-3]` Observe `retro.rule_tickets` in one pilot repo** (X1): Enable `open` mode first to verify deduplication across hosts before considering `work` mode.
- [ ] **`[TODO-4]` Close remaining `SPEC.md` deferred items** (L1, L2, X2): Automated approved destructive migrations (`SPEC.md` §6.4), launcher disk quotas, and consolidated multi-host cost reporting.

## 3. Operational Commands & Non-Git Local State

```bash
./check.sh                                        # local & CI full gate
python3 config/scripts/manifest.py --check        # portable config provenance check
python3 config/scripts/validate_source.py         # portable config offline check
sudo install/app.sh install /opt/ap2/app          # deploy from merged master checkout
```

Host probe (on the Linux runtime host, as the gate user; safe on a live host):

```bash
sudo -u ap2-gate python3 -I - ap2 < install/probe_deps_cache.py   # launcher dependency cache
```

The earlier identity, launcher, and end-to-end flow probes were removed on 2026-12-21; nothing replaces them on the host today.

Non-Git state kept outside this repository:
- Host configuration & credentials: `/etc/autopilot/host.toml`, `agents.toml`, `owner-commands.json` (private, never committed).
- Runtime app install & dependency cache: `/opt/ap2/app`, `/var/cache/ap2-deps`.
- Private word list for leak scanning: external file passed via `PRIVATE_WORDS=/path/to/words python3 tools/check_private.py`.
- Owner routines & private exam/baseline data: host-local user directories outside the repository.
