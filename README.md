# agent-autopilot & codex-dispatch

[中文文档 (Chinese README)](README.zh-CN.md) | [Architecture Plan](docs/AUTOPILOT_PLAN.md) | [Best Practices](docs/BEST_PRACTICES.md)

**Zero-dependency autonomous GitHub Issue delivery & self-evolving routine engine (`agent-autopilot`) + on-demand multi-model coding dispatcher (`codex-dispatch`).**

Works out of the box on **Linux and macOS**, whether you have **1 model subscription** (Claude-only, Codex-only, or Gemini/AGY-only via clean-room Draft PR mode) or **2–3 independent model families** (cross-family adversarial review + supervised auto-merge).

---

## Why `agent-autopilot`?

1. **Test-First (`Red -> Green`) + Executable DoD Gate**: Every candidate is sampled into an isolated Git tree, scanned for secrets and path-scope violations, and verified against your repository's real test/typecheck command (`verify_cmd`) before any reviewer or GitHub push runs.
2. **No Wasted Compute**:
   - **Timeout & Quota Worktree Salvage**: If a writer turn hits a timeout or rate-limit window after editing files, valid in-scope progress is automatically snapshotted — passing candidates go straight to review, and partial candidates resume on the next claim (or fallback model family) instead of starting over.
   - **Delta-Scoped Multi-Round Review (No Moving Goalposts)**: Round 2+ referees inspect `delta_from_prev_round.diff` and prior defects rather than inventing new nitpicks on untouched lines.
   - **Zero-Token Head-of-Queue Rebase**: When `main` advances under strict branch protection, only the single next-to-merge PR syncs per tick via a zero-LLM-token cherry-pick + local verify path, preventing `O(N^2)` CI stampedes.
3. **Closed-Loop Self-Evolution (`dream`)**: Tracks turn latency, timeout pressure, corroborated pitfalls, and local-vs-CI parity misses — automatically tuning writer timeout budgets (with 24h outcome verification and automatic rollback) without letting uncorroborated nitpicks inflate risk tiers.
4. **Works with 1 Vendor or Multi-Vendor**:
   - **2+ CLI families logged in** (`claude`, `codex`, `agy`): enforces cross-family blind refereeing (`Writer != Referee`) and optional high-risk 3-family escalation.
   - **Single CLI family or API key** (`ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` / OAuth / macOS Keychain): `onboard` automatically configures clean-room same-family review and publishes **Draft PRs** for human merge review.

---

## Quick Start (Linux & macOS)

Requirements: **Python 3.10+**, `git`, `gh` (GitHub CLI), and **at least one** coding CLI (`claude` or `codex`).

```bash
git clone https://github.com/sunnykui/agent-autopilot.git
cd agent-autopilot

# Linux (installs CLI + optional systemd user timer):
bash ./install.sh --install-systemd-units --allow-claude-permissions

# macOS (installs CLI + optional launchd background agent):
bash ./install.sh --install-launchd-agent --allow-claude-permissions
```

Ensure `~/.local/bin` is on your `PATH`, then verify your environment:

```bash
agent-autopilot doctor
codex-dispatch doctor
```

### Onboard Any Repository in One Command

```bash
agent-autopilot onboard \
  --project my-service \
  --kind issue \
  --workspace /path/to/my-service \
  --repo your-org/my-service \
  --writer claude
```

`onboard` inspects your lockfiles (`npm` / `pnpm` / `yarn` / `bun` / `cargo` / `go` / `pytest`), detects available CLIs, generates `~/.config/agent-autopilot/projects/my-service/WORKFLOW.md`, and runs safely at `max_in_progress: 1` until clean runs mature.

Run one dispatch cycle manually (or enable your `systemd` timer / `launchd` agent):

```bash
agent-autopilot dispatch
agent-autopilot status
agent-autopilot top
```

---

## Execution Isolation Modes (`extra.execution_isolation`)

| Mode | Platform | Description |
| :--- | :--- | :--- |
| `"host"` | Linux & macOS | Runs CLIs directly in an isolated Git worktree and dedicated process group (cleaned up via `killpg`), enforcing `-c core.hooksPath=/dev/null`, path-scope gates, and secret scans before publish. Recommended default on macOS and single-tenant dev boxes. |
| `"thin"` | Linux (`bwrap`) | Lightweight namespace guardrail hiding `~/.ssh`, cloud credentials, and unrelated workspaces while allowing native CLI OAuth token refresh. |
| `"sandbox"` | Linux (`bwrap` + Landlock) | Full air-gapped ring isolation with projected in-RAM `memfd` credentials and domain-allowlisted CONNECT proxy. |

---

## Running the Offline Test Suite

```bash
python3 -B -m unittest discover -s tests -p "test_*.py"
```

## License

[MIT](LICENSE)
