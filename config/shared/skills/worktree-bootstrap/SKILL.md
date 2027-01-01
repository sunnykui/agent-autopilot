---
name: worktree-bootstrap
description: >-
  Verify and diagnose runtime dependencies (node_modules, Python venv, lockfiles, build tools)
  immediately after creating or entering a git worktree so tests do not fail with
  ERR_MODULE_NOT_FOUND or missing tools. Trigger when entering/creating a git worktree or
  debugging missing-module errors inside one.
---

# worktree-bootstrap (Check Env Before Running Tests)

Fresh git worktrees share git history but **do not** carry untracked dependency trees (`node_modules`, `.venv`, generated build artifacts). Check readiness before running tests or builds.

## Workflow

1. **Run the read-only checker**
   ```bash
   python3 "<this_skill_dir>/scripts/check_worktree.py" "<worktree_path>"
   ```
   Reports detected ecosystems (Node/pnpm/npm/yarn/bun, Python/uv/venv, Go, Rust), missing dependency directories, lockfiles, and the recommended non-destructive fix command.

2. **Bootstrap only what is missing (never destructive)**
   - **Node**: If the worktree lockfile matches the main repo and disk space matters, prefer package-manager install (`pnpm install --frozen-lockfile`, `npm ci`) rather than blind symlinking when native addons or workspace links exist.
   - **Python**: Check for `.venv/` or active interpreter; verify required packages exist before running test runners.
   - **No blind mutations**: Confirm before running heavy installs or modifying shared caches; never delete another worktree's `node_modules` or `.venv`.

3. **Proceed only after clean probe**
   Re-run the checker or a fast `--version` / import probe, then run your test/verify command.
