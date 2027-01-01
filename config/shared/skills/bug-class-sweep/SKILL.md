---
name: bug-class-sweep
description: >-
  Eliminate an entire class of bugs instead of patching a single instance. Trigger right after
  finding or fixing a bug, when the same defect recurs, or when the user asks to 解决一类问题 /
  扫全库 / 举一反三 / 彻底杜绝同类问题.
---

# bug-class-sweep (Fix One, Eliminate the Class)

A single bug is rarely alone. Never stop at a point patch when the same flawed pattern can repeat across sibling files, routes, handlers, or scripts.

## Workflow (4 Steps)

1. **Name the defect signature (not the symptom)**
   Write one concrete sentence capturing *why* the bug happened as a searchable pattern:
   - Good: "Top-level shared mutable variable written by multiple constructors and read later at invocation time."
   - Good: "Shell verification pipeline ending in bare `| tail`, masking non-zero exit codes."
   - Bad: "Button X on page Y failed."

2. **Census the repository BEFORE writing more patches**
   Run one targeted `rg` (or small AST/Python/Node script) across the whole codebase to list **every** matching site:
   - Cap single-point patch attempts at **2**. Once the 2nd instance appears, switch to batch census.
   - Classify each hit: `BUG (same root cause)` | `SAFE (guarded/different contract)` | `UNKNOWN (needs check)`.

3. **Fix cleanly in one batch (or report out-of-scope hits)**
   - Fix all `BUG` sites owned by the shared layer or current task scope in one cohesive change.
   - Do **not** touch unrelated modules silently — if a hit lies outside authorized scope, list exact `file:line` coordinates and risk for the user.

4. **Convert the pattern into a repeatable gate**
   - Add regression tests covering at least the original case plus one sibling edge case.
   - When the same bug class has recurred `>= 2` times, add a cheap deterministic check (lint rule, regex contract check, or test assertion) to the repo's verify command so it cannot silently return.

## Output Contract

Report a compact summary:
- **Signature**: `<1-line pattern>`
- **Census**: `<total hits> -> fixed <N>, safe <M>, deferred <K>` (with `file:line` for deferred items)
- **Verification & Gate**: `<command run + pass/fail>` + `<guard added or why not>`
