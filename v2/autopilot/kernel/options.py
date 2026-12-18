"""The built-in option registry: every configurable item, declared once (SPEC §4.4).

Each entry states its type, default, range, which layers may set it, which
direction is "stricter" and what changing it affects. Adding an option means
adding one entry here; nothing else needs to know the key exists.

Options a repository's own policy may set are marked ``ANY_LAYER``. Everything
that names a location on the host or bounds the host's resources stays
host-only. Nothing in this file is ever executed.
"""

from __future__ import annotations

from autopilot.kernel.config import ANY_LAYER, Kind, Option, Schema, Stricter

RISK_CLASSES = ("normal", "high")

HIGH_RISK_DIRS = ("auth", "authn", "authz", "oauth", "login", "session", "sessions", "permissions", "acl", "billing",
                  "payment", "payments", "invoice", "invoices", "security", "crypto", "secrets", "migrations",
                  # v1's money / access-control / privacy directories (the shadow run found v2 missing them)
                  "credits", "credit", "wallet", "pricing", "stripe", "subscriptions", "admin-access", "rbac",
                  "throttle", "guards", "cors", "consent", "privacy", "gdpr", "pii")

# The phrases a ticket names its prerequisites with, by default (option intake.prerequisite_patterns).
PREREQUISITE_PATTERNS = (r"\bdepends\s+on", r"\bblocked\s+by", r"^[\s*>-]*after")

BUILTIN = Schema(
    (
        # -- intake -----------------------------------------------------------
        Option(
            "intake.require_label",
            Kind.BOOL,
            False,
            "Besides being assigned to the owner, a ticket must carry the opt-in label to be picked up.",
            stricter=Stricter.TRUE,
            settable_in=ANY_LAYER,
        ),
        Option(
            "intake.label",
            Kind.STR,
            "autopilot",
            "Name of the opt-in label (used when intake.require_label is on).",
            settable_in=ANY_LAYER,
        ),
        Option(
            "intake.hold_labels",
            Kind.STR_LIST,
            (),
            "More labels that hold a ticket like autopilot-hold (nothing is claimed, written, pushed or merged"
            " for it while one is on its issue), counted only when someone with write access added it.",
            stricter=Stricter.SUPERSET,
            settable_in=ANY_LAYER,
        ),
        Option(
            "intake.prerequisites",
            Kind.BOOL,
            False,
            "A ticket whose text names an open issue of the same repository as its prerequisite (the phrases of"
            " intake.prerequisite_patterns and intake.prerequisite_patterns_extra followed by #N) is not claimed until"
            " that issue is closed; one claimed already waits for it before analysis. Both go on by themselves.",
            stricter=Stricter.TRUE,
            settable_in=ANY_LAYER,
        ),
        Option(
            "intake.prerequisite_patterns",
            Kind.STR_LIST,
            PREREQUISITE_PATTERNS,
            "Regular expressions (case ignored, ^ at a line start) that a ticket names a prerequisite with: \"#N\""
            " (or \"#N, #M\") right after a match is one. The default reads Depends on #N, Blocked by #N and a line"
            " that starts with After #N.",
            stricter=Stricter.SUPERSET,
            settable_in=ANY_LAYER,
        ),
        Option(
            "intake.prerequisite_patterns_extra",
            Kind.STR_LIST,
            (),
            "More such expressions, added to intake.prerequisite_patterns (for example a repository's own language).",
            stricter=Stricter.SUPERSET,
            settable_in=ANY_LAYER,
        ),
        Option(
            "intake.prerequisite_notify_after",
            Kind.INT,
            86400,
            "Seconds a ticket may wait for its prerequisites (intake.prerequisites) before the owner hears of it, once"
            " per set of prerequisites; tickets that name each other are told at once. The wait goes on either way.",
            minimum=0,
            maximum=30 * 86400,
        ),
        Option(
            "intake.read_hosts",
            Kind.STR_LIST,
            (),
            "Web hosts (a name, or *.name for its sub-domains) whose public pages the gate may read when a ticket"
            " links to them. Any other web link is listed as not read. Only the host file sets it: what the gate"
            " fetches is decided by the owner, not by a repository.",
            stricter=Stricter.SUBSET,
        ),
        Option(
            "intake.read_repos",
            Kind.STR_LIST,
            (),
            "Repositories (owner/name) besides the configured ones whose issues, pull requests and files the gate may"
            " read when a ticket links to them. Any other repository is listed as not read, however visible it is to"
            " the gate's token. Only the host file sets it.",
            stricter=Stricter.SUBSET,
        ),
        Option(
            "intake.assignee",
            Kind.STR,
            "",
            "Account whose assigned issues are picked up (the owner). Empty: this repository takes no tickets.",
        ),
        Option(
            "repo.base_branch",
            Kind.STR,
            "main",
            "Branch changes are proposed against and merged into.",
        ),
        # -- work in progress -------------------------------------------------
        Option(
            "slots.max",
            Kind.INT,
            1,
            "Tickets worked on at the same time on this host. More slots: more parallel model and CPU use.",
            minimum=1,
            maximum=8,
            stricter=Stricter.LOWER,
        ),
        Option(
            "slots.ramp",
            Kind.BOOL,
            True,
            "Earn slots one at a time and fall back to one after an incident. Off: always slots.max.",
            stricter=Stricter.TRUE,
        ),
        Option(
            "merge.by_owner",
            Kind.BOOL,
            False,
            "Per repository: a change that passed every check waits for the owner to merge it (a draft-only repo).",
            stricter=Stricter.TRUE,
            settable_in=ANY_LAYER,
        ),
        Option(
            "repo.max_published_open",
            Kind.INT,
            3,
            "Per repository: tickets pushed to the remote and not yet closed. When reached, no new ticket is claimed.",
            minimum=1,
            maximum=20,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        # -- autonomy ---------------------------------------------------------
        # Host-only: each one lets the gate decide where it would otherwise stop for the owner, so a repository's
        # own policy (anyone who can push to it) cannot turn it on. The stops of SPEC §3 stay as they are.
        Option(
            "autonomy.decide_ambiguities",
            Kind.BOOL,
            False,
            "The analyst and the writer settle reversible product, UI, wording and implementation details the ticket"
            " leaves open the way the code around them does, and say so on the pull request, instead of stopping"
            " for the owner. Data, money and access questions still stop.",
            stricter=Stricter.FALSE,
        ),
        Option(
            "autonomy.release_outside_repo",
            Kind.BOOL,
            False,
            "When the analysis finds the cause outside the repository, the diagnosis is posted on the issue, the"
            " issue gets the first hold label (intake.hold_labels, else autopilot-hold) and the ticket is let go,"
            " instead of waiting for the owner. Removing the label lets it be picked up again.",
            stricter=Stricter.FALSE,
        ),
        # The autonomy shadow (gate/autonomy.py): what the gate WOULD decide at a stop for the owner, recorded next
        # to what the owner did. This version acts on nothing: "on" is read as "shadow" (on is not enabled yet).
        Option(
            "autonomy.rules_auto",
            Kind.STR,
            "off",
            "A change to protected paths waiting for the owner's signature is judged by machine checks and an"
            " independent model family; the verdict is recorded (gate decision autoapprove). off: not judged;"
            " shadow: judged and recorded only; on: not enabled in this version, read as shadow.",
            choices=("off", "shadow", "on"),
        ),
        Option(
            "autonomy.owner_waits",
            Kind.STR,
            "off",
            "A ticket waiting for the owner (wake owner:...) is classified: wait for its prerequisite, resume by"
            " itself, let go with a comment, or keep for the owner; the class is recorded (gate decision dispose)."
            " off: not classified; shadow: recorded only; on: not enabled in this version, read as shadow.",
            choices=("off", "shadow", "on"),
        ),
        Option(
            "autonomy.shadow_daily_limit",
            Kind.INT,
            10,
            "Per repository: at most this many model verdicts of autonomy.rules_auto in 24 hours (each costs a"
            " review run). 0: no referee runs; a change that fails a machine check is still recorded as a denial,"
            " one that passes them is not recorded.",
            minimum=0,
            maximum=200,
            stricter=Stricter.LOWER,
        ),
        # -- review -----------------------------------------------------------
        Option(
            "review.families",
            Kind.INT,
            1,
            "Model families that must pass an independent review before a push (ordinary tickets).",
            minimum=1,
            maximum=3,
            stricter=Stricter.HIGHER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "review.families_high_risk",
            Kind.INT,
            2,
            "Model families that must pass an independent review before a push (high-risk tickets).",
            minimum=2,
            maximum=3,
            stricter=Stricter.HIGHER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "review.max_rounds",
            Kind.INT,
            6,
            "Review rounds per ticket over its whole life; when used up the ticket goes to the owner.",
            minimum=1,
            maximum=12,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "review.rounds_on_resume",
            Kind.INT,
            3,
            "Extra review rounds granted when the owner resumes a ticket that ran out of rounds.",
            minimum=1,
            maximum=6,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "review.bench_after_faults",
            Kind.INT,
            3,
            "A reviewer or analyst whose runs failed this many times in a row (timeout, crash, no answer) within 24 h"
            " is benched for 24 h in that role: skipped when reviewers and analysts are chosen, as an agent out of"
            " quota is, so the review-family rules decide whether a ticket goes on or waits. A success resets the"
            " count. 0: never benched.",
            minimum=0,
            maximum=20,
        ),
        Option(
            "work.max_writer_runs",
            Kind.INT,
            10,
            "Writer runs per initial allowance before the ticket pauses as exhausted.",
            minimum=1,
            maximum=30,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "work.max_resumes",
            Kind.INT,
            0,
            "Host-only: maximum plain unedited resumes allowed on an exhausted ticket before requiring an issue"
            " edit/comment or --fresh (0: unlimited).",
            minimum=0,
            maximum=20,
        ),
        Option(
            "work.ticket_cost_stop_usd",
            Kind.FLOAT,
            0.0,
            "A ticket not merged yet whose recorded model cost reaches this many USD goes to the owner once; a resume"
            " gives it the same amount again. 0: no cost stop.",
            minimum=0.0,
            maximum=10000.0,
        ),
        Option(
            "review.parallel",
            Kind.BOOL,
            False,
            "Host-only: run required independent reviewer families concurrently in parallel review rooms and"
            " consolidate their blocking findings into a single writer rework pass.",
            stricter=Stricter.FALSE,
        ),
        Option(
            "review.allow_same_family_on_quota",
            Kind.BOOL,
            False,
            "Host-only: when every independent reviewer family is out of quota or benched, allow an available"
            " reviewer from the writer's family (in a fresh review room) so tickets do not stall for hours.",
            stricter=Stricter.FALSE,
        ),
        Option(
            "review.max_refreshes",
            Kind.INT,
            3,
            "Incremental re-reviews per ticket for head changes that only fix CI or follow the main branch.",
            minimum=0,
            maximum=6,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        # -- patch gate -------------------------------------------------------
        Option(
            "paths.protected_extra",
            Kind.STR_LIST,
            (),
            "Paths protected in addition to the built-in list; a patch touching them goes to the owner.",
            stricter=Stricter.SUPERSET,
            settable_in=ANY_LAYER,
        ),
        Option(
            "paths.high_risk_dirs",
            Kind.STR_LIST,
            HIGH_RISK_DIRS,
            "Directory names that make a ticket high-risk (two families review it) when any changed path runs"
            " through one of them; matched per path segment, ignoring case. Repositories may add their own.",
            stricter=Stricter.SUPERSET,
            settable_in=ANY_LAYER,
        ),
        Option(
            "patch.max_bytes",
            Kind.INT,
            400_000,
            "Largest patch the gate accepts from the workspace. Every reviewer reads the whole change, so this also"
            " bounds what a review must take in.",
            minimum=10_000,
            maximum=50_000_000,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "patch.max_file_bytes",
            Kind.INT,
            5_000_000,
            "Largest single file a patch may add or change (a small patch can unpack into a very large file).",
            minimum=10_000,
            maximum=500_000_000,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "patch.max_files",
            Kind.INT,
            300,
            "Most files one patch may change.",
            minimum=1,
            maximum=5000,
            stricter=Stricter.LOWER,
            settable_in=ANY_LAYER,
        ),
        Option(
            "snapshot.max_bytes",
            Kind.INT,
            200_000_000,
            "Largest repository snapshot handed to a room. Bounds the gate's memory use.",
            minimum=1_000_000,
            maximum=2_000_000_000,
            stricter=Stricter.LOWER,
        ),
        # -- writes to the code host ------------------------------------------
        Option(
            "reconcile.max_tries",
            Kind.INT,
            5,
            "Attempts to settle a write of unknown outcome before it goes to the owner.",
            minimum=1,
            maximum=50,
        ),
        Option(
            "reconcile.settle_seconds",
            Kind.INT,
            60,
            "How long after sending a write the code host's answer 'not there' is not yet believed.",
            minimum=0,
            maximum=3600,
        ),
        Option(
            "ci.pending_notice_seconds",
            Kind.INT,
            7200,
            "Remote checks still pending after this long: the owner is told once (the ticket keeps waiting).",
            minimum=600,
            maximum=172800,
        ),
        Option(
            "ci.base_red_wait_seconds",
            Kind.INT,
            3600,
            "A check that fails on the base branch as well as on a ticket's change: how long the ticket waits"
            " each time (up to three times) instead of going back to the writer.",
            minimum=60,
            maximum=86400,
        ),
        # -- rooms ------------------------------------------------------------
        Option(
            "work.timeout_seconds",
            Kind.INT,
            3600,
            "Longest single writing session.",
            minimum=60,
            maximum=14400,
            stricter=Stricter.LOWER,
            tunable=True,
            settable_in=ANY_LAYER,
        ),
        Option(
            "review.timeout_seconds",
            Kind.INT,
            1200,
            "Longest single review session.",
            minimum=60,
            maximum=7200,
            stricter=Stricter.LOWER,
            tunable=True,
            settable_in=ANY_LAYER,
        ),
        Option(
            "exec.timeout_seconds",
            Kind.INT,
            1800,
            "Longest single test run in the execution room.",
            minimum=30,
            maximum=14400,
            stricter=Stricter.LOWER,
            tunable=True,
            settable_in=ANY_LAYER,
        ),
        Option(
            "work.retries",
            Kind.INT,
            1,
            "Times a failed writing session is started again before the ticket goes to the owner.",
            minimum=0,
            maximum=5,
            stricter=Stricter.LOWER,
            tunable=True,
            settable_in=ANY_LAYER,
        ),
        # -- quality brake and doctor (SPEC §6.5) ---------------------------------
        Option(
            "brake.window_days",
            Kind.INT,
            7,
            "Quality brake: how many days back reverts, acceptance failures and runs without a result are counted.",
            minimum=1,
            maximum=30,
        ),
        Option(
            "brake.max_reverts",
            Kind.INT,
            2,
            "Quality brake: reverts of the gate's merges in the window that pause merging. 0 turns this signal off.",
            minimum=0,
            maximum=50,
        ),
        Option(
            "brake.max_acceptance_failures",
            Kind.INT,
            2,
            "Quality brake: failed acceptance rounds in the window that pause merging. 0 turns this signal off.",
            minimum=0,
            maximum=50,
        ),
        Option(
            "brake.max_no_result_percent",
            Kind.INT,
            20,
            "Quality brake: share (percent) of claimed tickets whose worker died without a result that pauses"
            " merging, once brake.min_runs tickets were claimed. 0 turns this signal off.",
            minimum=0,
            maximum=100,
        ),
        Option(
            "brake.min_runs",
            Kind.INT,
            5,
            "Quality brake: fewest claimed tickets in the window before the no-result share counts.",
            minimum=1,
            maximum=100,
        ),
        Option(
            "checks.required",
            Kind.STR_LIST,
            (),
            "Additional CI check names the gate requires on the pull request head before merging, unioned with"
            " the base branch's own branch-protection checks.",
            stricter=Stricter.SUPERSET,
        ),
        Option(
            "context.rules",
            Kind.STR_LIST,
            ("AGENTS.md", "CLAUDE.md"),
            "Files of the repository (paths, or globs with * inside one directory) that hold its own working rules:"
            " conventions, pitfalls, migration and review rules. The analyst reads every one that exists in full before"
            " planning and names, in the plan, the rules this change must follow; the writer and the reviewers get that"
            " list. A repository fact, not a gate rule: each repository declares its own.",
        ),
        Option(
            "context.rubrics",
            Kind.STR_LIST,
            (),
            "Files of the repository (paths, or globs with * inside one directory) that its CI review judges a change"
            " by. The analyst picks the ones that apply to this change; the writer checks the change against them"
            " before handing it in and the reviewers judge with them, so CI review finds nothing new. Empty: none.",
        ),
        Option(
            "analysis.timeout_seconds",
            Kind.INT,
            1800,
            "Longest analysis before work. The analysis reads the ticket, the repository's rules and the code it"
            " concerns and writes the plan every later step follows: it is given time.",
            minimum=60,
            maximum=7200,
            stricter=Stricter.LOWER,
            tunable=True,
            settable_in=ANY_LAYER,
        ),
        Option(
            "checks.pr_only",
            Kind.STR_LIST,
            (),
            "Required CI check names that only validate pull requests (e.g. pull_request_target review workflows)"
            " and must be ignored when checking whether the base branch itself is red.",
            stricter=Stricter.SUBSET,
        ),
        Option(
            "checks.trigger_comments",
            Kind.STR_LIST,
            (),
            "Comments the gate posts on its pull request, once per head, when a check of checks.pr_only has not"
            " started there and every other required check passed: for a repository whose PR-only check runs only"
            " when asked in a comment (e.g. \"/review\"). The gate's tag follows on later lines, so a command must"
            " be read from the first line. Empty: nothing is posted. Only the host file sets it: what the gate"
            " writes, and any budget the triggered check spends, is the owner's call.",
        ),
        Option(
            "checks.trigger_immediately",
            Kind.BOOL,
            False,
            "Post checks.trigger_comments as soon as a pull request head is published (in parallel with other"
            " required checks, unless another required check has already failed) rather than waiting for every"
            " other required check to finish first. Only the host file sets it.",
        ),
        Option(
            "doctor.gate_merges",
            Kind.BOOL,
            True,
            "A repository whose doctor finds a blocking problem (no required checks, unprotected production"
            " deployment on the base branch) has its merges wait for the owner until it is fixed.",
            stricter=Stricter.TRUE,
        ),
        # -- talking to the owner ---------------------------------------------
        Option(
            "notify.digest_hour",
            Kind.INT,
            9,
            "Local hour at which the daily digest is sent.",
            minimum=0,
            maximum=23,
        ),
        Option(
            "notify.owner_idle_days",
            Kind.INT,
            3,
            "Days without an owner reaction after which the digest pins a reminder (nothing is released).",
            minimum=1,
            maximum=30,
        ),
        Option(
            "notify.issue_comments",
            Kind.BOOL,
            True,
            "When a ticket waits for the owner (a pause, an approval, used-up rounds), the gate says why and what to"
            " do in one comment on the ticket's issue, once per cause. Off: the owner hears only through the"
            " notifier and the daily report. The text is gate-written and has credentials masked, but an issue is"
            " as public as its repository: turn it off for a public one if the reasons should stay private.",
        ),
        # -- the host ---------------------------------------------------------
        Option(
            "host.max_load_per_cpu",
            Kind.FLOAT,
            1.5,
            "Before a writer, test or review room starts: when the 1-minute load average per CPU is above this, the"
            " ticket waits a few minutes instead (an ordinary resource wait).",
            minimum=0.1,
            maximum=100.0,
            stricter=Stricter.LOWER,
        ),
        Option(
            "host.max_cpu_steal_percent",
            Kind.FLOAT,
            30.0,
            "Same, for the share of CPU time other virtual machines took from this one, sampled from /proc/stat.",
            minimum=1.0,
            maximum=100.0,
            stricter=Stricter.LOWER,
        ),
        Option(
            "host.min_free_disk_gb",
            Kind.FLOAT,
            5.0,
            "Same, for free space (GB) on the file systems of [gate] disk_paths (default: the mirrors directory).",
            minimum=0.0,
            maximum=100000.0,
            stricter=Stricter.HIGHER,
        ),
        Option(
            "host.wait_seconds",
            Kind.INT,
            30,  # 2026-12-08: was 300; a busy host is looked at again within the pass interval
            "How long a ticket waits before the host is looked at again once it was too busy.",
            minimum=30,
            maximum=3600,
        ),
        # -- verification -----------------------------------------------------
        Option(
            "verify.undetermined_minutes",
            Kind.INT,
            30,
            "Total time production verification may stay 'cannot tell' before it is treated as unverified.",
            minimum=5,
            maximum=240,
            stricter=Stricter.LOWER,
        ),
        # -- retrospective ----------------------------------------------------
        Option(
            "retro.max_minutes",
            Kind.INT,
            5,
            "Longest per-ticket retrospective.",
            minimum=1,
            maximum=30,
            stricter=Stricter.LOWER,
            tunable=True,
        ),
        Option(
            "retro.max_cost_share",
            Kind.FLOAT,
            0.05,
            "Largest share of a ticket's cost its retrospective may spend.",
            minimum=0.0,
            maximum=0.25,
            stricter=Stricter.LOWER,
        ),
        Option(
            "retro.writer_lessons",
            Kind.INT,
            3,
            "Maximum earlier repository lessons handed to a writer round.",
            minimum=1,
            maximum=12,
            stricter=Stricter.LOWER,
            tunable=True,
        ),
        Option(
            "retro.auto_apply_checklist",
            Kind.BOOL,
            False,
            "Host-only: automatically apply proven checklist promotions (static gate-authored questions, zero model"
            " text) and retirements when statistical thresholds are met.",
            stricter=Stricter.FALSE,
        ),
        Option(
            "retro.dream_min_lessons",
            Kind.INT,
            6,
            "Unconsolidated repository lessons before an idle Dreaming consolidation pass runs.",
            minimum=1,
            maximum=50,
            stricter=Stricter.LOWER,
            tunable=True,
        ),
        Option(
            "retro.dream_max_minutes",
            Kind.INT,
            10,
            "Longest offline Dreaming memory consolidation pass.",
            minimum=1,
            maximum=30,
            stricter=Stricter.LOWER,
            tunable=True,
        ),
    )
)
