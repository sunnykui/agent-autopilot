"""The built-in protected paths cover v1's hard-stop lists, except what is deliberately left to configuration."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from autopilot.gate.executor import BUILT_IN_PROTECTED, is_protected
from autopilot.gate.flow import is_high_risk
from autopilot.kernel.options import HIGH_RISK_DIRS

MANIFEST = Path(__file__).resolve().parents[2] / "skills/agent-autopilot/scripts/ap_core/policy_manifest.json"

# v1 entries that are not part of the general defaults, each with the reason. A new v1 entry must be either
# covered by BUILT_IN_PROTECTED or added here with a reason: the test below fails otherwise.
LEFT_TO_CONFIG = {
    # v1's own files (its workflow, feature map and scripts); v2's rules live in .autopilot/ and .github/.
    "WORKFLOW.md": "v1 workflow file",
    "**/WORKFLOW.md": "v1 workflow file",
    "feature-map.json": "v1 feature map",
    "**/feature-map.json": "v1 feature map",
    "config/autopilot.json": "v1 configuration",
    "scripts/autopilot/**": "one repository's scripts",
    "scripts/autopilot_*.py": "one repository's scripts",
    "scripts/autopilot_*.sh": "one repository's scripts",
    "scripts/issue_autopilot.py": "one repository's scripts",
    "scripts/ap-verify.sh": "one repository's scripts",
    "scripts/verify.sh": "one repository's check scripts: repositories name theirs in paths.protected_extra",
    "scripts/check.sh": "one repository's check scripts: repositories name theirs in paths.protected_extra",
    # Database and deployment layout of the one repository v1 ran in. Migrations are the owner's through
    # migration_dirs (SPEC 6.4) and the high-risk directory "migrations".
    "prisma/**": "a schema directory of one repository (an ORM's)",
    "migrations/**": "migration_dirs and the high-risk directory list",
    "**/migrations/**": "migration_dirs and the high-risk directory list",
    "apps/*/prod/**": "one repository's production manifests",
    "apps/argocd/**": "one repository's deployment layout",
    "**/*argocd*/**": "one repository's deployment layout",
}


def probes(pattern: str) -> list[str]:
    """Concrete paths a v1 pattern means: at the top and, for ``**/``, nested."""
    nested = pattern.startswith("**/")
    rest = pattern[3:] if nested else pattern
    one = "/".join("x" if "**" in segment else segment.replace("*", "x") for segment in rest.split("/"))
    return [one, f"a/b/{one}"] if nested else [one]


class ProtectedDefaultsTest(unittest.TestCase):
    def setUp(self) -> None:
        if not MANIFEST.is_file():
            self.skipTest("the v1 policy manifest is not in this checkout")
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_every_v1_hard_stop_is_protected_or_left_to_config_on_purpose(self) -> None:
        uncovered = []
        for pattern in self.manifest["global_hard_stop_anchored"]:
            if pattern in LEFT_TO_CONFIG:
                continue
            uncovered += [p for p in probes(pattern) if not is_protected(p, BUILT_IN_PROTECTED)]
        for pattern in self.manifest["global_hard_stop_basenames"]:
            # v1 matches these on the file name at any depth, ignoring case
            for path in (pattern.replace("*", "x"), f"a/b/{pattern.replace('*', 'x').upper()}"):
                if not is_protected(path, BUILT_IN_PROTECTED):
                    uncovered.append(path)
        self.assertEqual(uncovered, [], "v1 hard-stop paths the defaults miss: add them or list them in LEFT_TO_CONFIG")

    def test_the_left_to_config_list_has_no_stale_entries(self) -> None:
        known = set(self.manifest["global_hard_stop_anchored"])
        self.assertEqual(sorted(set(LEFT_TO_CONFIG) - known), [])
        for pattern, why in LEFT_TO_CONFIG.items():
            self.assertTrue(why, pattern)

    def test_what_is_left_to_config_is_really_not_in_the_defaults(self) -> None:
        covered = [p for p in LEFT_TO_CONFIG if any(is_protected(x, BUILT_IN_PROTECTED) for x in probes(p))]
        self.assertEqual(covered, [], "listed as left to config but the defaults protect it: remove it from the list")

    def test_every_v1_dependency_file_is_at_least_high_risk(self) -> None:
        # v1 sent every dependency or lock file to the owner. v2 keeps its own rule (SPEC 5, rule 14): two review
        # families, not the owner's signature; what must hold is that no such file is a plain ticket.
        missed = []
        for pattern in self.manifest["dependency_lock_paths"]:
            path = pattern.replace("**/", "a/").replace("*", "x")
            if not is_high_risk([path], HIGH_RISK_DIRS):
                missed.append(path)
        self.assertEqual(missed, [])

    def test_matching_rules(self) -> None:
        rules = ("**/CLAUDE.md", "**/.claude/**", "**/*.pem", ".github/**", "docs/*.md", "**/secrets.*")
        for path in ("CLAUDE.md", "pkg/claude.md", ".claude", ".claude/x", "a/.CLAUDE/b/c", "k.pem", "a/b/k.PEM",
                     ".github/w.yml", "docs/a/b.md", "a/secrets.json"):  # fmt: skip
            self.assertTrue(is_protected(path, rules), path)
        for path in ("CLAUDEx.md", "claude/notes.md", "pem", "a/pem/b", "x.pem.txt", ".githubx/a", "a/.github/w.yml",
                     "a/secrets/x"):  # fmt: skip
            self.assertFalse(is_protected(path, rules), path)

    def test_a_directory_name_is_not_a_file_name(self) -> None:
        # "*credentials*" is a file name rule: a directory of that name does not protect what is in it.
        self.assertTrue(is_protected("a/aws_credentials.json", BUILT_IN_PROTECTED))
        self.assertFalse(is_protected("credentials-docs/readme.md", BUILT_IN_PROTECTED))


class StagingTest(unittest.TestCase):
    """Only the writer's patch, through the patch gate, ever changes what a room holds or the gate commits."""

    gate = Path(__file__).resolve().parent.parent / "autopilot" / "gate"

    def test_references_and_pages_are_read_only_text_never_staged_into_rooms(self) -> None:
        for name in ("references.py", "pagefetch.py"):
            text = (self.gate / name).read_text(encoding="utf-8")
            # The one name references may take from rooms: where saved images sit in a room (beside the repository).
            text = text.replace("from autopilot.gate.rooms import FILES_DIR\n", "")
            for forbidden in ("gate.rooms", "Sandbox", "overlay_files", "stage_workspace", "apply_seed"):
                self.assertNotIn(forbidden, text, f"{name} must stay out of the rooms")

    def test_ticket_images_sit_beside_the_repository_never_in_it(self) -> None:
        # A writer's patch is collected from repo/ only: images staged beside it can never become part of a change.
        from autopilot.gate import rooms

        self.assertNotEqual(rooms.FILES_DIR, rooms.REPO_DIR)
        self.assertNotIn("/", rooms.FILES_DIR)
        self.assertFalse(rooms.FILES_DIR.startswith(rooms.REPO_DIR + "/"))

    def test_a_seed_is_applied_in_the_room_and_comes_back_through_the_patch_gate(self) -> None:
        text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(self.gate.glob("flow*.py")))
        self.assertEqual(text.count("apply_seed"), 2)  # the import and the one use, in the writer step
        # the room's result is collected as a patch and goes to accept_patch, which marks protected paths for approval
        self.assertIn("collect_patch(room, baseline)", text)
        self.assertGreaterEqual(text.count(".accept_patch("), 2)


if __name__ == "__main__":
    unittest.main()
