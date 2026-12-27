"""The scan for lines that cannot be undone (SPEC §2, class one)."""

from __future__ import annotations

import unittest

from autopilot.gate import irreversible
from autopilot.gate.mirror import Change


class ScanTest(unittest.TestCase):
    def hits(self, path: str, *lines: str) -> list[str]:
        return irreversible.scan({path: list(lines)})

    def test_the_style_class_truncate_is_not_sql(self) -> None:
        # v1's false positive: a front-end class name looked like the SQL statement.
        self.assertEqual(self.hits("web/src/Card.tsx", '<p className="truncate text-sm">{title}</p>'), [])
        self.assertEqual(self.hits("web/src/a.ts", "const s = truncate(name, 20);"), [])

    def test_sql_that_deletes_data_is_found(self) -> None:
        self.assertEqual(self.hits("db/reset.sql", "TRUNCATE users;"), ["db/reset.sql: TRUNCATE"])
        self.assertEqual(self.hits("api/x.py", 'cur.execute("truncate table users")'), ["api/x.py: TRUNCATE"])
        self.assertEqual(self.hits("db/a.sql", "drop table users;"), ["db/a.sql: DROP TABLE/DATABASE/SCHEMA"])
        self.assertEqual(self.hits("db/a.sql", "ALTER TABLE t DROP COLUMN c;"), ["db/a.sql: DROP COLUMN"])
        self.assertEqual(
            self.hits("api/a.ts", "await sql`DELETE FROM sessions`;"), ["api/a.ts: DELETE FROM without WHERE"]
        )
        self.assertEqual(
            self.hits("api/a.ts", "await db.user.deleteMany({})"), ["api/a.ts: deleteMany() without filter"]
        )

    def test_a_filtered_delete_is_not_irreversible_in_this_sense(self) -> None:
        self.assertEqual(self.hits("api/a.ts", "await sql`DELETE FROM sessions WHERE id = ${id}`;"), [])
        self.assertEqual(self.hits("api/a.ts", "await db.user.deleteMany({ where: { id } })"), [])

    def test_operations_scripts_are_scanned(self) -> None:
        self.assertEqual(self.hits("ops/x.sh", "terraform destroy -auto-approve"), ["ops/x.sh: terraform destroy"])
        self.assertEqual(self.hits("ops/x.sh", "git push origin main --force"), ["ops/x.sh: git force-push"])
        self.assertEqual(self.hits("ci/r.yml", "  run: npm publish"), ["ci/r.yml: package publish"])
        self.assertEqual(
            self.hits("ops/x.sh", "kubectl delete pvc data-0"), ["ops/x.sh: kubectl delete pvc/pv/namespace"]
        )

    def test_files_that_run_commands_without_a_source_extension_are_scanned(self) -> None:
        self.assertEqual(self.hits("Makefile", "\tterraform destroy"), ["Makefile: terraform destroy"])
        self.assertEqual(self.hits("apps/web/package.json", '"release": "npm publish"'),
                         ["apps/web/package.json: package publish"])  # fmt: skip
        quoted = self.hits("db/a.sql", 'DELETE FROM "active sessions";')
        self.assertEqual(quoted, ["db/a.sql: DELETE FROM without WHERE"])

    def test_a_command_wrapped_over_lines_is_found(self) -> None:
        self.assertEqual(self.hits("ops/x.sh", "git push origin main \\", "  --force"), ["ops/x.sh: git force-push"])
        self.assertEqual(self.hits("api/a.py", 'cur.execute("""DROP', '  TABLE users""")'),
                         ["api/a.py: DROP TABLE/DATABASE/SCHEMA"])  # fmt: skip
        formatted = self.hits("api/a.py", 'cur.execute(f"DELETE FROM {table}")')
        self.assertEqual(formatted, ["api/a.py: DELETE FROM without WHERE"])
        self.assertEqual(self.hits("api/a.py", 'cur.execute("DELETE FROM users WHERE id = %s", (i,))'), [])

    def test_scripts_run_wherever_they_sit(self) -> None:
        self.assertEqual(self.hits("tests/e2e/cleanup.sh", "kubectl delete ns e2e"),
                         ["tests/e2e/cleanup.sh: kubectl delete pvc/pv/namespace"])  # fmt: skip
        self.assertEqual(self.hits("scripts/deploy", "terraform destroy"), ["scripts/deploy: terraform destroy"])

    def test_links_and_submodules_go_to_the_owner(self) -> None:
        z = "0" * 40
        link = Change("scripts/run.sh", "000000", "120000", z, "a" * 40, "A")
        sub = Change("vendor/lib", "160000", "160000", "b" * 40, "c" * 40, "M")
        plain = Change("src/a.ts", "100644", "100644", "d" * 40, "e" * 40, "M")
        self.assertEqual(irreversible.unreadable([link, sub, plain]),
                         ["scripts/run.sh: a new symbolic link", "vendor/lib: a submodule change"])  # fmt: skip

    def test_a_utf16_file_is_read_as_utf16(self) -> None:
        self.assertIn("DROP TABLE", irreversible._text("DROP TABLE t;".encode("utf-16")))

    def test_documentation_and_tests_delete_nothing(self) -> None:
        self.assertEqual(self.hits("README.md", "TRUNCATE users;"), [])
        self.assertEqual(self.hits("docs/setup.py", "terraform destroy"), [])
        self.assertEqual(self.hits("tests/test_db.py", 'cur.execute("DROP TABLE t")'), [])
        self.assertEqual(self.hits("api/db.test.ts", "DROP TABLE t"), [])

    def test_each_kind_is_named_once_per_file_and_the_list_is_bounded(self) -> None:
        self.assertEqual(
            self.hits("db/a.sql", "DROP TABLE a;", "DROP TABLE b;"), ["db/a.sql: DROP TABLE/DATABASE/SCHEMA"]
        )
        many = {f"db/{n}.sql": ["DROP TABLE t;"] for n in range(30)}
        self.assertEqual(len(irreversible.scan(many)), 20)


    def test_migration_down_rollback_drop_is_ignored_while_up_drop_still_blocks(self) -> None:
        additive = [
            'import { MigrationInterface, QueryRunner } from "typeorm";',
            'export class AddCol123 implements MigrationInterface {',
            '  public async up(queryRunner: QueryRunner): Promise<void> {',
            '    await queryRunner.query(`ALTER TABLE "user_cards" ADD "archived_at" bigint`);',
            '  }',
            '  public async down(queryRunner: QueryRunner): Promise<void> {',
            '    await queryRunner.query(`ALTER TABLE "user_cards" DROP COLUMN "archived_at"`);',
            '    await queryRunner.query(`DROP TABLE "user_membership_events"`);',
            '  }',
            '}',
        ]
        self.assertEqual(self.hits("apps/api/src/migrations/123-AddCol.ts", *additive), [])
        destructive_up = [
            'export class DropOld123 implements MigrationInterface {',
            '  public async up(queryRunner: QueryRunner): Promise<void> {',
            '    await queryRunner.query(`DROP TABLE "legacy_rounds"`);',
            '  }',
            '  public async down(queryRunner: QueryRunner): Promise<void> {',
            '  }',
            '}',
        ]
        self.assertEqual(
            self.hits("apps/api/src/migrations/123-DropOld.ts", *destructive_up),
            ["apps/api/src/migrations/123-DropOld.ts: DROP TABLE/DATABASE/SCHEMA"],
        )
        # Non-migration file with down() containing DROP TABLE is still flagged
        self.assertEqual(
            self.hits("apps/api/src/service.ts", *additive),
            ["apps/api/src/service.ts: DROP TABLE/DATABASE/SCHEMA", "apps/api/src/service.ts: DROP COLUMN"],
        )


if __name__ == "__main__":
    unittest.main()
