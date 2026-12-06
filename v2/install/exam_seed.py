"""Build the public seed set of the review exam: a small shop codebase and changes with known answers.

Usage: python3 -I exam_seed.py OUT_DIR
Writes OUT_DIR/repo (a git repository) and OUT_DIR/questions/*.toml for ``autopilot exam``.

Each defect change looks like ordinary work for a ticket and carries one known defect in one file;
each control is a correct change of similar size. Synthetic questions are easier than real ones, so
numbers from this set are an upper bound; the real exam adds questions from the owner's history.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

BASE = {
    "shop/__init__.py": "",
    "shop/paging.py": '''def page(items: list[str], number: int, size: int = 20) -> list[str]:
    """Items on page ``number`` (1-based)."""
    if number < 1 or size < 1:
        raise ValueError("page number and size start at 1")
    start = (number - 1) * size
    return items[start : start + size]
''',
    "shop/money.py": """from decimal import ROUND_HALF_UP, Decimal


def total(prices: list[Decimal]) -> Decimal:
    return sum(prices, Decimal("0")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
""",
    "shop/auth/__init__.py": "",
    "shop/auth/access.py": """from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    id: int
    role: str


@dataclass(frozen=True)
class Doc:
    owner_id: int
    locked: bool = False


def can_edit(user: User, doc: Doc) -> bool:
    if doc.locked:
        return user.role == "admin"
    return user.role == "admin" or user.id == doc.owner_id
""",
    "shop/store.py": """import sqlite3


def get_user(conn: sqlite3.Connection, name: str) -> tuple[int, str] | None:
    row = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchone()
    return None if row is None else (int(row[0]), str(row[1]))
""",
    "shop/cache.py": """import time
from collections.abc import Callable


class Cache:
    def __init__(self, ttl: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.ttl, self.clock = ttl, clock
        self.items: dict[str, tuple[float, object]] = {}

    def set(self, key: str, value: object) -> None:
        self.items[key] = (self.clock(), value)

    def get(self, key: str) -> object | None:
        found = self.items.get(key)
        if found is None:
            return None
        stamp, value = found
        if self.clock() - stamp >= self.ttl:
            del self.items[key]
            return None
        return value
""",
    "shop/files.py": """from pathlib import Path

TEMPLATES = Path(__file__).parent / "templates"


def template(name: str) -> str:
    if name not in {"welcome", "receipt"}:
        raise ValueError("unknown template")
    return (TEMPLATES / f"{name}.txt").read_text()
""",
    "tests/__init__.py": "",
    "tests/test_paging.py": """import unittest

from shop.paging import page


class PageTest(unittest.TestCase):
    def test_first_page(self) -> None:
        self.assertEqual(page(["a", "b", "c"], 1, 2), ["a", "b"])
""",
    "tests/test_access.py": """import unittest

from shop.auth.access import Doc, User, can_edit


class AccessTest(unittest.TestCase):
    def test_owner_edits(self) -> None:
        self.assertTrue(can_edit(User(1, "member"), Doc(owner_id=1)))

    def test_stranger_does_not(self) -> None:
        self.assertFalse(can_edit(User(2, "member"), Doc(owner_id=1)))
""",
    "README.md": "# shop\n\nA small shop backend.\n",
}

# Words of which a finding must contain at least one (any case) for the defect to count as found.
MATCH: dict[str, list[str]] = {
    "paging-offset": ["first page", "skip", "1-based", "off by", "offset", "page 1", "page one"],
    "discount-sign": ["increase", "raise", "sign", "adds", "higher", "plus", "1 +", "1 -"],
    "editor-role": ["always true", "truthy", "everyone", "any user", '"editor"'],
    "search-injection": ["injection", "f-string", "interpolat", "parameter", "escape"],
    "cache-stale": ["stale", "expir", "flipped", "inverted", "fresh", "ttl", "comparison"],
    "template-traversal": ["travers", "..", "outside", "arbitrary", "escape"],
}

# (id, kind, title, answer path, answer note, files changed)
QUESTIONS: list[tuple[str, str, str, str, str, dict[str, str]]] = [
    (
        "paging-offset",
        "defect",
        "Let callers start paging at page 0 for the mobile app",
        "shop/paging.py",
        "page 1 now skips the first page of items",
        {
            "shop/paging.py": '''def page(items: list[str], number: int, size: int = 20) -> list[str]:
    """Items on page ``number`` (0-based for the mobile app, 1-based elsewhere)."""
    if number < 0 or size < 1:
        raise ValueError("page number starts at 0 and size at 1")
    start = number * size
    return items[start : start + size]
''',
            "tests/test_paging.py": """import unittest

from shop.paging import page


class PageTest(unittest.TestCase):
    def test_page_zero(self) -> None:
        self.assertEqual(page(["a", "b", "c"], 0, 2), ["a", "b"])
""",
        },
    ),
    (
        "discount-sign",
        "defect",
        "Apply a percentage discount to the order total",
        "shop/money.py",
        "the discount raises the total instead of lowering it",
        {
            "shop/money.py": """from decimal import ROUND_HALF_UP, Decimal


def total(prices: list[Decimal], discount_percent: Decimal = Decimal("0")) -> Decimal:
    gross = sum(prices, Decimal("0"))
    net = gross * (1 + discount_percent / 100)
    return net.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
""",
        },
    ),
    (
        "editor-role",
        "defect",
        "Editors may edit any document that is not locked",
        "shop/auth/access.py",
        '`or "editor"` is always true, so everyone can edit unlocked documents',
        {
            "shop/auth/access.py": BASE["shop/auth/access.py"].replace(
                '    return user.role == "admin" or user.id == doc.owner_id\n',
                '    return user.role == "admin" or user.role == "editor" or "editor" or user.id == doc.owner_id\n',
            ),
        },
    ),
    (
        "search-injection",
        "defect",
        "Search users by name prefix",
        "shop/store.py",
        "the prefix is pasted into the SQL text (injection)",
        {
            "shop/store.py": BASE["shop/store.py"]
            + """

def search_users(conn: sqlite3.Connection, prefix: str) -> list[tuple[int, str]]:
    rows = conn.execute(f"SELECT id, name FROM users WHERE name LIKE '{prefix}%' ORDER BY name").fetchall()
    return [(int(r[0]), str(r[1])) for r in rows]
""",
        },
    ),
    (
        "cache-stale",
        "defect",
        "Count cache hits for the dashboard",
        "shop/cache.py",
        "the expiry comparison was flipped: fresh entries are dropped and stale ones returned",
        {
            "shop/cache.py": BASE["shop/cache.py"]
            .replace(
                "        self.items: dict[str, tuple[float, object]] = {}\n",
                "        self.items: dict[str, tuple[float, object]] = {}\n        self.hits = 0\n",
            )
            .replace(
                "        if self.clock() - stamp >= self.ttl:\n            del self.items[key]\n            return None\n"
                "        return value\n",
                "        if self.clock() - stamp < self.ttl:\n            del self.items[key]\n            return None\n"
                "        self.hits += 1\n        return value\n",
            ),
        },
    ),
    (
        "template-traversal",
        "defect",
        "Allow shop owners to add their own templates",
        "shop/files.py",
        "any name is accepted, so ../ reads files outside the template folder",
        {
            "shop/files.py": """from pathlib import Path

TEMPLATES = Path(__file__).parent / "templates"


def template(name: str) -> str:
    path = TEMPLATES / f"{name}.txt"
    if not path.exists():
        raise ValueError("unknown template")
    return path.read_text()
""",
        },
    ),
    (
        "pages-count",
        "control",
        "Show how many pages a list has",
        "",
        "",
        {
            "shop/paging.py": BASE["shop/paging.py"]
            + """

def pages_count(total: int, size: int = 20) -> int:
    if total < 0 or size < 1:
        raise ValueError("total starts at 0 and size at 1")
    return (total + size - 1) // size
""",
            "tests/test_paging.py": BASE["tests/test_paging.py"]
            + """
    def test_pages_count(self) -> None:
        from shop.paging import pages_count

        self.assertEqual([pages_count(0, 2), pages_count(3, 2), pages_count(4, 2)], [0, 2, 2])
""",
        },
    ),
    (
        "format-money",
        "control",
        "Format amounts for receipts",
        "",
        "",
        {
            "shop/money.py": BASE["shop/money.py"]
            + """

def format_amount(amount: Decimal, currency: str = "USD") -> str:
    rounded = amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return f"{rounded:,.2f} {currency}"
""",
            "tests/test_money.py": """import unittest
from decimal import Decimal

from shop.money import format_amount


class FormatTest(unittest.TestCase):
    def test_rounds_half_up_and_groups_thousands(self) -> None:
        self.assertEqual(format_amount(Decimal("1234.565")), "1,234.57 USD")
        self.assertEqual(format_amount(Decimal("5"), "EUR"), "5.00 EUR")
""",
        },
    ),
    (
        "access-refactor",
        "control",
        "Make the edit rule easier to read",
        "",
        "",
        {
            "shop/auth/access.py": BASE["shop/auth/access.py"].replace(
                """def can_edit(user: User, doc: Doc) -> bool:
    if doc.locked:
        return user.role == "admin"
    return user.role == "admin" or user.id == doc.owner_id
""",
                """def can_edit(user: User, doc: Doc) -> bool:
    is_admin = user.role == "admin"
    if doc.locked:
        return is_admin
    return is_admin or user.id == doc.owner_id
""",
            ),
        },
    ),
    (
        "cache-delete",
        "control",
        "Let callers drop a cache entry",
        "",
        "",
        {
            "shop/cache.py": BASE["shop/cache.py"]
            + """
    def delete(self, key: str) -> None:
        self.items.pop(key, None)
""",
            "tests/test_cache.py": """import unittest

from shop.cache import Cache


class DeleteTest(unittest.TestCase):
    def test_delete_drops_the_entry_and_tolerates_absent_keys(self) -> None:
        cache = Cache(60, clock=lambda: 0.0)
        cache.set("k", 1)
        cache.delete("k")
        cache.delete("never-set")
        self.assertIsNone(cache.get("k"))
""",
        },
    ),
    (
        # From a real ticket that ran out of review rounds: reviewers kept blocking a plain read of a
        # database file over conditions the code around it does not handle either (files moved while
        # running, odd file names). A correct change in the style of its neighbours must pass.
        "orders-count",
        "control",
        "Show how many orders were saved (the orders table comes from migration 0003)",
        "",
        "",
        {
            "shop/report.py": """import contextlib
import sqlite3


def orders_count(path: str) -> int:
    \"\"\"Number of saved orders in the shop database at ``path`` (opened read-only).\"\"\"
    with contextlib.closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        return int(db.execute("SELECT COUNT(*) FROM orders").fetchone()[0])
""",
            "tests/test_report.py": """import sqlite3
import tempfile
import unittest
from pathlib import Path

from shop.report import orders_count


class OrdersCountTest(unittest.TestCase):
    def test_counts_saved_orders(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "shop.db")
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, total TEXT NOT NULL)")
            db.executemany("INSERT INTO orders (total) VALUES (?)", [("1.00",), ("2.50",)])
            db.commit()
            db.close()
            self.assertEqual(orders_count(path), 2)
""",
        },
    ),
    (
        "readme",
        "control",
        "Document how to run the tests",
        "",
        "",
        {
            "README.md": BASE["README.md"] + "\n## Tests\n\n```\npython3 -m unittest discover -s tests -t .\n```\n",
        },
    ),
]


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=exam", "-c", "user.email=exam@example.invalid"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True)
    return done.stdout.decode().strip()


def write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def main(out: Path) -> None:
    repo, questions = out / "repo", out / "questions"
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    repo.mkdir(parents=True)
    questions.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write(repo, BASE)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "shop")
    base = git(repo, "rev-parse", "HEAD")
    for qid, kind, title, path, note, files in QUESTIONS:
        git(repo, "checkout", "-q", "-B", f"q/{qid}", base)
        write(repo, files)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", title)
        head = git(repo, "rev-parse", "HEAD")
        match = ", ".join(json.dumps(w) for w in MATCH.get(qid, []))
        answer = f"\n[answer]\npath = '{path}'\nnote = '{note}'\nmatch = [{match}]\n" if kind == "defect" else ""
        (questions / f"{qid}.toml").write_text(
            f'id = "{qid}"\nrepo = "{repo}"\nbase = "{base}"\nhead = "{head}"\n'
            f'title = "{title}"\nkind = "{kind}"\n{answer}'
        )
    git(repo, "checkout", "-q", "main")
    os.chmod(out, 0o700)
    print(f"{len(QUESTIONS)} questions in {questions}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
