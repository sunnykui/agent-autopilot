#!/usr/bin/env python3
"""Serializable receipts for sync.Transaction; never records raw file contents."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import TYPE_CHECKING, Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

if TYPE_CHECKING:
    from config.scripts.sync import Transaction


def fingerprint(path: Path) -> dict[str, Any] | None:
    if path.is_symlink():
        return {"link": os.readlink(path)}
    if not path.exists():
        return None
    mode = stat.S_IMODE(path.stat().st_mode)
    if path.is_file():
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        return {"sha256": digest.hexdigest(), "mode": mode}
    if path.is_dir():
        return {
            "directory": {p.name: fingerprint(p) for p in sorted(path.iterdir())},
            "mode": mode,
        }
    raise ValueError(f"Unsupported transaction object: {path}")


def save(transaction: Transaction, *, home: Path) -> Path:
    def pairs(values: list[tuple[Path, Path]]) -> list[list[str]]:
        return [[str(a), str(b)] for a, b in values]

    def link_pairs(values: list[tuple[Path, str | None]]) -> list[list[str | None]]:
        return [[str(a), b] for a, b in values]

    paths: set[Path] = (
        {p for _, p in transaction.moved}
        | set(transaction.created)
        | {p for p, _ in transaction.replaced_links}
        | {p for _, p in transaction.copied}
        | {p for _, p in transaction.external_moves}
    )
    paths.update(transaction.generated_stages)
    backups = {p for p, _ in transaction.moved + transaction.copied + transaction.external_moves}
    data: dict[str, Any] = {
        "schema_version": 2,
        "home": str(home.resolve()),
        "backup_fingerprints": {str(p): fingerprint(p) for p in sorted(backups)},
        "moved": pairs(transaction.moved),
        "created": [str(p) for p in transaction.created],
        "replaced_links": link_pairs(transaction.replaced_links),
        "copied": pairs(transaction.copied),
        "external_moves": pairs(transaction.external_moves),
        "generated_stages": [str(p) for p in transaction.generated_stages],
        "written_hashes": {str(p): h for p, h in transaction.written_hashes.items()},
        "expected_after": {str(p): fingerprint(p) for p in sorted(paths)},
    }
    destination = transaction.backup_root / "transaction.json"
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    return destination


def restore(receipt: Path, *, apply: bool = False) -> dict[str, Any]:
    from config.scripts.sync import SyncLock

    resolved_receipt = receipt.resolve(strict=True)
    data = json.loads(resolved_receipt.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid transaction receipt JSON")
    raw_home = data.get("home")
    if not isinstance(raw_home, str) or not raw_home:
        raise ValueError("Receipt is missing installation home")
    home = Path(raw_home)
    if not home.is_absolute() or not home.is_dir():
        raise ValueError("Receipt has an invalid installation home")
    with SyncLock(home) if apply else nullcontext():
        return _restore_checked(resolved_receipt, data, apply=apply)


def _ensure_backup_contained(backup_path: Path, backup_dir: Path) -> None:
    if ".." in backup_path.parts:
        raise ValueError("Rollback backup path contains parent traversal")
    resolved_dir = backup_dir.resolve()
    parent_resolved = backup_path.parent.resolve()
    if not parent_resolved.is_relative_to(resolved_dir):
        raise ValueError("Rollback backup is outside its private transaction folder")
    if (
        not backup_path.is_symlink()
        and backup_path.exists()
        and not backup_path.resolve().is_relative_to(resolved_dir)
    ):
        raise ValueError("Rollback backup resolves outside its private transaction folder")


def _restore_checked(receipt: Path, data: dict[str, Any], *, apply: bool) -> dict[str, Any]:
    from config.scripts.sync import Transaction

    schema = data.get("schema_version")
    if schema not in {1, 2}:
        raise ValueError("Unsupported transaction receipt")
    expected_after = data.get("expected_after")
    if not isinstance(expected_after, dict):
        raise ValueError("Receipt missing expected_after mapping")
    conflicts = [p for p, expected in expected_after.items() if fingerprint(Path(p)) != expected]
    if conflicts:
        raise RuntimeError("Changed since installation; nothing restored: " + ", ".join(conflicts))
    affected = (
        {p for _, p in data["moved"]}
        | set(data["created"])
        | {p for p, _ in data["replaced_links"]}
        | {p for _, p in data["copied"]}
        | {p for _, p in data["external_moves"]}
        | set(data["generated_stages"])
    )
    if affected != set(expected_after):
        raise ValueError("Receipt mutation paths do not match the checked objects")
    backups = {p for p, _ in data["moved"] + data["copied"] + data["external_moves"]}
    if schema == 2:
        expected_backups = data.get("backup_fingerprints", {})
        if not isinstance(expected_backups, dict) or set(expected_backups) != backups or any(
            expected_backups[p] is None or fingerprint(Path(p)) != expected_backups[p] for p in backups
        ):
            raise RuntimeError("Rollback backup changed or missing; nothing restored")
    for key in ("moved", "copied", "external_moves"):
        for name, _ in data[key]:
            p = Path(name)
            _ensure_backup_contained(p, receipt.parent)
            if not p.exists() and not p.is_symlink():
                raise RuntimeError(f"Missing rollback backup: {p}")
    report: dict[str, Any] = {
        "mode": "apply" if apply else "preview",
        "objects": len(expected_after),
        "conflicts": [],
        "backup_integrity": "verified" if schema == 2 else "legacy-unavailable",
    }
    if not apply:
        return report
    tx = Transaction(receipt.parent, capture_config=False)
    tx.moved = [(Path(a), Path(b)) for a, b in data["moved"]]
    tx.created = [Path(p) for p in data["created"]]
    tx.replaced_links = [(Path(a), b) for a, b in data["replaced_links"]]
    tx.copied = [(Path(a), Path(b)) for a, b in data["copied"]]
    tx.external_moves = [(Path(a), Path(b)) for a, b in data["external_moves"]]
    tx.generated_stages = [Path(p) for p in data["generated_stages"]]
    tx.written_hashes = {Path(p): str(h) for p, h in data["written_hashes"].items()}
    tx.rollback()
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Preview or restore one reviewed installation; conflicts abort without changes."
    )
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    print(json.dumps(restore(args.receipt, apply=args.apply), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
