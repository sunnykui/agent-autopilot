"""The testbed's deployment environments: a tiny stand-in for a cluster that follows a GitOps repository.

Not part of autopilot. One reconciler per environment, run as its own system user::

    testenv.py reconcile --env dev --port 18101 --deploy DEPLOY.git --store ARTIFACTS --state STATE_DIR
    testenv.py migrate --env dev --state STATE_DIR NAME      # the owner applies a migration by hand
    testenv.py migrate --env dev --state STATE_DIR --stdin NAME < migrations/NAME   # from the merged code

The reconciler reads ``<env>.json`` on the deploy repository's main branch every two seconds. A new
digest is unpacked from ``ARTIFACTS/<hex>.tar`` and started (``python3 app.py`` with PORT, APP_DIGEST and
APP_DB). If it does not answer /health within 20 seconds the previous version is started again, so the
environment keeps serving what it served (like a rolling update that never completes). A crashed app is
restarted. The environment's database is ``STATE_DIR/app.db``; its ``schema_migrations`` table is the
migration record. The reconciler serves it on ``PORT + 1`` at /migrations, read from the database
itself, so it can be read whatever version runs (or none).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HEALTH_SECONDS = 20


def declared(deploy: Path, env: str) -> str | None:
    done = subprocess.run(
        ["git", "-c", "safe.directory=*", "--git-dir", str(deploy), "show", f"main:{env}.json"],
        capture_output=True, check=False, env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1"},
    )
    if done.returncode != 0:
        return None
    try:
        return str(json.loads(done.stdout)["digest"])
    except (ValueError, KeyError):
        return None


def unpack(store: Path, digest: str, releases: Path) -> Path | None:
    hexdigest = digest.removeprefix("sha256:")
    target = releases / hexdigest
    if target.is_dir():
        return target
    archive = store / f"{hexdigest}.tar"
    if not archive.is_file():
        return None
    scratch = releases / f".{hexdigest}.part"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    with tarfile.open(archive) as tar:
        tar.extractall(scratch, filter="data")
    scratch.rename(target)
    return target


def healthy(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as reply:
            return reply.status == 200
    except OSError:
        return False


def start(release: Path, digest: str, port: int, state: Path) -> subprocess.Popen[bytes]:
    env = {"PATH": "/usr/bin:/bin", "PORT": str(port), "APP_DIGEST": digest, "APP_DB": str(state / "app.db")}
    log = (state / "app.log").open("ab")
    return subprocess.Popen([sys.executable, "-s", "-E", "app.py"], cwd=release, env=env, stdout=log, stderr=log)


def stop(process: subprocess.Popen[bytes] | None) -> None:
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def come_up(release: Path, digest: str, port: int, state: Path) -> subprocess.Popen[bytes] | None:
    process = start(release, digest, port, state)
    deadline = time.time() + HEALTH_SECONDS
    while time.time() < deadline:
        if process.poll() is not None:
            return None
        if healthy(port):
            return process
        time.sleep(0.3)
    stop(process)
    return None


def applied(db: Path) -> list[str]:
    if not db.exists():
        return []
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY)")
        return sorted(row[0] for row in conn.execute("SELECT name FROM schema_migrations"))


def serve_record(port: int, db: Path) -> None:
    class Record(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/migrations":
                self.send_error(404)
                return
            body = json.dumps({"applied": applied(db)}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Record)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def reconcile(args: argparse.Namespace) -> None:
    state, store, deploy = Path(args.state), Path(args.store), Path(args.deploy)
    serve_record(args.port + 1, state / "app.db")
    releases = state / "releases"
    releases.mkdir(parents=True, exist_ok=True)
    current: tuple[str, Path] | None = None
    process: subprocess.Popen[bytes] | None = None
    while True:
        wanted = declared(deploy, args.env)
        if wanted and (current is None or wanted != current[0]):
            release = unpack(store, wanted, releases)
            if release is not None:
                stop(process)
                fresh = come_up(release, wanted, args.port, state)
                if fresh is not None:
                    process, current = fresh, (wanted, release)
                    print(f"{args.env}: serving {wanted}", flush=True)
                else:
                    print(f"{args.env}: {wanted} did not come up; keeping the previous version", flush=True)
                    process = come_up(current[1], current[0], args.port, state) if current else None
        elif current is not None and (process is None or process.poll() is not None):
            process = come_up(current[1], current[0], args.port, state)  # restart a crashed app
        time.sleep(2)


def _statements(sql: str) -> list[str]:
    """The script's statements, split at each semicolon where SQLite says a statement is complete (so
    semicolons inside strings and trigger bodies stay where they are)."""
    out, current = [], ""
    for char in sql:
        current += char
        if char == ";" and sqlite3.complete_statement(current):
            out.append(current.strip())
            current = ""
    if current.strip():
        out.append(current.strip())
    return [statement for statement in out if statement.rstrip(";").strip()]


def _no_transaction_control(action: int, *args: object) -> int:
    """The migration may not commit or roll back on its own: only the surrounding transaction does."""
    if action in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def migrate(args: argparse.Namespace) -> None:
    """Apply one migration and record it (the owner's manual step). The SQL comes from a release unpacked
    here, or (``--stdin``) from the merged code: a release that needs the migration is not deployed
    before the migration is applied, so its files are not here yet."""
    state = Path(args.state)
    if args.stdin:
        sql = sys.stdin.read()
    else:
        releases = sorted((state / "releases").iterdir(), key=lambda p: p.stat().st_mtime)
        found = [r / "migrations" / args.name for r in reversed(releases) if (r / "migrations" / args.name).is_file()]
        if not found:
            sys.exit(f"no release here carries migrations/{args.name}; pass the file on standard input with --stdin")
        sql = found[0].read_text()
    if "/" in args.name or args.name.startswith("."):
        sys.exit("NAME is the migration's file name under migrations/")
    db = sqlite3.connect(state / "app.db", isolation_level=None)
    try:
        db.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY)")
        if db.execute("SELECT 1 FROM schema_migrations WHERE name = ?", (args.name,)).fetchone():
            print(f"{args.env}: {args.name} was applied already")
            return
        # One transaction: the change and its record land together, or neither does.
        db.execute("BEGIN IMMEDIATE")
        try:
            db.set_authorizer(_no_transaction_control)
            for statement in _statements(sql):
                db.execute(statement)
            db.set_authorizer(None)
            db.execute("INSERT INTO schema_migrations (name) VALUES (?)", (args.name,))
            db.execute("COMMIT")
        except BaseException:
            db.set_authorizer(None)
            db.execute("ROLLBACK")
            raise
    finally:
        db.close()
    print(f"{args.env}: applied {args.name}")


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("reconcile")
    run.add_argument("--env", required=True)
    run.add_argument("--port", type=int, required=True)
    run.add_argument("--deploy", required=True)
    run.add_argument("--store", required=True)
    run.add_argument("--state", required=True)
    apply = commands.add_parser("migrate")
    apply.add_argument("--env", required=True)
    apply.add_argument("--state", required=True)
    apply.add_argument("--stdin", action="store_true", help="read the migration's SQL from standard input")
    apply.add_argument("name")
    args = parser.parse_args()
    os.umask(0o077)
    reconcile(args) if args.command == "reconcile" else migrate(args)


if __name__ == "__main__":
    main()
