#!/usr/bin/env python3
"""Differential verifier: compares moonsigma's in-memory evaluator against real SQLite
executing the SQL queries emitted by moonsigma's SQL compiler."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys


def find_moon() -> str:
    found = shutil.which("moon")
    if found:
        return found
    candidate = os.path.join(os.path.expanduser("~"), ".moon", "bin", "moon.exe" if os.name == "nt" else "moon")
    if os.path.exists(candidate):
        return candidate
    raise RuntimeError("moon CLI not found on PATH or in ~/.moon/bin")


def main() -> int:
    moon = find_moon()
    proc = subprocess.run(
        [moon, "run", "cmd/verify_harness"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    # Grab the final JSON line from stdout (moon run may print build status lines)
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    payload_line = next((ln for ln in reversed(lines) if ln.startswith("{")), None)
    if payload_line is None:
        print("ERROR: no JSON payload found in harness output", file=sys.stderr)
        print(proc.stdout, file=sys.stderr)
        return 1

    data = json.loads(payload_line)
    if "error" in data:
        print(f"ERROR from harness: {data['error']}", file=sys.stderr)
        return 1

    events = data["events"]
    rules = data["rules"]

    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            image TEXT,
            cmdline TEXT,
            user TEXT,
            path TEXT,
            method TEXT,
            status INTEGER,
            bytes INTEGER,
            msg TEXT
        )
        """
    )
    for ev in events:
        cur.execute(
            "INSERT INTO events (id, image, cmdline, user, path, method, status, bytes, msg) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                int(ev["id"]),
                ev["image"],
                ev["cmdline"],
                ev["user"],
                ev["path"],
                ev["method"],
                None if ev["status"] is None else int(ev["status"]),
                None if ev["bytes"] is None else int(ev["bytes"]),
                ev["msg"],
            ),
        )
    conn.commit()

    mismatches = 0
    for rule in rules:
        name = rule["name"]
        sql = rule["sql"]
        expected_ids = sorted(int(x) for x in rule["matched_ids"])
        rows = cur.execute(sql).fetchall()
        actual_ids = sorted(int(r[0]) for r in rows)
        if expected_ids != actual_ids:
            mismatches += 1
            print(f"[FAIL] {name}")
            print(f"  SQL:      {sql}")
            print(f"  MoonBit:  {expected_ids}")
            print(f"  SQLite:   {actual_ids}")
        else:
            print(f"[PASS] {name}: matched {len(actual_ids)} events {actual_ids}")

    total = len(rules)
    print(f"\nDifferential verification summary: {total - mismatches}/{total} rules matched identically ({len(events)} events each).")
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
