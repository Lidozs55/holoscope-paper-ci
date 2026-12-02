# -*- coding: utf-8 -*-
"""原位污染探测：跑一个工具，看它有没有改写仓库的 Cargo.toml / Cargo.lock。

用法：python probe_pollution.py <tool> <repo_name> [--timeout=1800]
产物：pollute-<repo>-<tool>.json
  polluted=true 时附带 compile_after_pollution_rc（污染后的树还能否 cargo check）
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

CMD = {
    "cdxgen": ["cdxgen", "--type", "rust", "--format", "json", "--output", "/tmp/{tool}.json"],
    "crc": ["cargo", "cyclonedx", "--format", "json", "--all"],
}


def git_changed() -> dict[str, str]:
    r = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    out = {}
    for line in (r.stdout or "").splitlines():
        if len(line) > 3:
            out[line[3:].strip()] = line[:2].strip()
    return out


def main() -> int:
    tool, name = sys.argv[1], sys.argv[2]
    timeout = 1800
    for a in sys.argv[3:]:
        if a.startswith("--timeout="):
            timeout = int(a.split("=", 1)[1])
    if tool not in CMD:
        print(f"unknown tool {tool}")
        return 2

    before = git_changed()
    cmd = [c.format(tool=tool) for c in CMD[tool]]
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace")
        rc, log = r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        rc, log = 124, "timeout"
    except FileNotFoundError as exc:
        rc, log = 127, f"not found: {exc}"
    run_s = int(time.time() - t0)

    after = git_changed()
    changed = [f"{after[p]} {p}" for p in sorted(set(after) | set(before))
               if before.get(p) != after.get(p)
               and (p == "Cargo.lock" or p.endswith(("/Cargo.toml", "/Cargo.lock", "/Cargo.toml")))]
    polluted = bool(changed)

    check_rc = None
    if polluted:
        try:
            c = subprocess.run(["cargo", "check", "--jobs", "4", "--message-format", "short"],
                               capture_output=True, text=True, timeout=1800,
                               encoding="utf-8", errors="replace")
            check_rc = c.returncode
        except subprocess.TimeoutExpired:
            check_rc = 124

    doc = {
        "repo": f"{name}::{tool}", "tool": tool, "name": name,
        "run_rc": rc, "run_elapsed_s": run_s,
        "polluted": polluted, "changed_files": changed,
        "compile_after_pollution_rc": check_rc,
        "log_tail": log[-1500:],
    }
    Path(f"pollute-{name}-{tool}.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"name": name, "tool": tool, "rc": rc, "polluted": polluted,
                      "changed": changed[:3], "check_rc": check_rc}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
