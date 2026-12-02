# -*- coding: utf-8 -*-
"""把某工具在某档的版本映射「钉」进 Cargo.toml，然后 cargo check。

保守改写原则（v2）：只改版本，不删任何条目。
  - 依赖行带 version 字段且映射里有该依赖 → 改成精确 `=x.y.z`（取映射里最高版本）
  - 没有 version 字段（path / git / workspace 继承）→ 原样不动
  - 映射里没有的依赖 → 原样不动（不改写成"无证据就删"，那会打断 workspace 结构）
  - 开发依赖、feature 表一概不动
  - 最后删除 Cargo.lock 再 cargo check

这样测的是「按该工具的版本选择，这棵源码树还能不能构建」，而不是「按我们的删减规则」。
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

DEP_TABLE = re.compile(
    r"^\[(?:target\.[^\]]+\.)?(?:dependencies|dev-dependencies|build-dependencies)\]$"
)
SECTION = re.compile(r"^\[(.+)\]$")
VER_STR = re.compile(r'^(?P<key>\s*[\w\-\.]+\s*=\s*)"(?P<v>[^"]*)"\s*(?P<comment>#.*)?$')
VER_INLINE = re.compile(r'version\s*=\s*"(?P<v>[^"]*)"')


def norm(name: str) -> str:
    return name.replace("-", "_").lower()


def semkey(v: str):
    parts = []
    for x in str(v).split("."):
        d = "".join(ch for ch in x if ch.isdigit())
        parts.append(int(d) if d else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def pick(versions: list[str]) -> str:
    return sorted(versions, key=semkey)[-1]


def rewrite_manifest(text: str, versions: dict[str, list[str]]):
    lines = text.splitlines(keepends=True)
    out, pinned = [], 0
    section = ""
    in_dep = False
    for raw in lines:
        stripped = raw.strip()
        m = SECTION.match(stripped)
        if m:
            section = m.group(1).strip()
            in_dep = bool(DEP_TABLE.match(f"[{section}]"))
            out.append(raw)
            continue
        if in_dep and "=" in stripped and not stripped.startswith("#"):
            mm = VER_STR.match(stripped)
            if mm:
                key = mm.group("key").split("=")[0].strip().strip('"')
                have = versions.get(key) or versions.get(norm(key))
                if have:
                    comment = f" {mm.group('comment')}" if mm.group("comment") else ""
                    out.append(f'{mm.group("key")}"={pick(have)}"{comment}'
                               + ("\n" if raw.endswith("\n") else ""))
                    pinned += 1
                    continue
            elif stripped.startswith("{") or "{" in stripped:
                key = stripped.split("=", 1)[0].strip().strip('"')
                have = versions.get(key) or versions.get(norm(key))
                if have and VER_INLINE.search(stripped):
                    new = VER_INLINE.sub(f'version = "={pick(have)}"', raw, count=1)
                    out.append(new)
                    pinned += 1
                    continue
        out.append(raw)
    return "".join(out), pinned


def main() -> int:
    map_path, root, name = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    timeout = 3600
    for a in sys.argv[4:]:
        if a.startswith("--timeout="):
            timeout = int(a.split("=", 1)[1])
    doc_map = json.loads(Path(map_path).read_text(encoding="utf-8"))
    versions = doc_map.get(name, doc_map) if isinstance(doc_map, dict) else {}
    versions = {k: v for k, v in versions.items() if v}
    versions = {**{norm(k): v for k, v in versions.items()}, **versions}

    touched, pinned_total, bad = 0, 0, []
    for toml in sorted(root.rglob("Cargo.toml")):
        rel = toml.relative_to(root)
        if "target" in rel.parts or ".git" in rel.parts:
            continue
        text = toml.read_text(encoding="utf-8", errors="replace")
        new, pinned = rewrite_manifest(text, versions)
        if new != text:
            try:
                tomllib.loads(new)
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{rel}: {exc}")
                continue
            toml.write_text(new, encoding="utf-8")
            touched += 1
            pinned_total += pinned

    for lock in root.rglob("Cargo.lock"):
        if ".git" in lock.parts:
            continue
        lock.unlink()

    t0 = time.time()
    try:
        r = subprocess.run(
            ["cargo", "check", "--jobs", "4", "--message-format", "short"],
            cwd=str(root), capture_output=True, text=True, timeout=timeout,
        )
        rc, out = r.returncode, (r.stdout + r.stderr)
    except subprocess.TimeoutExpired:
        rc, out = 124, "timeout"
    elapsed = int(time.time() - t0)
    outcome = "pass" if rc == 0 else ("timeout" if rc == 124 else "compile_error")
    doc = {
        "repo": name, "outcome": outcome, "rc": rc, "elapsed_s": elapsed,
        "manifests_rewritten": touched, "pins": pinned_total,
        "invalid_after_rewrite": bad[:5],
        "sample_errors": [l for l in out.splitlines() if l.lstrip().startswith("error")][:6],
        "log_tail": out[-3000:],
    }
    Path(f"compile-{name}.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("repo", "outcome", "rc", "elapsed_s",
                                          "manifests_rewritten", "pins")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
