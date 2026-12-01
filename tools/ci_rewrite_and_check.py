# -*- coding: utf-8 -*-
"""把某工具在某档的版本映射写回 Cargo.toml，然后 cargo check。

改写规则（与报告 §setup 的消费侧协议一致，并明确多版本处置）：
  - 映射里只有 1 个版本 → 写成精确版本 `=x.y.z`
  - 映射里有多个版本 → 写最高的那个（工具的候选集合本就不唯一，取最高是可操作化选择）
  - 映射里没有该依赖 → 删除该依赖条目，并清理 [features] 中指向它的引用
  - 开发依赖统一删除（cargo check 默认不检查测试目标）
  - path / git / workspace 继承原样保留

用法：python ci_rewrite_and_check.py <map.json> <repo_root> <repo_name> [--timeout=1800]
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


def norm(name: str) -> str:
    return name.replace("-", "_").lower()


def semkey(v: str):
    parts = []
    for x in v.split("."):
        d = "".join(ch for ch in x if ch.isdigit())
        parts.append(int(d) if d else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def pick(versions: list[str]) -> str:
    return sorted(versions, key=semkey)[-1]


def rewrite_manifest(text: str, versions: dict[str, list[str]]):
    """返回 (新文本, 统计)。stats: pinned/deleted/kept。"""
    lines = text.splitlines(keepends=True)
    out, stats = [], {"pinned": 0, "deleted": 0, "kept": 0}
    removed_names: set[str] = set()
    section = ""
    in_dep_section = False
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        m = SECTION.match(stripped)
        if m:
            section = m.group(1).strip()
            in_dep_section = bool(DEP_TABLE.match(f"[{section}]"))
            out.append(raw)
            i += 1
            continue
        if in_dep_section and "=" in stripped and not stripped.startswith("#"):
            key, _, rest = stripped.partition("=")
            name = key.strip().strip('"')
            key_norm = norm(name)
            have = versions.get(name) or versions.get(key_norm)
            if section.endswith("dev-dependencies"):
                stats["deleted"] += 1
                removed_names.add(key_norm)
                # 多行内联表：连同后续到 '}' 的行一起删
                if rest.strip().startswith("{") and "}" not in rest:
                    i += 1
                    while i < len(lines) and "}" not in lines[i]:
                        i += 1
                i += 1
                continue
            if not have:
                stats["deleted"] += 1
                removed_names.add(key_norm)
                if rest.strip().startswith("{") and "}" not in rest:
                    i += 1
                    while i < len(lines) and "}" not in lines[i]:
                        i += 1
                i += 1
                continue
            ver = pick(have)
            body = rest.strip()
            if body.startswith("{"):
                # 内联表：替换或插入 version 字段
                if re.search(r"version\s*=", body):
                    body = re.sub(r'version\s*=\s*"[^"]*"', f'version = "={ver}"', body, count=1)
                else:
                    body = "{ version = \"=%s\", %s" % (ver, body.lstrip("{").lstrip())
                out.append(f"{key.rstrip()} = {body}".rstrip() + ("\n" if raw.endswith("\n") else ""))
            else:
                out.append(f"{key.rstrip()} = \"={ver}\"" + ("\n" if raw.endswith("\n") else ""))
            stats["pinned"] += 1
            i += 1
            continue
        out.append(raw)
        i += 1

    new = "".join(out)
    # feature 表消毒：删除指向已删依赖的条目
    if removed_names:
        new = sanitize_features(new, removed_names)
    return new, stats


def sanitize_features(text: str, removed: set[str]) -> str:
    lines = text.splitlines(keepends=True)
    out, in_features = [], False
    for raw in lines:
        stripped = raw.strip()
        m = SECTION.match(stripped)
        if m:
            in_features = m.group(1).strip() == "features"
            out.append(raw)
            continue
        if in_features and "=" in stripped:
            key, _, rest = stripped.partition("=")
            val = rest.strip()
            mm = re.match(r"^\[(.*)\]$", val)
            if mm:
                items = [x.strip() for x in mm.group(1).split(",") if x.strip()]
                keep = []
                for it in items:
                    dep = it.split("/")[0].strip().strip('"').lstrip("dep:")
                    if norm(dep) in removed:
                        continue
                    keep.append(it)
                if not keep:
                    continue  # 整条 feature 只剩空列表 → 删掉
                out.append(f"{key.rstrip()} = [{', '.join(keep)}]" + ("\n" if raw.endswith("\n") else ""))
                continue
        out.append(raw)
    return "".join(out)


def main() -> int:
    map_path, root, name = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    timeout = 1800
    for a in sys.argv[4:]:
        if a.startswith("--timeout="):
            timeout = int(a.split("=", 1)[1])
    versions = json.loads(Path(map_path).read_text(encoding="utf-8"))
    # map 文件是 {repo: {name: [versions]}}，取本仓那一份
    if name in versions and isinstance(versions[name], dict):
        versions = versions[name]
    versions = {k: v for k, v in versions.items() if v}
    # 归一化索引：清单里可能写 `rust-decimal`，SBOM 里是 `rust_decimal`
    normed = {norm(k): v for k, v in versions.items()}
    versions = {**normed, **versions}

    touched, stats_total = 0, {"pinned": 0, "deleted": 0, "kept": 0}
    bad = []
    for toml in sorted(root.rglob("Cargo.toml")):
        rel = toml.relative_to(root)
        if "target" in rel.parts or ".git" in rel.parts:
            continue
        text = toml.read_text(encoding="utf-8", errors="replace")
        new, stats = rewrite_manifest(text, versions)
        if new != text:
            try:
                tomllib.loads(new)  # 语法自检
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{rel}: {exc}")
                continue
            toml.write_text(new, encoding="utf-8")
            touched += 1
            for k in stats_total:
                stats_total[k] += stats[k]

    # 删除锁文件：被测的是「从 SBOM 版本重建的清单集合」能否编译
    for lock in root.rglob("Cargo.lock"):
        if ".git" in lock.parts:
            continue
        lock.unlink()

    t0 = time.time()
    rc, out = 0, ""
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
        "manifests_rewritten": touched, "stats": stats_total,
        "invalid_after_rewrite": bad[:5],
        "sample_errors": [l for l in out.splitlines() if l.lstrip().startswith("error")][:6],
        "log_tail": out[-3000:],
    }
    Path(f"compile-{name}.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("repo", "outcome", "rc", "elapsed_s",
                                          "manifests_rewritten")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
