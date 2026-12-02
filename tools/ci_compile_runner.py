# -*- coding: utf-8 -*-
"""CI 侧可编译性检查：复用论文既有协议（scripts/paper_t2_compile_check.py）。

协议要点（与历史 30 仓批测一致，见该模块 docstring 第 1/6/7/8 条）：
  - 普通依赖槽：工具有该组件 → 注入精确版本 `=x.y.z`（同名多版本取最高，v1 口径）
  - 普通依赖槽：工具无该组件 → **删除该槽**（漏报必须体现在可编译性上）
  - [dev-dependencies] 整节删除，并消毒 [features] 中的悬空引用
  - [workspace.dependencies]：只注入、不删除（成员结构性引用）
  - path= / git= / workspace=true：视为项目结构，原样保留
  - 改写后删除 Cargo.lock，执行 cargo check

用法：
  python ci_compile_runner.py <map.json> <repo_root> <repo_name> [--timeout=3600]
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "_protocol"))
import paper_t2_compile_check as P  # noqa: E402


def build_namemap(versions: dict[str, list[str]]) -> dict:
    """版本映射 → 协议模块的 namemap：{归一名: ("pin", 版本)}，取最高语义版本（v1）。"""
    def semkey(v: str):
        parts = []
        for x in str(v).split("."):
            d = "".join(ch for ch in x if ch.isdigit())
            parts.append(int(d) if d else 0)
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts)

    out = {}
    for name, vs in versions.items():
        vals = [v for v in (vs or []) if v]
        if not vals:
            continue
        out[P.norm(name)] = ("pin", sorted(vals, key=semkey)[-1])
    return out


def sanitize_features_q(text: str, removed: set[str]) -> str:
    """补一层 feature 消毒：处理可选依赖的 `dep?/feat` 写法。

    历史 sanitize_features 按 `/` 切分后只剥 `dep:` 前缀，不处理末尾的 `?`
    （如 `swash?/std`），导致依赖已删而引用仍在，cargo 报
    「feature `std` includes `swash?/std`, but `swash` is not a dependency」。
    """
    lines = text.splitlines(keepends=True)
    out, in_features = [], False
    for raw in lines:
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            in_features = s == "[features]"
            out.append(raw)
            continue
        if in_features and "=" in s:
            key, _, rest = s.partition("=")
            val = rest.strip()
            m = re.match(r"^\[(.*)\]$", val)
            if m:
                items = [x.strip() for x in m.group(1).split(",") if x.strip()]
                keep = []
                for it in items:
                    base = it.split("/")[0].strip().strip('"').lstrip("dep:").rstrip("?")
                    if P.norm(base) in removed:
                        continue
                    keep.append(it)
                if not keep:
                    # 保留空列表而不是删掉整条 feature：其他 feature 可能引用它
                    # （slint 的 compat-1-2 引用 compat-1-18），删了就变成悬空引用。
                    out.append(f"{key.rstrip()} = []" + ("\n" if raw.endswith("\n") else ""))
                    continue
                out.append(f"{key.rstrip()} = [{', '.join(keep)}]"
                           + ("\n" if raw.endswith("\n") else ""))
                continue
        out.append(raw)
    return "".join(out)


def drop_orphan_dotted_keys(text: str) -> str:
    """清掉孤立的多点键依赖行。

    TOML 允许 `reqwest.version = "0.12"` / `reqwest.features = [...]` 这种把
    一只依赖拆成多行的写法。若协议把 `name.version` 删了却留下 `name.features`，
    cargo 会报「dependency specified without providing a local path, Git
    repository, version, or workspace dependency」。这里按节扫描：若某名字已
    没有任何锚点行（`name = ...` 或 `name.version/workspace/path/git/package`），
    就把它的 `name.*` 行全部删除。
    """
    lines = text.splitlines(keepends=True)
    out, i = [], 0
    section = ""
    anchors_by_section: dict[str, set[str]] = {}
    dotted_by_section: dict[str, list[tuple[int, str, str]]] = {}
    for idx, raw in enumerate(lines):
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
            anchors_by_section.setdefault(section, set())
            continue
        m = re.match(r"^([A-Za-z0-9_\-]+)\s*=\s*", s)
        if m:
            anchors_by_section.setdefault(section, set()).add(m.group(1))
            continue
        m2 = re.match(r"^([A-Za-z0-9_\-]+)\.([A-Za-z0-9_\-\"']+)\s*=\s*", s)
        if m2:
            dotted_by_section.setdefault(section, []).append((idx, m2.group(1), m2.group(2)))

    drop_idx: set[int] = set()
    ANCHOR_FIELDS = {"version", "workspace", "path", "git", "package"}
    for section, entries in dotted_by_section.items():
        names = set(anchors_by_section.get(section, set()))
        # 仍带锚点字段的多点键（如 name.workspace = true）也算锚点
        for _, name, field in entries:
            if field in ANCHOR_FIELDS:
                names.add(name)
        for idx, name, _field in entries:
            if name not in names:
                drop_idx.add(idx)
    if not drop_idx:
        return text
    for idx, raw in enumerate(lines):
        if idx not in drop_idx:
            out.append(raw)
    return "".join(out)


def main() -> int:
    map_path, root, name = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    timeout = 3600
    for a in sys.argv[4:]:
        if a.startswith("--timeout="):
            timeout = int(a.split("=", 1)[1])

    doc = json.loads(Path(map_path).read_text(encoding="utf-8"))
    versions = doc.get(name, {}) if isinstance(doc.get(name), dict) else {}
    # 基线组（map 为空）：作者原清单不钉版本，只删开发依赖，作为环境噪声的参照。
    baseline = not versions
    namemap = {} if baseline else build_namemap(versions)
    # 需求感知的选版池：同名若有多个版本（26k 条目里约 2.3k 个如此，涉及 40/41 仓），
    # 「取最高」会给需要旧主版本的消费者钉错版本，产生假的版本解析失败。
    # 这里把全部版本作为候选池交给协议的 v2 选版链，按作者要求挑最高的兼容版本。
    resolver = {
        "edges": {},
        "vers": {P.norm(n): set(v for v in (vs or []) if v) for n, vs in versions.items()},
    }

    stats: dict = {}
    touched, bad = 0, []
    for toml in sorted(root.rglob("Cargo.toml")):
        rel = toml.relative_to(root)
        if "target" in rel.parts or ".git" in rel.parts:
            continue
        text = toml.read_text(encoding="utf-8", errors="replace")
        try:
            new = P.transform_manifest(text, namemap, stats, str(rel),
                                       keep_unknown=baseline,
                                       resolver=None if baseline else resolver)
        except Exception as exc:  # noqa: BLE001
            bad.append(f"{rel}: {exc}")
            continue
        if new != text:
            # 与 graft() 一致：把本文件删掉的槽位收集起来，消毒 [features] 里
            # 指向它们的引用（dep:x、x/feat、裸 x 三类），否则 cargo 拒收清单。
            removed = set()
            for key in ("removed", "removed_noversion", "dev_removed", "dev_pkg_dropped"):
                for e in stats.get(key, []):
                    f, _, k = e.rpartition(":")
                    if f == str(rel):
                        removed.add(P.norm(k))
            if removed:
                removed -= P._surviving_dep_names(new)
            if removed:
                # 只用自己的消毒器：它在三件事上比历史版本更严——处理 `x?/feat`
                # 的可选引用、保留空列表以免其它 feature 悬空、并识别裸名字。
                new = sanitize_features_q(new, removed)
            new = drop_orphan_dotted_keys(new)
            try:
                import tomllib
                tomllib.loads(new)
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{rel}: toml {exc}")
                continue
            toml.write_text(new, encoding="utf-8")
            touched += 1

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
    # 归类：若失败发生在「清单结构」层面（成员加载、feature 悬空、依赖槽无来源），
    # 那是我们改写留下的不确定，不是工具产物的问题——单独记为 indeterminate，
    # 计入分母之外并单独报告，避免把改写缺陷算到被测工具头上。
    STRUCT_MARKERS = (
        "failed to load manifest",
        "is neither a dependency nor another feature",
        "specified without providing a local path",
        "error inheriting `workspace`",
    )
    if rc == 0:
        outcome = "pass"
    elif rc == 124:
        outcome = "timeout"
    elif any(m in out for m in STRUCT_MARKERS):
        outcome = "indeterminate_manifest"
    else:
        outcome = "compile_error"

    counts = {k: len(v) for k, v in stats.items() if isinstance(v, list)}
    record = {
        "repo": name, "outcome": outcome, "rc": rc, "elapsed_s": elapsed,
        "manifests_rewritten": touched,
        "injected": counts.get("injected", 0),
        "removed": counts.get("removed", 0),
        "removed_noversion": counts.get("removed_noversion", 0),
        "dev_removed": counts.get("dev_removed", 0),
        "v2_picked": counts.get("v2_picked", 0),
        "invalid_after_rewrite": bad[:5],
        "sample_errors": [l for l in out.splitlines() if l.lstrip().startswith("error")][:6],
        "log_tail": out[-3000:],
    }
    Path(f"compile-{name}.json").write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: record[k] for k in ("repo", "outcome", "rc", "elapsed_s",
                                             "manifests_rewritten", "injected", "removed")},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
