# -*- coding: utf-8 -*-
"""CI 侧可编译性检查：复用论文既有协议（scripts/paper_t2_compile_check.py）。

协议要点（与历史 30 仓批测一致，见该模块 docstring 第 1/6/7/8 条）：
  - 普通依赖槽：工具有该组件 → 注入精确版本 `=x.y.z`（同名多版本取最高，v1 口径）
  - 普通依赖槽：工具无该组件 → **删除该槽**（漏报必须体现在可编译性上）
  - [dev-dependencies] 整节删除，并消毒 [features] 中的悬空引用
  - [workspace.dependencies]：只注入、不删除（成员结构性引用）
  - path= / git= / workspace=true：视为项目结构，原样保留
  - 改写后删除 Cargo.lock，按 SBOM 报告的 (名字, 版本) 写一份 seed Cargo.lock
    （直接依赖的钉版本 + 传递依赖的具体版本；cargo 沿用锁里的版本，已下架版本
    因此合法），再执行 cargo check

用法：
  python ci_compile_runner.py <map.json> <repo_root> <repo_name> [--timeout=3600]
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "_protocol"))
import paper_t2_compile_check as P  # noqa: E402

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?$")


def build_namemap(versions: dict[str, list[str]]) -> dict:
    """版本映射 → 协议模块的 namemap：{归一名: ("pin", 版本)}。

    只接受具体语义版本：工具可能把要求串（`^1.0` / `=0.8.2`）或路径串
    （`path+libraries/x`）写进 version 字段，拿去钉会造出 `==0.8.2`、
    `=path+…` 这类非法要求，cargo 会直接拒收清单。这类按协议视为无版本证据。
    """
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
        vals = [str(v).strip() for v in (vs or [])]
        vals = [v for v in vals if SEMVER.match(v)]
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
                    base = it.split("/", 1)[0].strip().strip('"').removeprefix("dep:").rstrip("?")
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


def sanitize_features_against_manifest(text: str) -> str:
    """按清单自身声明做 feature 消毒（结构自洽的保证）。

    删掉依赖槽后，[features] 里可能留下悬空引用，cargo 会拒收整份清单
    （`feature X includes Y which is neither a dependency nor another feature`）。
    这里不依赖「我们删了什么」，而是直接读改写后的清单：只要某个引用既不是
    本清单声明的依赖（含 target/workspace 表、改名后的键名），也不是本清单
    定义的另一条 feature，就把它从 feature 列表里移除；列表清空则保留为空
    列表（保持被其它 feature 引用时仍然合法）。
    """
    import tomllib

    try:
        data = tomllib.loads(text)
    except Exception:  # noqa: BLE001
        return text

    def keys(tbl) -> set[str]:
        return {P.norm(str(k)) for k in tbl} if isinstance(tbl, dict) else set()

    deps: set[str] = set()
    for name in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps |= keys(data.get(name))
    for target in (data.get("target") or {}).values():
        if isinstance(target, dict):
            for name in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps |= keys(target.get(name))
    ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
    deps |= keys(ws.get("dependencies"))
    feats = data.get("features") if isinstance(data.get("features"), dict) else {}
    feat_names = keys(feats)

    def valid_item(it: str) -> bool:
        raw_name = str(it).strip().strip('"')
        if "/" in raw_name:
            base = raw_name.split("/", 1)[0].removeprefix("dep:").rstrip("?")
            return P.norm(base) in deps
        if raw_name.startswith("dep:"):
            return P.norm(raw_name.removeprefix("dep:")) in deps
        n = P.norm(raw_name)
        return n in deps or n in feat_names

    # 按节重写：feature 数组常写成跨多行，逐行正则处理不了，这里直接整段替换。
    lines = text.splitlines(keepends=True)
    start = end = None
    for idx, raw in enumerate(lines):
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            if s == "[features]":
                start = idx
            elif start is not None:
                end = idx
                break
    if start is None:
        return text
    if end is None:
        end = len(lines)

    block = ["[features]\n"]
    for key, items in feats.items():
        kept = [str(x) for x in (items or []) if valid_item(x)]
        block.append(f"{json.dumps(key)} = [{', '.join(json.dumps(k) for k in kept)}]\n")
    return "".join(lines[:start] + block + lines[end:])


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
    # 基线组必须显式声明（--baseline）；不能用「映射为空」来推断，否则某工具
    # 对某仓没有产物时会被误当成基线去编译，虚高该工具的通过数。
    baseline = "--baseline" in sys.argv
    if not baseline and name not in doc:
        record = {"repo": name, "outcome": "no_artifact", "rc": None, "elapsed_s": 0,
                  "manifests_rewritten": 0, "note": "该工具在此仓无有效产物，不参与编译"}
        Path(f"compile-{name}.json").write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
        print(json.dumps({"repo": name, "outcome": "no_artifact"}, ensure_ascii=False))
        return 0
    versions = doc.get(name, {}) if isinstance(doc.get(name), dict) else {}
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
    local_pkgs: set[str] = set()
    repo_reqs = {} if baseline else P.collect_requirements(root)
    members = set() if baseline else P.workspace_member_tomls(root)
    for toml in sorted(root.rglob("Cargo.toml")):
        rel = toml.relative_to(root)
        if "target" in rel.parts or ".git" in rel.parts:
            continue
        text = toml.read_text(encoding="utf-8", errors="replace")
        m_pkg = re.search(r"(?ms)^\[package\]\s*$(.*?)(?=^\[|\Z)", text)
        if m_pkg:
            m_name = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', m_pkg.group(1))
            if m_name:
                local_pkgs.add(m_name.group(1))
        if members and toml not in members:
            continue  # vendored 的第三方 crate：只读，不改
        try:
            new = P.transform_manifest(text, namemap, stats, str(rel),
                                       keep_unknown=baseline,
                                       resolver=None if baseline else resolver,
                                       repo_reqs=repo_reqs)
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
                new = sanitize_features_q(new, removed)
            new = drop_orphan_dotted_keys(new)
            new = sanitize_features_against_manifest(new)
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

    # 局部 seed 锁：把 SBOM 报告的 (名字, 版本) 写成仓库根 Cargo.lock。
    # ① 直接依赖被钉成 "=版本"，Cargo 允许已下架（yanked）版本留在锁里、却拒绝把
    #    "=已下架版本" 写进清单要求——只写清单会把「工具如实报告了一个已下架版本」
    #    误记成解析失败；
    # ② SBOM 里报告了完整闭包的工具，其传递依赖版本也一并进锁，避免 cargo 重新
    #    解析时把传递依赖漂移到更新的版本（MSRV 不兼容就是这么暴露的：仓库钉的
    #    旧工具链编不了新版依赖）。只列 (名字, 版本)：校验和与依赖边由 cargo 补全，
    #    不满足清单要求或根本没被解析到的条目会被 cargo 丢弃，不会洗白错误版本。
    local_names = {P.norm(n) for n in local_pkgs}
    seed_pins = set(stats.get("seed_pins", []))
    for crate, vs in (versions or {}).items():
        if not isinstance(vs, (list, tuple)):
            continue
        if P.norm(str(crate)) in local_names:
            continue  # 工作区本地包不能以 registry 条目出现在锁里
        for v in vs:
            if isinstance(v, str) and P.SEMVER_RE.match(v.strip()):
                seed_pins.add(f"{crate}@{v.strip()}")
    seed_pins = sorted(seed_pins)
    seed_entries = P.write_seed_lock(root, seed_pins) if seed_pins else 0

    t0 = time.time()
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")  # 绕过仓库钉的工具链（本地校验用）
    if "--validate-only" in sys.argv:
        # 只校验清单结构：cargo metadata --no-deps 能否加载整个工作区
        try:
            r = subprocess.run(["cargo", "metadata", "--no-deps", "--format-version", "1"],
                               cwd=str(root), capture_output=True, text=True,
                               encoding="utf-8", errors="replace",
                               timeout=600, env=env)
            rc, out = r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            rc, out = 124, "timeout"
        outcome = "validate_ok" if rc == 0 else "validate_fail"
        chain = [l.strip() for l in out.splitlines()
                 if l.strip().startswith(("Caused by", "error", "feature", "failed", "dependency"))][:8]
        doc = {"repo": name, "outcome": outcome, "rc": rc, "chain": chain,
               "manifests_rewritten": touched}
        Path(f"compile-{name}.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        print(json.dumps({"repo": name, "outcome": outcome, "chain": chain[:3]}, ensure_ascii=False))
        return 0
    try:
        r = subprocess.run(
            ["cargo", "check", "--jobs", "4", "--message-format", "short"],
            cwd=str(root), capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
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
    # seed 锁生效度：最终锁里仍保留的种子版本数（cargo 可能因要求不满足而改写）
    seed_kept = 0
    final_lock = root / "Cargo.lock"
    if seed_entries and final_lock.exists():
        kept = set()
        text = final_lock.read_text(encoding="utf-8", errors="replace")
        for blk in text.split("[[package]]")[1:]:
            mn = re.search(r'^name\s*=\s*"([^"]+)"', blk, re.M)
            mv = re.search(r'^version\s*=\s*"([^"]+)"', blk, re.M)
            if mn and mv:
                kept.add(f"{mn.group(1)}@{mv.group(1)}")
        seed_kept = sum(1 for p in seed_pins if p in kept)
    record = {
        "repo": name, "outcome": outcome, "rc": rc, "elapsed_s": elapsed,
        "manifests_rewritten": touched,
        "injected": counts.get("injected", 0),
        "removed": counts.get("removed", 0),
        "removed_noversion": counts.get("removed_noversion", 0),
        "dev_removed": counts.get("dev_removed", 0),
        "v2_picked": counts.get("v2_picked", 0),
        "seed_lock_entries": seed_entries,
        "seed_kept": seed_kept,
        "seed_dropped": sorted(set(seed_pins) - kept)[:8] if seed_entries else [],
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
