# -*- coding: utf-8 -*-
"""T2 可编译性批测：50 仓 × (7 工具 + baseline 参照组)，`cargo check --jobs 4`。

指标定义（第四指标，Acc/P/R 之外）：把各方 T2 SBOM 按产物语义钉回
Cargo.toml 后能否通过 `cargo check`；不能提供可消费产物的工具按
「不可编译」计数，不跳过任何仓库。

书面口径规则（实现前定稿，所有组统一执行）：
1. 版本注入：SBOM 组件有精确版本 → 依赖槽改写为 "=版本" 钉住；
   无精确版本但带 HoloScope version_candidates_json → 取最高候选版本钉成精确版本；
   version_ranges 是展示串，不写入 Cargo requirement；确实无版本证据 → 删除该依赖槽。
   同时按被钉住的 (名字, 版本) 在仓库根写一份局部 seed Cargo.lock：Cargo 允许已下架
   （yanked）版本留在锁文件里，却拒绝把 "=已下架版本" 写进清单要求（
   `failed to select a version ... is yanked`）；只写清单会把「工具如实报告了一个
   已下架版本」误记成解析失败。校验和与依赖边留给 cargo 解析时补全。
3. 注册表环境：今日 rsproxy 镜像（与本机 ~/.cargo/config.toml 相同配置），
   隔离 CARGO_HOME、全组共享下载缓存；所有组（含 baseline）同一环境。
   不用冻结快照：快照是评分输入，消费侧编译测的是真实可用性，且
   区间解析取最新需要今日注册表。
4. 单仓超时 900 秒，超时杀进程树，各组统一（含 baseline）。
5. 基线组（环境噪声剔除）：baseline = 作者原 Cargo.toml（删锁重新解析）；
   baseline-locked = 官方 T1 树原样复制（清单+锁原样、含开发依赖、零改写），
   回答「官方现场的可编译数」；与 baseline 成对对照可隔离「锁文件」这一变量。
   两者同环境（隔离 CARGO_HOME、今日镜像、900s、--jobs 4）。
   SBOM 组与 baseline 都失败的仓记为「环境/仓库自身问题」，单独列出，
   不参与归因子集；工具间对比在归因子集上进行，全集计数同时给出。
   baseline-locked 为参照组，不参与归因剔除逻辑。
6. 结构项不动：带 path=/git= 的条目与 workspace=true 引用视为项目结构，
   原样保留；dev-dependencies 全组统一删除（cargo check 不检查测试目标，
   且开发依赖不参与构建检查，只影响解析）；build-dependencies 正常参与注入。
   删除槽位（无版本证据/未收录/开发依赖）统一做 feature 表消毒：[features]
   里的 crate/feature、dep:crate、裸名字三类引用随槽位一并剔除（dioxus 的
   desktop、surrealdb 的 kv-surrealkv——feature 引用开发依赖是合法清单，
   删开发依赖而留引用会让 cargo 拒收清单，全组统一执行含 baseline）。
7. 无产物判定：工具运行失败（_status != ok）、产物文件缺失或全空 →
   outcome=no_artifact，不进入编译；SBOM 存在但无 cargo 生态组件 →
   正常嫁接（依赖槽全删）后编译，编译期暴露缺失。
8. 多版本同名组件（v2 口径，实验二起）：先取产物图「本清单包 → 该依赖」的
   边版本中满足作者要求的最高者，再取产物全部精确版本中满足要求的最高者，
   边恰好单版本时直接取之，仍无则回退 v1（取最高语义版本）；区间型产物
   （要求串回显）不参与选版链、按区间原样写入。注入账目计 multi_version
   与 v2_picked。实验一为纯 v1（取最高语义版本），数字不回溯。
9. 生态过滤：有 purl 的组件按 pkg:cargo/ 过滤；无 purl 的 CDX 组件保留
   （cdxgen 部分组件无 purl）；sbom-tool/ORT 的 SPDX 按 purl 过滤。
10. 判定：`cargo check --jobs 4 --message-format short` 退出码 0 即 pass。

输出：D:/paper-tmp/compile-t2/results/{group}-{repo}.json（逐仓：结局、
错误分类计数、注入/删除账目、错误样本）；aggregate 子命令汇总为
t2-compile-summary.{json,md}（分组 × 结局矩阵、可编译数全集/归因子集、
baseline 交叉表）。可续跑：已有结果 JSON 的仓跳过（--force 重跑）。
每仓跑完即删除一次性源码副本与 target 目录，只留结果 JSON。

用法：
  python -I scripts/paper_t2_compile_check.py run --group cdxgen [--repos r1 r2]
  python -I scripts/paper_t2_compile_check.py run --group baseline
  python -I scripts/paper_t2_compile_check.py all [--parallel 4] [--groups g1,g2]
  python -I scripts/paper_t2_compile_check.py aggregate [--md PATH]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from paper_manifest import paper_dir
from paper_t2_dated import semver_satisfies  # cargo 语义（caret 0.x 特例、= 补零等价）

CACHE = paper_dir()
SBOMS_T2 = CACHE / "sboms-t2"
REPOS_T2 = CACHE / "repos-t2"
REPOS_T1 = CACHE / "repos"  # 官方输入树（含锁文件），baseline-locked 组从这里复制
# 实验二（当下快照 30 仓）经环境变量换工作目录与超时；默认保持实验一行为
WORK = Path(os.environ.get("HOLOSCOPE_COMPILE_WORK", r"D:\paper-tmp\compile-t2"))
PROJ = WORK / "proj"
TARGETS = WORK / "target"
RESULTS = WORK / "results"
CARGO_HOME = WORK / "cargohome"
TIMEOUT = int(os.environ.get("HOLOSCOPE_COMPILE_TIMEOUT", "900"))
JOBS = "4"
GROUPS = ["cdxgen", "crc", "ORT", "sbom-tool", "syft", "it-depends", "ssg"]

# 各工具产物文件名（生态过滤后解析出 name->(pin/range/none)）
CDX_FILES = {
    "cdxgen": "bom.cdx.json",
    "crc": None,
    "syft": "syft.cdx.json",
    "ORT": "ort-report.cdx.json",  # harness 优先写 / CLI 转换
    "sbom-tool": "sbom-tool.cdx.json",  # SPDX→CDX（cyclonedx-cli）
    "ssg": "ssg.cdx.json",
}
SPDX_JSON_FILES = {"sbom-tool": "manifest.spdx.json"}  # 无 CDX 时回退
SPDX_YML_FILES = {"ORT": "ort-report.spdx.yml"}
OWN_FILES = {"declared": "ours.cdx.json",  # 本工具 T2 各变体目录（ours.cdx.json 同名）
             "declared-candidates": "ours.cdx.json",
             "declared-closure": "ours.cdx.json",
             "declared-idx": "ours.cdx.json",
             "closure-static": "ours.cdx.json",
             "sandboxed-fallback-static": "ours.cdx.json",
             "sandboxed-pure": "ours.cdx.json",
             "sandboxed-agent": "ours.cdx.json",
             "sandboxed": "ours.cdx.json",
             "dated": "ours.cdx.json"}


def norm(n: str) -> str:
    return n.lower().replace("_", "-")


SEED_LOCK_SRC = "registry+https://github.com/rust-lang/crates.io-index"


def write_seed_lock(root: Path, pins) -> int:
    """把已钉住的 (名字, 版本) 写成仓库根的局部 seed Cargo.lock。

    只列清单里真正写成 "=版本" 的组件：cargo 解析时优先沿用锁里的版本，
    已下架版本因此合法（清单里的 "=已下架版本" 会被 cargo 直接拒绝）。
    校验和与依赖边不写，交给 cargo 解析时补全；未列出的传递依赖照常新解析。
    """
    entries = sorted({p for p in pins if "@" in p})
    if not entries:
        return 0
    out = ["# seed lock: SBOM 钉住的版本（校验和由 cargo 解析时补全）\nversion = 4\n"]
    for entry in entries:
        name, _, ver = entry.rpartition("@")
        if not name or not ver:
            continue
        out.append(f'\n[[package]]\nname = "{name}"\nversion = "{ver}"\n'
                   f'source = "{SEED_LOCK_SRC}"\n')
    (root / "Cargo.lock").write_text("".join(out), encoding="utf-8")
    return len(entries)


def workspace_member_tomls(root: Path) -> set[Path]:
    """本仓自己的清单（工作区成员 + 根），不含随仓库 vendored 的第三方 crate。

    只改写成员清单：`vendor/…`、`third_party/…` 这类路径依赖是**依赖本身的源码**，
    删掉其中的依赖槽会改动 crate 自身（例如 cosmic-text 的 swash 特性被抹掉），
    那已经不是「消费这份 SBOM」，而是把依赖改坏。obscura 就是这样失败的。
    """
    import tomllib
    root_toml = root / "Cargo.toml"
    out: set[Path] = set()
    if not root_toml.exists():
        return out
    out.add(root_toml)
    try:
        doc = tomllib.loads(root_toml.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return out
    ws = doc.get("workspace")
    if not isinstance(ws, dict):
        return out
    excludes = [str(x).replace("\\", "/") for x in (ws.get("exclude") or [])]
    for pat in ws.get("members") or []:
        pat = str(pat).replace("\\", "/").strip()
        if pat in ("", ".", "./"):
            continue  # 根本身已经加入
        try:
            hits = list(root.glob(pat))
        except ValueError:  # 非法的 glob（如不含通配的绝对路径片段）
            hits = []
        if not hits:
            direct = root / pat
            hits = [direct] if direct.exists() else []
        for hit in hits:
            rel = hit.relative_to(root).as_posix()
            if any(rel == ex or rel.startswith(ex.rstrip("/") + "/") for ex in excludes):
                continue
            cand = hit / "Cargo.toml" if hit.is_dir() else hit
            if cand.is_file():
                out.add(cand)
    return out


def collect_requirements(root: Path) -> dict[str, set[str]]:
    """预扫整个仓：包名 → 该包在依赖槽里出现过的全部版本要求。

    同名多主版本并存时（awc 的 rustls 0.20/0.21/0.22/0.23 四个槽），SBOM 一般只
    报活跃的那个主版本；用它去改其余三个槽等于伪造作者要求，故要先知道
    「这个版本在本仓的某个槽里是不是本来就成立」。
    """
    reqs: dict[str, set[str]] = {}
    for toml in sorted(root.rglob("Cargo.toml")):
        rel = toml.relative_to(root)
        if "target" in rel.parts or ".git" in rel.parts:
            continue
        try:
            text = toml.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        section = ""
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("["):
                section = s
                continue
            if not DEP_SECTION.match(section):
                continue
            m = re.match(r'^([\w.-]+)\s*=\s*(.+)$', s)
            if not m:
                continue
            rest = m.group(2)
            if re.search(r'\b(path|git)\s*=', rest):
                continue
            req = slot_requirement(rest)
            if req is None:
                continue
            real = real_name(m.group(1), rest)
            reqs.setdefault(norm(real), set()).add(req)
    return reqs


SEMVER_RE = re.compile(r'^\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$')


def classify_version(v):
    """SBOM 版本串分类：纯 semver → pin；要求串（^ ~ >= < * , x 通配）→ range；
    空/垃圾 → none。cdxgen 等工具的 version 字段有时装的是清单要求而非解析结果。"""
    if not v or not str(v).strip():
        return ("none", None)
    s = str(v).strip()
    if SEMVER_RE.match(s):
        return ("pin", s)
    if s == "*" or any(ch in s for ch in "^~><=,*") or re.search(r'\d+\.x', s, re.I):
        return ("range", s)
    return ("none", None)


def vkey(num: str):
    core = num.lstrip("^~>=<").split("+")[0].split("-")[0]
    parts = []
    for x in core.split("."):
        m = re.match(r"^(\d+)", x)
        parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _tool_status(tool: str, repo: str) -> dict:
    p = SBOMS_T2 / repo / tool / "_status.json"
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _add(map_: dict, name: str, ver, ranges=None):
    """同名多版本：保留最高语义版本，计 multi_version。版本串先分类。"""
    if not name:
        return
    k = norm(name)
    if ver is not None and str(ver).strip():
        kind, val = classify_version(ver)
        if kind == "pin":
            cur = map_.get(k)
            if cur is None or cur[0] != "pin" or vkey(val) > vkey(cur[1]):
                if cur is not None and cur[0] == "pin" and cur[1] != val:
                    map_.setdefault("_multi", set()).add(k)
                map_[k] = ("pin", val)
                return
            if cur is not None and cur[0] == "pin":
                return  # 已有更高版本
        elif kind == "range":
            map_.setdefault(k, ("range", val))
            return
        map_.setdefault(k, ("none", None))
    elif ranges:
        map_.setdefault(k, ("range", ranges))
    else:
        map_.setdefault(k, ("none", None))


def component_version(c: dict) -> str:
    """SBOM 组件版本：精确版本优先；否则取 HoloScope 候选集的最高版本。

    version_ranges 是给人看的展示串（含 en dash/分号），不是合法 Cargo requirement。
    生成编译锁时必须从 version_candidates_json 选精确版本，避免把展示串写进清单。
    """
    ver = str(c.get("version") or "").strip()
    if SEMVER_RE.match(ver):
        return ver
    for prop in c.get("properties") or []:
        if prop.get("name") != "holoscope:rust:version_candidates_json":
            continue
        try:
            candidates = json.loads(prop.get("value") or "[]")
        except Exception:
            candidates = []
        valid = [v for v in candidates if isinstance(v, str) and SEMVER_RE.match(v)]
        if valid:
            return max(valid, key=vkey)
    return ver


def load_cdx(path: Path) -> dict | None:
    d = json.loads(path.read_text(encoding="utf-8"))
    comps = d.get("components") or []
    if not comps:
        return {}
    m = {}
    for c in comps:
        name = c.get("name")
        if not name:
            continue
        purl = c.get("purl") or ""
        if purl and not purl.startswith("pkg:cargo/"):
            continue  # 其他生态组件不参与 Cargo 依赖槽注入
        ver = component_version(c)
        ranges = None
        for pr in c.get("properties", []) or []:
            if pr.get("name") == "holoscope:rust:version_ranges":
                ranges = pr.get("value")
        _add(m, name, ver.strip(), ranges)
    return m


def load_cdx_graph(path: Path):
    """CDX 产物 → (namemap, edges, vers)。edges[(consumer_norm, dep_norm)] =
    {semver 集合}（逐消费者边，v2 注入用）；vers[norm] = 全部精确版本集合。"""
    d = json.loads(path.read_text(encoding="utf-8"))
    m, edges, vers = {}, {}, {}
    ref_node = {}
    for c in d.get("components") or []:
        name = c.get("name")
        if not name:
            continue
        purl = c.get("purl") or ""
        if purl and not purl.startswith("pkg:cargo/"):
            continue
        ver = component_version(c).strip()
        ranges = None
        for pr in c.get("properties", []) or []:
            if pr.get("name") == "holoscope:rust:version_ranges":
                ranges = pr.get("value")
        _add(m, name, ver, ranges)
        if SEMVER_RE.match(ver):
            vers.setdefault(norm(name), set()).add(ver)
        ref = c.get("bom-ref") or ""
        if ref:
            ref_node[ref] = (name, ver)
    for dep in d.get("dependencies") or []:
        cname, _ = ref_node.get(dep.get("ref") or "", (None, None))
        if not cname:
            continue
        for dr in dep.get("dependsOn") or []:
            dname, dver = ref_node.get(dr, (None, None))
            if dname and dver and SEMVER_RE.match(dver):
                edges.setdefault((norm(cname), norm(dname)), set()).add(dver)
    return m, edges, vers


def load_spdx_json_graph(path: Path):
    """SPDX JSON 产物 → (namemap, edges, vers)。关系取 DEPENDS_ON 与
    DEPENDENCY_OF（后者方向取反）。"""
    d = json.loads(path.read_text(encoding="utf-8"))
    m, edges, vers = {}, {}, {}
    id_node = {}
    for p in d.get("packages") or []:
        name = p.get("name")
        if not name:
            continue
        purl = ""
        for ref in p.get("externalRefs") or []:
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator") or ""
        if purl and not purl.startswith("pkg:cargo/"):
            continue
        ver = (p.get("versionInfo") or "").strip()
        _add(m, name, ver)
        if SEMVER_RE.match(ver):
            vers.setdefault(norm(name), set()).add(ver)
        if p.get("SPDXID"):
            id_node[p["SPDXID"]] = (name, ver)
    for r in d.get("relationships") or []:
        typ = r.get("relationshipType") or ""
        a = id_node.get(r.get("spdxElementId") or "", (None, None))
        b = id_node.get(r.get("relatedSpdxElement") or "", (None, None))
        if typ == "DEPENDS_ON":
            consumer, dep = a, b
        elif typ == "DEPENDENCY_OF":
            consumer, dep = b, a
        else:
            continue
        if consumer[0] and dep[0] and dep[1] and SEMVER_RE.match(dep[1]):
            edges.setdefault((norm(consumer[0]), norm(dep[0])), set()).add(dep[1])
    return m, edges, vers


def load_spdx_yml_graph(path: Path):
    """ORT SPDX YAML → (namemap, edges, vers)。purl 行 + Relationship 行。"""
    text = path.read_text(encoding="utf-8", errors="replace")
    m, vers = {}, {}
    id_node = {}
    for mv in re.finditer(
            r'referenceLocator:\s*"?pkg:cargo/([^"@/]+)@([^"\s]+)"?', text):
        _add(m, mv.group(1), mv.group(2))
        if SEMVER_RE.match(mv.group(2)):
            vers.setdefault(norm(mv.group(1)), set()).add(mv.group(2))
    # SpdxId 与参考 locator 的配对（逐块扫描）
    for blk in re.split(r'\n(?=\s*- )', text):
        sid = re.search(r'SpdxId:\s*[\'"]?([^\'"\s]+)', blk)
        loc = re.search(r'referenceLocator:\s*"?pkg:cargo/([^"@/]+)@([^"\s]+)"?', blk)
        if sid and loc:
            id_node[sid.group(1)] = (loc.group(1), loc.group(2))
    edges = {}
    for rl in re.finditer(r'Relationship:\s*(\S+)\s+DEPENDS_ON\s+(\S+)', text):
        a = id_node.get(rl.group(1), (None, None))
        b = id_node.get(rl.group(2), (None, None))
        if a[0] and b[0] and b[1] and SEMVER_RE.match(b[1]):
            edges.setdefault((norm(a[0]), norm(b[0])), set()).add(b[1])
    return m, edges, vers


def load_spdx_json(path: Path) -> dict | None:
    d = json.loads(path.read_text(encoding="utf-8"))
    m = {}
    for p in d.get("packages") or []:
        name = p.get("name")
        if not name:
            continue
        purl = ""
        for ref in p.get("externalRefs") or []:
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator") or ""
        if purl and not purl.startswith("pkg:cargo/"):
            continue
        _add(m, name, (p.get("versionInfo") or "").strip())
    return m


def load_spdx_yml(path: Path) -> dict | None:
    """ORT SPDX YAML：逐行提取 purl（避免 PyYAML 依赖，隔离模式下可用）。"""
    text = path.read_text(encoding="utf-8", errors="replace")
    m = {}
    for mv in re.findall(r'referenceLocator:\s*"?pkg:cargo/([^"@/]+)@([^"\s]+)"?', text):
        _add(m, mv[0], mv[1])
    if not m:
        # 无 cargo purl：按空产物处理由调用方决定，这里返回空 map
        return {}
    return m


def load_tool_resolver(tool: str, repo: str) -> tuple[dict | None, str]:
    """返回 (resolver, artifact_state)。resolver=None 表示无可消费产物；
    resolver = {"name": name→(kind,val), "vers": norm→{semver}, "edges": (consumer,dep)→{semver}}。"""
    st = _tool_status(tool, repo)
    base = SBOMS_T2 / repo / tool

    def finish(m, edges=None, vers=None):
        if m is None:
            return None
        return {"name": m, "vers": vers or {}, "edges": edges or {}}

    if tool in CDX_FILES:
        if CDX_FILES[tool] is not None:
            cands = [base / CDX_FILES[tool]] if (base / CDX_FILES[tool]).exists() else []
        else:
            cands = sorted(base.glob("*.cdx.json"))  # crc 产物名跟 crate 名
        cands = [p for p in cands if p.stat().st_size > 10]
        if st.get("status") == "ok" and cands:
            m, edges, vers = {}, {}, {}
            for p in cands:
                pm, pe, pv = load_cdx_graph(p)
                for k, v in (pm or {}).items():
                    if k.startswith("_"):
                        continue
                    _add(m, k, v[1] if v[0] == "pin" else None,
                         v[1] if v[0] == "range" else None)
                    if v[0] == "none":
                        m.setdefault(k, ("none", None))
                for k, s in (pe or {}).items():
                    edges.setdefault(k, set()).update(s)
                for k, s in (pv or {}).items():
                    vers.setdefault(k, set()).update(s)
            return finish(m, edges, vers), "ok"
        # ORT / sbom-tool：无 CDX 时继续尝试 SPDX 回退
        if tool not in SPDX_YML_FILES and tool not in SPDX_JSON_FILES:
            return None, f"status={st.get('status')}"
    if tool in SPDX_JSON_FILES:
        p = base / SPDX_JSON_FILES[tool]
        if st.get("status") != "ok" or not p.exists() or p.stat().st_size < 10:
            return None, f"status={st.get('status')}"
        m, edges, vers = load_spdx_json_graph(p)
        return finish(m, edges, vers), "ok"
    if tool in SPDX_YML_FILES:
        p = base / SPDX_YML_FILES[tool]
        if st.get("status") != "ok" or not p.exists() or p.stat().st_size < 10:
            return None, f"status={st.get('status')}"
        m, edges, vers = load_spdx_yml_graph(p)
        return finish(m, edges, vers), "ok"
    if tool in OWN_FILES:
        p = base / OWN_FILES[tool]
        if not p.exists() or p.stat().st_size < 10:
            return None, "missing"
        m, edges, vers = load_cdx_graph(p)
        return finish(m, edges, vers), "ok"
    # it-depends / ssg: 无约定产物文件名，全目录找非空文件
    if st.get("status") != "ok":
        return None, f"status={st.get('status')}"
    for f in sorted(base.iterdir()):
        if f.name.startswith("_"):
            continue
        if f.is_file() and f.stat().st_size > 10:
            if f.suffix == ".json":
                try:
                    m, edges, vers = load_cdx_graph(f)
                    return finish(m, edges, vers), "ok"
                except Exception:
                    pass
            if f.suffix in (".yml", ".yaml"):
                try:
                    m, edges, vers = load_spdx_yml_graph(f)
                    return finish(m, edges, vers), "ok"
                except Exception:
                    pass
    return None, "no_usable_file"


def spec_for(target):
    kind, val = target
    if kind == "pin":
        return f'"={val}"'
    if kind == "range":
        return json.dumps(val)
    return None


DEP_SECTION = re.compile(
    r'^\[\s*(?:target\s*\.\s*[\'"][^\'"]*[\'"]\s*\.\s*)?'
    r'(dev-dependencies|build-dependencies|dependencies)'
    r'(?:\s*\.\s*[\'"]?([\w.-]+)[\'"]?)?\s*\]\s*(#.*)?$')
WS_SECTION = re.compile(r'^\[\s*workspace\.dependencies(?:\s*\.\s*[\'"]?([\w.-]+)[\'"]?)?\s*\]\s*(#.*)?$')
HDR = re.compile(r'^\s*\[')


def real_name(key, rest):
    mpkg = re.search(r'package\s*=\s*"([\w.-]+)"', rest)
    return mpkg.group(1) if mpkg else key


def slot_requirement(rest: str) -> str | None:
    """提取依赖槽的作者要求串（裸引号串或表内 version =）；无版本证据返回 None。"""
    mm = re.match(r'^"([^"]*)"$', rest.strip())
    if mm:
        req = mm.group(1).strip()
    else:
        mt = re.search(r'version\s*=\s*"([^"]*)"', rest)
        req = mt.group(1).strip() if mt else None
    return req if req not in ("", "*", None) else None


def v2_satisfies(ver: str, req: str) -> bool:
    """cargo 语义补丁：裸版本要求等价 caret（rand = "0.7.3" 只含 0.7.x）；
    其余运算符交给 paper_t2_dated.semver_satisfies（^ ~/ =，含 0.x 特例与
    补零等价）。局部实现，不改动 dated 的共享语义。"""
    r = req.strip()
    if r and r[0] not in "=^~><*":
        return semver_satisfies(ver, "^" + r)
    return semver_satisfies(ver, r)


def pick_v2(resolver: dict | None, consumer_norm: str | None,
            dep_norm: str, req: str | None) -> str | None:
    """v2 选版链（实验二口径）：1) 产物图中「该消费者 → 该依赖」的边版本里
    满足作者要求的最高者；2) 产物收录的全部精确版本里满足要求的最高者；
    3) 边恰好单版本时直接取之（产物知识兜底）；否则 None 回退 v1 目标。"""
    if not resolver:
        return None
    edges = resolver["edges"].get((consumer_norm, dep_norm), set()) if consumer_norm else set()

    def best(pool):
        for v in sorted(pool, key=vkey, reverse=True):
            if req is None or v2_satisfies(v, req):
                return v
        return None

    if edges:
        v = best(edges)
        if v:
            return v
    v = best(resolver["vers"].get(dep_norm, set()))
    if v:
        return v
    if len(edges) == 1:
        return next(iter(edges))
    return None


def process_entry(key, first_line, namemap, stats, fname,
                  resolver=None, consumer=None, repo_reqs=None):
    rest = first_line.split("=", 1)[1] if "=" in first_line else ""
    stripped = first_line.strip()
    real = real_name(key, rest)
    # 点号简写的继承/结构键（lapce-core.workspace = true 等）：保留
    if re.search(r'\.(workspace|package|features|optional|default-features)$', key):
        stats.setdefault("ws_ref", []).append(f"{fname}:{key}")
        return "keep", first_line
    if re.search(r'\b(path|git)\s*=', rest):
        stats.setdefault("structural", []).append(f"{fname}:{key}")
        return "keep", first_line
    if re.search(r'\bworkspace\s*=\s*true', rest):
        stats.setdefault("ws_ref", []).append(f"{fname}:{key}")
        return "keep", first_line
    target = namemap.get(norm(real))
    if target is None:
        stats.setdefault("removed", []).append(f"{fname}:{key}")
        return "remove", None
    if target[0] == "pin" and resolver is not None:
        v2 = pick_v2(resolver, norm(consumer) if consumer else None, norm(real),
                     slot_requirement(rest))
        if v2 and v2 != target[1]:
            target = ("pin", v2)
            stats.setdefault("v2_picked", []).append(f"{fname}:{key}={v2}")
    # 只能用与作者要求相容的版本改动清单：作者写 `0.20` 而 SBOM 只报 `0.23.48` 时，
    # 把 `=0.23.48` 塞进这个槽等于伪造了一个作者从未写过的要求（actix-web 的可选
    # rustls 槽即如此：0.23 没有 dangerous_configuration 特性，整份依赖图解析失败）。
    # 但只在该版本确实属于同名另一个槽时才让步；项目里根本用不上的版本（cdxgen 报
    # 的 ignore 7.0.5）仍然按 SBOM 钉入并计失败，那是工具实打实报错的证据。
    req = slot_requirement(rest)
    if target[0] == "pin" and req is not None and not v2_satisfies(target[1], req):
        others = (repo_reqs or {}).get(norm(real), set()) - {req}
        if any(v2_satisfies(target[1], r) for r in others):
            stats.setdefault("uncovered_pin", []).append(f"{fname}:{key} req={req} sbom={target[1]}")
            return "keep_orig", first_line
    s = spec_for(target)
    if s is None:
        stats.setdefault("removed_noversion", []).append(f"{fname}:{key}")
        return "remove", None
    stats.setdefault("injected", []).append(f"{fname}:{key} {s}")
    if target[0] == "pin":
        stats.setdefault("seed_pins", []).append(f"{real}@{target[1]}")
    if re.match(r'^"([^"]*)"$', rest.strip()):
        return "emit", f'{key} = {s}'
    if re.match(r'^\{', rest.strip()):
        nv = re.sub(r'version\s*=\s*"[^"]*"', lambda _m: f'version = {s}', rest)
        if nv == rest:
            # 无 version 键才补插；已有且与目标一致（= 钉串相同）时原样保留，
            # 补插会造成 inline table 重复键（surrealdb 的 sigstore 系列）。
            if re.search(r'\bversion\s*=\s*"', rest):
                nv = rest
            else:
                nv = re.sub(r'^\{\s*', lambda _m: f'{{ version = {s}, ', rest)
        return "emit", f'{key} = {nv}'
    return "keep_orig", first_line


def sanitize_features(text: str, removed: set) -> str:
    """删除的依赖槽不能再被 [features] 引用：剔除 crate/feature、dep:crate、
    裸可选依赖名（含 crate?/feat）三类元素；数组元素全剔后保留空数组（合法）。"""
    if not removed:
        return text
    lines = text.splitlines()
    out = []
    in_feat = False
    agg = []

    def is_removed_ref(e: str) -> bool:
        if "/" in e:
            base = e.split("/", 1)[0].removeprefix("dep:").rstrip("?")
            return norm(base) in removed
        if e.startswith("dep:"):
            return norm(e.removeprefix("dep:")) in removed
        return norm(e) in removed

    def flush_agg():
        nonlocal agg
        if not agg:
            return
        joined = " ".join(x.strip() for x in agg)
        m = re.match(r'^([\w.-]+)\s*=\s*\[(.*)\]\s*(#.*)?$', joined)
        if m and agg[0].lstrip().startswith(m.group(1)):
            elems = re.findall(r'"([^"]*)"', m.group(2))
            kept = [e for e in elems if not is_removed_ref(e)]
            if len(kept) != len(elems):
                joined = f'{m.group(1)} = [{", ".join(json.dumps(e) for e in kept)}]'
        out.append(joined)
        agg = []

    for line in lines:
        sec = line.strip()
        if sec.startswith("["):
            flush_agg()
            in_feat = re.match(r'^\[\s*features\s*\]', sec) is not None
            out.append(line)
            continue
        if in_feat and re.match(r'^\s*[\w.-]+\s*=', line):
            flush_agg()
            agg = [line]
            if "]" in line.split("#", 1)[0]:
                flush_agg()
            continue
        if agg:
            agg.append(line)
            if "]" in line.split("#", 1)[0]:
                flush_agg()
            continue
        out.append(line)
    flush_agg()
    return "\n".join(out) + "\n"


def transform_manifest(text, namemap, stats, fname, keep_unknown=False,
                       resolver=None, repo_reqs=None):
    """依赖槽改写 + dev-dependencies 全组删除（含 [dev-dependencies.x] 包节）。

    keep_unknown=True（baseline 组）：非结构项依赖槽一律原样保留
    （作者版本要求不动），仅删 dev-dependencies。
    resolver 非 None 时启用 v2 选版链（逐消费者边 → 要求兼容 → 边兜底）；
    consumer 取自本清单 [package].name（虚拟工作区根为 None）。
    repo_reqs 是预先扫出的「包名 → 本仓该包出现过的全部版本要求」，用于判断
    SBOM 的版本是否属于同名的另一个主版本槽（见 process_entry 的说明）。"""
    lines = text.splitlines()
    out = []
    pend = None   # (header_line, dep_package_name, is_dev) 包节延迟到节尾决定去留
    pend_body = []
    mode = None
    consumer = None
    in_pkg = False
    for ln in lines:  # 消费者名：[package] 节的 name =（虚拟工作区根无 package 节）
        s = ln.strip()
        if s.startswith("["):
            in_pkg = s.replace(" ", "") == "[package]"
            continue
        if in_pkg:
            mn = re.match(r'^name\s*=\s*"([\w.-]+)"', s)
            if mn:
                consumer = mn.group(1)
                break

    def flush_pend():
        nonlocal pend, pend_body
        if pend is None:
            return
        hline, name, is_dev = pend
        if is_dev:
            stats.setdefault("dev_pkg_dropped", []).append(f"{fname}:{name}")
        elif keep_unknown:
            out.append(hline)
            out.extend(pend_body)
        else:
            target = namemap.get(norm(name))
            if target is not None and target[0] == "pin" and resolver is not None:
                joined = " ".join(x.strip() for x in pend_body)
                v2 = pick_v2(resolver, norm(consumer) if consumer else None,
                             norm(name), slot_requirement(joined))
                if v2 and v2 != target[1]:
                    target = ("pin", v2)
                    stats.setdefault("v2_picked", []).append(f"{fname}:{name}={v2}")
            if target is not None and spec_for(target) is not None:
                s = spec_for(target)
                stats.setdefault("injected", []).append(f"{fname}:{name} [{s}]")
                out.append(hline)
                for b in pend_body:
                    out.append(re.sub(r'(\bversion\s*=\s*)"[^"]*"',
                                      lambda mt: f'{mt.group(1)}{s}', b))
            elif target is None:
                stats.setdefault("removed", []).append(f"{fname}:{name}")
            else:
                stats.setdefault("removed_noversion", []).append(f"{fname}:{name}")
        pend, pend_body = None, []

    i = 0
    while i <= len(lines):
        line = lines[i] if i < len(lines) else ""
        sec = line.strip()
        if pend is not None and not HDR.match(line):
            pend_body.append(line)
            i += 1
            continue
        if pend is not None:
            flush_pend()
            if i >= len(lines):
                break
        if sec.startswith("[") or (i < len(lines) and HDR.match(line)):
            m = DEP_SECTION.match(sec)
            w = WS_SECTION.match(sec)
            if m and m.group(2):
                flush_pend()
                pend = (line, m.group(2), m.group(1) == "dev-dependencies")
                pend_body = []
                i += 1
                continue
            if m or w:
                flush_pend()
                if m and m.group(1) == "dev-dependencies":
                    mode = "dev"  # 整节删除
                    stats.setdefault("dev_section_dropped", []).append(fname)
                else:
                    mode = "ws" if w else "dep"
                    out.append(line)
                i += 1
                continue
            flush_pend()
            mode = "other"
            out.append(line)
            i += 1
            continue
        if mode == "dev":
            # dev-dependencies 整节删除：节头与节体一并丢弃；槽位键记
            # dev_removed（feature 表消毒用——[features] 可合法引用开发依赖，
            # dioxus/surrealdb 案例：删槽留引用会让 cargo 拒收清单）。
            # 用循环顶部的 sec（stripped 在本分支之后才赋值）
            mdev = re.match(r'^([\w.-]+)\s*=', sec)
            if mdev:
                stats.setdefault("dev_removed", []).append(f"{fname}:{mdev.group(1)}")
            i += 1
            continue
        if mode not in ("dep", "ws"):
            out.append(line)
            i += 1
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            out.append(line)
            i += 1
            continue
        mkey = re.match(r'^([\w.-]+)\s*=\s*(.*)$', stripped)
        if not mkey:
            out.append(line)
            i += 1
            continue
        agg = [line]
        while agg[-1].count("{") > agg[-1].count("}") and i + 1 < len(lines):
            i += 1
            agg.append(lines[i])
        joined = " ".join(x.strip() for x in agg)
        mm = re.match(r'^([\w.-]+)\s*=\s*(.*)$', joined)
        if not mm:
            stats.setdefault("unparsed_kept", []).append(f"{fname}:{mkey.group(1)}")
            out.extend(agg)
            i += 1
            continue
        if keep_unknown:
            out.extend(agg)  # baseline：非结构项依赖槽原样保留
            i += 1
            continue
        if mode == "ws" and mm.group(1).lower() != "features":
            # [workspace.dependencies]：只注入、不删除——成员清单以
            # `名字.workspace = true` 结构性引用这些条目，删除会产生悬空
            # 继承（lapce 的 alacritty_terminal 案例）；无版本证据时保留
            # 作者要求。
            target = namemap.get(norm(mm.group(1)))
            if target is not None and target[0] == "pin" and resolver is not None:
                v2 = pick_v2(resolver, None, norm(mm.group(1)),
                             slot_requirement(joined))
                if v2 and v2 != target[1]:
                    target = ("pin", v2)
                    stats.setdefault("v2_picked", []).append(
                        f"{fname}:{mm.group(1)} [ws]={v2}")
            if target is not None and spec_for(target) is not None:
                ws_req = slot_requirement(joined)
                if target[0] == "pin" and ws_req is not None and not v2_satisfies(target[1], ws_req):
                    others = (repo_reqs or {}).get(norm(mm.group(1)), set()) - {ws_req}
                    if any(v2_satisfies(target[1], r) for r in others):
                        stats.setdefault("uncovered_pin", []).append(
                            f"{fname}:{mm.group(1)} [ws] req={ws_req} sbom={target[1]}")
                        out.append(joined)
                        i += 1
                        continue
                s = spec_for(target)
                stats.setdefault("injected", []).append(f"{fname}:{mm.group(1)} [ws {s}]")
                if target[0] == "pin":
                    stats.setdefault("seed_pins", []).append(
                        f"{real_name(mm.group(1), joined)}@{target[1]}")
                nv = re.sub(r'(\bversion\s*=\s*)"[^"]*"',
                            lambda mt: f'{mt.group(1)}{s}', joined)
                if nv == joined:
                    # 同 process_entry：已有 version 键且值与目标一致时不再补插
                    if not re.search(r'\bversion\s*=\s*"', joined):
                        nv = re.sub(r'^([\w.-]+)(\s*=\s*)\{',
                                    lambda mt: f'{mt.group(1)}{mt.group(2)}{{ version = {s}, ',
                                    joined)
                out.append(nv)
            else:
                stats.setdefault("ws_kept", []).append(f"{fname}:{mm.group(1)}")
                out.append(joined)
            i += 1
            continue
        action, newln = process_entry(mm.group(1), joined, namemap, stats, fname,
                                      resolver=resolver, consumer=consumer,
                                      repo_reqs=repo_reqs)
        if action == "emit":
            out.append(newln)
        elif action == "remove":
            pass
        else:
            stats.setdefault("unparsed_kept" if action == "keep_orig" else "kept",
                             []).append(f"{fname}:{mm.group(1)}")
            out.extend(agg)
        i += 1
    flush_pend()
    return "\n".join(out) + "\n"


def _rmtree_robust(path: Path):
    """Windows 锁鲁棒删除：残留句柄（被杀进程/杀软扫描）会让 rmtree 抛
    WinError 145；退避后用 cmd rmdir 强删，最后兜底 ignore_errors。"""
    if not path.exists():
        return
    try:
        shutil.rmtree(path)
        return
    except OSError:
        pass
    time.sleep(2)
    subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(path)],
                   check=False, capture_output=True)
    shutil.rmtree(path, ignore_errors=True)


def _surviving_dep_names(text: str) -> set:
    """改写后清单里仍存活的依赖槽名（非 dev 依赖节；features 引用的键域）。
    同名可同时是可选普通依赖与 dev 依赖（dioxus liveview 的 axum）——只删
    dev 槽时其 feature 引用仍合法，消毒不得触碰。"""
    import tomllib

    try:
        data = tomllib.loads(text)
    except Exception:
        data = None

    if isinstance(data, dict):
        names = set()
        for sec in ("dependencies", "build-dependencies"):
            tbl = data.get(sec)
            if isinstance(tbl, dict):
                names.update(norm(str(k)) for k in tbl)
        targets = data.get("target")
        if isinstance(targets, dict):
            for tv in targets.values():
                if isinstance(tv, dict):
                    for sec in ("dependencies", "build-dependencies"):
                        tbl = tv.get(sec)
                        if isinstance(tbl, dict):
                            names.update(norm(str(k)) for k in tbl)
        return names

    names = set()
    sec = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            sec = s.strip("[]").strip()
            parts = [p.strip().strip("'\"") for p in sec.split(".")]
            if len(parts) >= 2 and parts[-2] in ("dependencies", "build-dependencies"):
                if not (parts[0] == "workspace"):
                    names.add(norm(parts[-1]))
            continue
        m = re.match(r'^([\w.-]+)\s*=\s*', s)
        if not m:
            continue
        # [workspace.dependencies] 不是包级依赖槽（features 不能引用它，
        # 只有成员清单的 x = {workspace=true} 槽才行）——不算存活
        if sec == "workspace" or sec.startswith("workspace."):
            continue
        base = sec.rsplit(".", 1)[-1]  # target.'cfg'.dependencies → dependencies
        # 节名归一：dependencies / build-dependencies / target.*.dependencies；
        # dev-dependencies 与 dev-dependencies.x 除外
        if base in ("dependencies", "build-dependencies"):
            dep_key = m.group(1).split(".", 1)[0]
            names.add(norm(dep_key))
    return names


def graft(repo: str, resolver: dict | None, group: str):
    """临时副本：repos-t2 树 + manifest 改写（baseline 不改写依赖槽）；
    baseline-locked 从官方 T1 树原样复制（含锁文件，零改写）。"""
    dst = PROJ / group / repo
    _rmtree_robust(dst)
    src_root = REPOS_T1 if group == "baseline-locked" else REPOS_T2
    shutil.copytree(src_root / repo, dst,
                    ignore=shutil.ignore_patterns(".git", "target"), symlinks=True)
    stats = {}
    if group == "baseline-locked":
        return dst, stats  # 官方现场：零改写
    for lk in dst.rglob("Cargo.lock"):
        lk.unlink()  # 防御：T2 输入不应有锁文件
    nm = resolver["name"] if resolver else {}
    keep_unknown = resolver is None  # baseline：只删 dev-dependencies，作者版本要求原样
    repo_reqs = {} if keep_unknown else collect_requirements(dst)
    members = workspace_member_tomls(dst)
    for src in sorted(dst.rglob("Cargo.toml")):
        rel = src.relative_to(dst)
        if "target" in rel.parts:
            continue
        if members and src not in members:
            continue  # vendored 的第三方 crate：只读，不改
        text = src.read_text(encoding="utf-8", errors="replace")
        new = transform_manifest(text, nm, stats, str(rel),
                                 keep_unknown=keep_unknown, resolver=resolver,
                                 repo_reqs=repo_reqs)
        # 本文件删掉的全部槽位（无证据删除/未收录/开发依赖/开发包节）→ feature
        # 表消毒；dev_removed 含 baseline 在内的全组路径（[features] 引用开发
        # 依赖是合法清单，删槽必须连引用一起清）
        removed = set()
        for key in ("removed", "removed_noversion", "dev_removed", "dev_pkg_dropped"):
            for e in stats.get(key, []):
                f, _, k = e.rpartition(":")
                if f == str(rel):
                    removed.add(norm(k))
        if removed:
            # 同名仍有存活槽位（可选普通依赖与 dev 依赖同名，dioxus liveview
            # 的 axum）时其 feature 引用合法，从消毒集合中剔除
            removed -= _surviving_dep_names(new)
        if removed:
            new = sanitize_features(new, removed)
        try:
            import tomllib
            tomllib.loads(new)
        except Exception as e:
            stats.setdefault("toml_invalid_kept_orig", []).append(f"{rel}: {e}")
            new = text
        src.write_text(new, encoding="utf-8")
    pins = stats.get("seed_pins", [])
    if pins:
        stats["seed_lock_entries"] = write_seed_lock(dst, pins)
    return dst, stats


def run_cargo(dst: Path, group: str, repo: str, timeout: int):
    env = os.environ.copy()
    env["CARGO_HOME"] = str(CARGO_HOME)
    env["CARGO_TARGET_DIR"] = str(TARGETS / group / repo)
    env["CARGO_NET_RETRY"] = "3"
    env["TMP"] = env["TEMP"] = str(WORK / "tmp" / group)
    t0 = time.time()
    killed = False
    try:
        r = subprocess.run(
            ["cargo", "check", "--jobs", JOBS, "--message-format", "short"],
            cwd=str(dst), env=env, capture_output=True, text=True,
            errors="replace", timeout=timeout)
        dt, rc, out, err = time.time() - t0, r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired as e:
        dt = time.time() - t0
        pid = getattr(e, "pid", None)
        if pid:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                           capture_output=True, text=True)
        def dec(x):
            if x is None:
                return ""
            return x.decode(errors="replace") if isinstance(x, bytes) else x
        rc, out, err, killed = None, dec(e.stdout), dec(e.stderr), True
    text = out + "\n" + err
    classes = {
        "no_matching_pkg": len(re.findall(r'no matching (?:package|version) named', text)),
        "failed_select": len(re.findall(r'failed to select a version', text)),
        "yanked": len(re.findall(r'yanked', text, re.I)),
        "download": len(re.findall(r'failed to (?:download|verify)', text)),
        "unresolved_import_E0432": len(re.findall(r'E0432', text)),
        "missing_crate_E0463": len(re.findall(r'E0463', text)),
        "unresolved_crate_E0433": len(re.findall(r'E0433', text)),
        "api_mismatch_E0599": len(re.findall(r'E0599', text)),
        "feature_missing": len(re.findall(r"feature `[^`]+` (?:doesn't|does not) exist", text)),
        "other_E": max(0, len(re.findall(r'error\[E[0-9]+\]', text))
                       - len(re.findall(r'E0432|E0433|E0463|E0599', text))),
    }
    if killed:
        outcome = "timeout"
    elif rc == 0:
        outcome = "pass"
    elif classes["download"]:
        outcome = "download_error"
    elif classes["yanked"] or classes["no_matching_pkg"] or classes["failed_select"] or classes["feature_missing"]:
        outcome = "resolve_error"
    elif classes["unresolved_import_E0432"] or classes["missing_crate_E0463"] or classes["unresolved_crate_E0433"]:
        outcome = "compile_missing_dep"
    else:
        outcome = "compile_error"
    errs = [ln for ln in text.splitlines() if "error" in ln.lower()][:14]
    err_lines = [ln for ln in text.splitlines() if re.search(r':\d+:\d+: error', ln)]
    classes["err_in_dep_src"] = sum(1 for ln in err_lines if "registry" in ln and "src" in ln)
    classes["err_in_repo_src"] = len(err_lines) - classes["err_in_dep_src"]
    if outcome == "compile_error" and classes["err_in_dep_src"] and not classes["err_in_repo_src"]:
        outcome = "dep_compile_error"
    return {"repo": repo, "group": group, "outcome": outcome, "rc": rc,
            "elapsed_s": round(dt, 1), "classes": classes,
            "failed_crates": re.findall(r'could not compile `([^`]+)`', text)[:20],
            "sample_errors": errs, "killed": killed}


def run_group(group: str, repos: list[str], force: bool = False):
    RESULTS.mkdir(parents=True, exist_ok=True)
    (WORK / "tmp" / group).mkdir(parents=True, exist_ok=True)
    CARGO_HOME.mkdir(parents=True, exist_ok=True)
    cfg = Path(os.path.expanduser("~")) / ".cargo" / "config.toml"
    if cfg.exists() and not (CARGO_HOME / "config.toml").exists():
        shutil.copy2(cfg, CARGO_HOME / "config.toml")
    if not repos:
        repos = sorted(p.name for p in REPOS_T2.iterdir() if p.is_dir())
    for repo in repos:
        outp = RESULTS / f"{group}-{repo}.json"
        if outp.exists() and not force:
            print(f"[{group}/{repo}] skip (done)", flush=True)
            continue
        t0 = time.time()
        resolver = None
        if group not in ("baseline", "baseline-locked"):
            resolver, state = load_tool_resolver(group, repo)
            if resolver is None:
                outp.write_text(json.dumps(
                    {"repo": repo, "group": group, "outcome": "no_artifact",
                     "artifact_state": state, "elapsed_s": 0.0},
                    ensure_ascii=False, indent=1), encoding="utf-8")
                print(f"[{group}/{repo}] no_artifact ({state})", flush=True)
                continue
        dst, stats = graft(repo, resolver, group)
        try:
            r = run_cargo(dst, group, repo, TIMEOUT)
        finally:
            _rmtree_robust(dst)
            _rmtree_robust(TARGETS / group / repo)
        kinds = {"pin": 0, "range": 0, "none": 0}
        nm = resolver["name"] if resolver else {}
        for k, v in nm.items():
            if k.startswith("_"):
                continue
            kinds[v[0]] = kinds.get(v[0], 0) + 1
        r["sbom_kinds"] = kinds
        r["multi_version"] = sorted(nm.get("_multi", [])) if nm else []
        r["v2_picked_n"] = len(stats.get("v2_picked", []))
        r["stats"] = {k: len(v) if isinstance(v, list) else v for k, v in stats.items()}
        r["stats_detail"] = stats
        r["prep_s"] = round(time.time() - t0 - r["elapsed_s"], 1)
        outp.write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
        cls = {k: v for k, v in r["classes"].items() if v}
        print(f"[{group}/{repo}] {r['outcome']} {r['elapsed_s']}s prep={r['prep_s']}s "
              f"cls={cls} inject={r['stats'].get('injected', 0)} "
              f"rm={r['stats'].get('removed', 0)}+{r['stats'].get('removed_noversion', 0)}", flush=True)


def run_all(groups: list[str], parallel: int):
    """每组一个子进程，组内顺序；并发窗口限流；可续跑（子进程内跳过已完成仓）。"""
    pending = list(groups)
    running = []  # (group, proc)
    fail = 0
    while pending or running:
        while pending and len(running) < parallel:
            g = pending.pop(0)
            cmd = [sys.executable, "-I", str(Path(__file__).resolve()), "run", "--group", g]
            running.append((g, subprocess.Popen(
                cmd, cwd=str(Path(__file__).resolve().parent.parent))))
            print(f"[all] launched {g} ({len(running)}/{parallel})", flush=True)
        time.sleep(5)
        for it in list(running):
            rc = it[1].poll()
            if rc is not None:
                running.remove(it)
                if rc != 0:
                    print(f"[all] group {it[0]} exited rc={rc}", flush=True)
                    fail += 1
                else:
                    print(f"[all] group {it[0]} done", flush=True)
    print(f"[all] done, {len(groups) - fail}/{len(groups)} groups ok", flush=True)


def aggregate(md_path: Path | None = None, ref_group: str = "baseline"):
    rows = {}
    for f in sorted(RESULTS.glob("*.json")):
        if f.name == "t2-compile-summary.json":
            continue
        d = json.loads(f.read_text(encoding="utf-8"))
        rows.setdefault(d["group"], {})[d["repo"]] = d
    groups = [g for g in GROUPS + ["closure-static", "sandboxed-fallback-static", "sandboxed-pure",
                                   "sandboxed-agent", "sandboxed", "dated", "declared",
                                   "baseline", "baseline-locked"] if g in rows]
    repos = sorted(p.name for p in REPOS_T2.iterdir() if p.is_dir())
    OUTCOMES = ["pass", "resolve_error", "compile_missing_dep", "compile_error",
                "dep_compile_error", "download_error", "timeout", "no_artifact"]
    summary = {"repos": len(repos), "timeout_s": TIMEOUT, "ref_group": ref_group, "groups": {}}
    base = rows.get(ref_group, {})
    env_broken = {r for r, d in base.items() if d["outcome"] != "pass"}
    summary["baseline_nonpass_repos"] = sorted(env_broken)
    for g in groups:
        rs = rows[g]
        counts = {o: 0 for o in OUTCOMES}
        for r in repos:
            d = rs.get(r)
            counts[d["outcome"] if d and d["outcome"] in counts else "no_artifact"] += 1
        attr = [r for r in repos if r not in env_broken]
        summary["groups"][g] = {
            "counts": counts,
            "pass_total": counts["pass"],
            "pass_attributable": sum(1 for r in attr if rs.get(r, {}).get("outcome") == "pass"),
            "attributable_n": len(attr),
            "missing_runs": [r for r in repos if r not in rs],
        }
    (RESULTS / "t2-compile-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    if md_path:
        lines = [f"# T2 可编译性汇总（cargo check --jobs {JOBS}，{TIMEOUT}s 上限；归因参照组 = {ref_group}）", "",
                 f"仓库 {len(repos)}；参照组未通过的仓（环境/仓库自身，剔除归因）："
                 f"{len(env_broken)} → {', '.join(sorted(env_broken)) or '无'}", "",
                 "| 组 | pass(全集) | pass(归因子集) | resolve错 | 缺依赖 | 编译错 | 超时 | 无产物 | 未跑 |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for g in groups:
            s = summary["groups"][g]
            c = s["counts"]
            lines.append(
                f"| {g} | {s['pass_total']}/{len(repos)} | {s['pass_attributable']}/{s['attributable_n']} "
                f"| {c['resolve_error']} | {c['compile_missing_dep']} "
                f"| {c['compile_error'] + c['dep_compile_error']} | {c['timeout']} "
                f"| {c['no_artifact']} | {len(s['missing_runs'])} |")
        md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"wrote {md_path}")
    print(json.dumps({g: (s['pass_total'], s['counts']) for g, s in summary['groups'].items()},
                     ensure_ascii=False, indent=1))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--group", required=True,
                   help="cdxgen/crc/ORT/sbom-tool/syft/it-depends/ssg/declared/baseline")
    r.add_argument("--repos", nargs="*")
    r.add_argument("--force", action="store_true")
    a = sub.add_parser("all")
    a.add_argument("--groups", nargs="*",
                   help="默认七工具+baseline；ours 组在算法定版后手动加入")
    a.add_argument("--parallel", type=int, default=4)
    g = sub.add_parser("aggregate")
    g.add_argument("--md", nargs="?", type=Path,
                   default=RESULTS / "t2-compile-summary.md")
    g.add_argument("--ref", default=os.environ.get("HOLOSCOPE_COMPILE_REF", "baseline"),
                   help="归因剔除的参照组（paper-50 用 baseline；exp2 用 baseline-locked）")
    ns = ap.parse_args()
    if ns.cmd == "run":
        run_group(ns.group, ns.repos or [], ns.force)
    elif ns.cmd == "all":
        run_all(ns.groups or GROUPS + ["baseline"], ns.parallel)
    else:
        aggregate(ns.md, ns.ref)


if __name__ == "__main__":
    main()
