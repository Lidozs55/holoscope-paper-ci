# -*- coding: utf-8 -*-
"""T2 dated 变体：按仓库快照日期锚定选版（重新解析之上的消费侧启发式）。

动机（3.2 解剖）：T2 真值锁是快照时代的解析结果；今日注册表重新解析必然漂移
（名字 FN 775 / FP 2615，versions 精确匹配 bat 仅 14.6%）。dated 变体把图内
每个 registry 组件钉到「快照日前发布、非预发布、优先非下架的最高版本」，
经种子锁让 cargo 复解析，向快照时代世界收敛（bat 实验：14.6% → 45.6%+）。

诚实标注：产物 resolution_status=dated_candidate、confidence=medium——
这是按日期的候选猜测，不是锁定的解析结果；算法不读真值锁文件。

流程（每仓）：
  1. 图来源：已有 sandboxed 报告的 registry 组件名；降级仓先裸解析
     （长超时 + 重试；失败则解析错误日志，锚定失败 crate 钉种子后重试，
     最多 retry 轮）。
  2. 锚定全部图内名字 → 合成种子锁（version=4，无 checksum，cargo 自补）。
  3. 临时副本内 cargo metadata（种子锁生效，未钉/冲突项回退今日解析）。
  4. 产物写 sboms-t2/<repo>/dated/{ours.cdx.json, ours.report.json, _status.json}。
     版本日期来自 crates.io API（缓存 D:/paper-tmp/compile-work/crates-api）。

用法：
  python -I scripts/paper_t2_dated.py run [--repos r1 r2] [--force] [--timeout 秒]
  python -I scripts/paper_t2_dated.py anchor-stats   # 缓存覆盖率概览
快照日期：repos/<repo> 的最后提交时间（仓库固定点，属评测输入而非真值）。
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
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from paper_manifest import paper_dir

CACHE = paper_dir()
REPOS_T2 = CACHE / "repos-t2"
SBOMS_T2 = CACHE / "sboms-t2"
SNAP = CACHE / "t2-snap-cargohome"
API = Path(r"D:\paper-tmp\compile-work\crates-api")
WORK = Path(r"D:\paper-tmp\dated-t2")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
META_TIMEOUT = int(os.environ.get("DATED_META_TIMEOUT", "1800"))
RETRY_TIMEOUT = int(os.environ.get("DATED_RETRY_TIMEOUT", "2400"))
MAX_SEED_ROUNDS = 6


def vkey(num: str):
    core = num.lstrip("^~>=<").split("+")[0].split("-")[0]
    parts = []
    for x in core.split("."):
        m = re.match(r"^(\d+)", x)
        parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def semver_satisfies(ver: str, req: str) -> bool:
    """朴素判定：裸版本（=caret）、^（含 0.x 特例：^0.18 只含 0.18.x，
    ^0.0.x 同理收紧）、~、精确 =。够种子救援用。"""
    req = req.strip()
    if req.startswith("="):
        return vkey(req[1:].strip()) == vkey(ver)  # cargo 语义：=0.18 与 0.18.0 补零等价
    base = req.lstrip("^~>=").split(",")[0].strip()
    if not base:
        return True
    bv, v = vkey(base), vkey(ver)
    if req.startswith("^"):
        if v < bv:
            return False
        if bv[0] > 0:
            return v[0] == bv[0]
        if bv[1] > 0:
            return v[0] == 0 and v[1] == bv[1]
        return v[0] == 0 and v[1] == 0 and v[2] == bv[2]
    if req.startswith("~"):
        return v >= bv and v[:2] == bv[:2]
    return v >= bv


def snapshot_date(repo: str) -> tuple[str, str]:
    r = subprocess.run(["git", "-C", str(CACHE / "repos" / repo), "log", "-1", "--format=%cI"],
                       capture_output=True, text=True)
    s = r.stdout.strip()
    if r.returncode == 0 and s:
        return s, "git"
    return "2024-01-31T00:00:00+00:00", "fallback"


def crate_versions(name: str, allow_fetch=True):
    API.mkdir(parents=True, exist_ok=True)
    cp = API / f"{name.lower().replace('_', '-')}.json"
    if cp.exists():
        try:
            d = json.loads(cp.read_text(encoding="utf-8"))
            if not isinstance(d, dict):
                return d
        except Exception:
            pass
    if not allow_fetch:
        return None
    import urllib.request
    req = urllib.request.Request(f"https://crates.io/api/v1/crates/{name}",
                                 headers={"User-Agent": "holoscope-research-sbom-eval"})
    time.sleep(1.0)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            d = json.loads(resp.read().decode("utf-8"))
        vs = [{"num": v["num"], "created_at": v["created_at"], "yanked": v["yanked"]}
              for v in d.get("versions", [])]
    except Exception:
        return None
    cp.write_text(json.dumps(vs), encoding="utf-8")
    return vs


def anchor(name: str, date: str, req: str | None = None):
    """快照日前发布、非预发布、（有 req 时）满足要求的最高版；优先非下架。"""
    vs = crate_versions(name)
    if not vs:
        return None
    cut = datetime.fromisoformat(date.replace("Z", "+00:00"))
    cands = []
    for v in vs:
        # 跳过预发布版（`1.2.3-alpha`）；`+` 之后是构建元数据（`1.2.3+meta`
        # 或 `0.9.12+spec-1.1.0`），属于正式发布、不跳过
        if "-" in v["num"].split("+", 1)[0]:
            continue
        try:
            ct = datetime.fromisoformat(v["created_at"].replace("Z", "+00:00"))
        except Exception:
            continue
        if ct <= cut and (req is None or semver_satisfies(v["num"], req)):
            cands.append(v)
    if not cands:
        return None
    pool = [v for v in cands if not v["yanked"]] or cands
    return max(pool, key=lambda v: vkey(v["num"]))["num"]


def _spawn_meta(dst: Path, timeout: int):
    env = os.environ.copy()
    env["CARGO_HOME"] = str(SNAP)
    env["CARGO_NET_RETRY"] = "5"
    try:
        r = subprocess.run(["cargo", "metadata", "--format-version", "1"],
                           cwd=str(dst), env=env, capture_output=True,
                           text=True, errors="replace", timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return None, "", "TIMEOUT"


def _copy_repo(repo: str) -> Path:
    dst = WORK / "proj" / repo
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(REPOS_T2 / repo, dst,
                    ignore=shutil.ignore_patterns(".git", "target"), symlinks=True)
    for lk in dst.rglob("Cargo.lock"):
        lk.unlink()
    # 工具链钉文件剥离：dated 解析统一用现代工具链（旧 nightly 拒收新版索引
    # 的 edition-2024 包；解析结果与工具链无关，此剥离记入口径）
    for tf in list(dst.rglob("rust-toolchain")) + list(dst.rglob("rust-toolchain.toml")):
        # 同名路径可能是目录（fish-shell/pnpm 的 GitHub Action 文件夹
        # .github/actions/rust-toolchain/）——目录不是工具链钉文件，跳过；
        # Windows 上对目录 unlink 会抛 WinError 5 拒绝访问
        if tf.is_file():
            tf.unlink()
    # .cargo/config.toml 里的 nightly 专有 rustflags（-Z…）剔除：stable 解析器
    # 拒收这些编译标志，而元数据解析不使用 rustflags（如 swc 的 share-generics）。
    # 覆盖单行内联数组与多行数组两种写法。
    for cfg in dst.rglob(".cargo/config.toml"):
        try:
            text = cfg.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        new = re.sub(r'"-Z[^"]*"(,\s*)?', '', text)
        new = re.sub(r",\s*\]", "]", new)  # 清理尾逗号
        if new != text:
            cfg.write_text(new, encoding="utf-8")
    return dst


def _write_seed(dst: Path, pins: dict):
    lines = []
    for n in sorted(pins):
        lines += ["[[package]]", f'name = "{n}"', f'version = "{pins[n]}"',
                  f'source = "{REGISTRY}"', ""]
    (dst / "Cargo.lock").write_text("version = 4\n\n" + "\n".join(lines), encoding="utf-8")


def _failing_crate(stderr: str):
    """从解析错误里取失败 crate 与要求（wezterm 的 wgpu ^0.18 类）。"""
    m = re.search(r"failed to select a version for the requirement [`']([\w-]+)\s*=\s*[`\"]([^`\"]+)", stderr)
    if not m:
        m = re.search(r"failed to select a version for [`']([\w-]+)[`'].*?requirement\s+[`']([\w-]+)\s*=\s*[`\"]([^`\"]+)", stderr, re.S)
        if m:
            return m.group(2), m.group(3)
        return None
    return m.group(1), m.group(2)


def resolve_dated(repo: str, force=False):
    outdir = SBOMS_T2 / repo / "dated"
    status_p = outdir / "_status.json"
    if status_p.exists() and not force:
        print(f"[{repo}] skip (done)", flush=True)
        return
    outdir.mkdir(parents=True, exist_ok=True)
    date, dsrc = snapshot_date(repo)
    t0 = time.time()
    pins: dict[str, str] = {}
    seed_round = 0
    dst = _copy_repo(repo)
    try:
        unrecognized_retries = 0
        while True:
            rc, out, err = _spawn_meta(dst, RETRY_TIMEOUT if seed_round else META_TIMEOUT)
            if rc == 0:
                break
            if rc is None:
                _fallback_declared(repo, outdir)
                status = "timeout-degraded-declared"
                _write_status(outdir, status, date, dsrc, pins, t0,
                              exit_code=None, cargo_err="TIMEOUT", err_tail="TIMEOUT")
                print(f"[{repo}] timeout", flush=True)
                return
            failed = _failing_crate(err)
            if not failed:
                # 认不出失败原因（如 2026-11-13 的 spacedrive：无报错文字的
                # 非零退出，事后无法归因）：原样重试一次再退回声明层
                if unrecognized_retries < 1:
                    unrecognized_retries += 1
                    print(f"[{repo}] exit={rc} 无法识别失败原因，重试一次", flush=True)
                    continue
                _fallback_declared(repo, outdir)
                status = "ok-degraded-declared"
                _write_status(outdir, status, date, dsrc, pins, t0,
                              exit_code=rc, cargo_err=err, err_tail=err[-600:])
                print(f"[{repo}] {status}: exit={rc} {(err or '')[-160:]!r}", flush=True)
                return
            if seed_round >= MAX_SEED_ROUNDS:
                _fallback_declared(repo, outdir)
                status = "ok-degraded-declared"
                _write_status(outdir, status, date, dsrc, pins, t0,
                              exit_code=rc, cargo_err=err, err_tail=err[-600:])
                print(f"[{repo}] {status}: {(err or '')[-160:]!r}", flush=True)
                return
            name, req = failed
            ver = anchor(name, date, req)
            seed_round += 1
            if not ver:
                _fallback_declared(repo, outdir)
                status = "ok-degraded-declared-unanchorable"
                _write_status(outdir, status, date, dsrc, pins, t0,
                              exit_code=rc, cargo_err=err, err_tail=err[-600:])
                print(f"[{repo}] {status}: {name} {req}", flush=True)
                return
            pins[name] = ver
            _write_seed(dst, pins)
            print(f"[{repo}] seed round {seed_round}: {name} -> {ver}", flush=True)
        # 解析成功 → 今日图
        meta = json.loads(out)
        names = sorted({p["name"] for p in meta["packages"]
                        if (p.get("source") or "").startswith("registry")})
        today_lock = {(p["name"], p["version"]) for p in meta["packages"]}
        # 锚定 + 二次解析
        for n in names:
            if n not in pins:
                v = anchor(n, date)
                if v:
                    pins[n] = v
        _write_seed(dst, pins)
        rc2, out2, err2 = _spawn_meta(dst, META_TIMEOUT)
        if rc2 == 0:
            meta = json.loads(out2)
        else:
            print(f"[{repo}] dated pass failed ({err2[-150:]!r}); keep today graph", flush=True)
        reg_pkgs, allp, edges = _project(meta)
        _write_products(outdir, repo, meta, reg_pkgs, allp, edges, pins, date, dsrc,
                        today_lock, t0, rc2 == 0)
    finally:
        shutil.rmtree(dst, ignore_errors=True)


def _fallback_declared(repo: str, outdir: Path):
    """解析失败回退声明层（与 sandboxed 降级同姿态，必产出）：复制 declared
    产物并加锚定失败诊断。"""
    src = SBOMS_T2 / repo / "declared"
    for name in ("ours.cdx.json", "ours.report.json"):
        f = src / name
        if f.exists():
            shutil.copy2(f, outdir / name)


def _project(meta: dict):
    """全图口径（对齐真值/评分）：components_registry 与全部包（含工作区成员）、
    全图边（端点含成员）。pkgs=registry 包，allp=全部包。"""
    pkgs = {}
    allp = {}
    id2nv = {}
    for p in meta.get("packages", []):
        nv = (p["name"], str(p["version"]))
        id2nv[p["id"]] = nv
        allp[nv] = p
        if (p.get("source") or "").startswith("registry"):
            pkgs[nv] = p
    edges = set()  # (a_ref, b_ref)，ref 为版本限定 bom-ref
    for n in meta.get("resolve", {}).get("nodes", []):
        a = id2nv.get(n["id"])
        if not a or a not in allp:
            continue
        for d in n.get("deps", []):
            b = id2nv.get(d.get("pkg"))
            if b and b in allp and a != b:
                edges.add((f"cargo::{a[0]}@{a[1]}", f"cargo::{b[0]}@{b[1]}"))
    return pkgs, allp, edges


def _write_products(outdir, repo, meta, pkgs, allp, edges, pins, date, dsrc,
                    today_lock, t0, dated_ok):
    comps = []
    for (n, v) in sorted(allp.keys()):
        p = allp[(n, v)]
        is_reg = (p.get("source") or "").startswith("registry")
        props = [
            {"name": "holoscope:rust:evidence_source", "value": "cargo_metadata"},
            {"name": "holoscope:rust:resolution_status",
             "value": "dated_candidate" if is_reg else "declared"},
            {"name": "holoscope:rust:confidence",
             "value": "medium" if is_reg else "high"},
            {"name": "holoscope:rust:snapshot_date", "value": date},
        ]
        if is_reg and (n, v) in today_lock:
            props.append({"name": "holoscope:rust:same_as_today", "value": "true"})
        comps.append({"type": "library", "bom-ref": f"cargo::{n}@{v}",
                      "name": n, "version": v,
                      "purl": f"pkg:cargo/{n}@{v}", "properties": props})
    adj: dict[str, list[str]] = {}
    for a_ref, b_ref in sorted(edges):
        adj.setdefault(a_ref, []).append(b_ref)
    deps = [{"ref": f"cargo::{n}@{v}", "dependsOn": adj.get(f"cargo::{n}@{v}", [])}
            for (n, v) in sorted(allp.keys())]
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "components": comps, "dependencies": deps}
    (outdir / "ours.cdx.json").write_text(
        json.dumps(cdx, ensure_ascii=False, indent=1), encoding="utf-8")
    report = {"schema_version": 2, "repo": repo, "manifest_mode": "metadata",
              "resolution_mode": "dated", "snapshot_date": date,
              "snapshot_date_source": dsrc,
              "packages": [{"package_id": f"cargo::{n}@{v}", "name": n,
                            "version": v,
                            "source": p.get("source") or "",
                            "resolution_status": "dated_candidate"
                            if (p.get("source") or "").startswith("registry")
                            else "declared"}
                           for (n, v), p in sorted(allp.items())],
              "edges": [{"from": a.split("::", 1)[1], "to": b.split("::", 1)[1],
                         "evidence": "cargo_metadata"}
                        for a, b in sorted(edges)],
              "seed_pins": pins, "dated_pass_ok": dated_ok}
    (outdir / "ours.report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    _write_status(outdir, "ok", date, dsrc, pins, t0, n_components=len(allp))
    print(f"[{repo}] ok comps={len(allp)} (reg {len(pkgs)}) edges={len(edges)} "
          f"pins={len(pins)} {round(time.time()-t0,1)}s dated_pass={dated_ok}",
          flush=True)


def _write_status(outdir, status, date, dsrc, pins, t0, err_tail="", n_components=0,
                  exit_code="unset", cargo_err=""):
    files = ["ours.cdx.json", "ours.report.json"] if status.startswith("ok") else []
    (outdir / "_status.json").write_text(json.dumps({
        "pinned_sha": None, "status": status, "tier": "t2", "files": files,
        "repo_writes": [],
        "variant": "dated",
        "snapshot_date": date, "snapshot_date_source": dsrc,
        "seed_pins": len(pins), "n_components": n_components,
        # 失败留痕：cargo 退出码与完整报错（err_tail 仅作短摘要素引）
        "cargo_exit_code": exit_code, "cargo_stderr": cargo_err,
        "err_tail": err_tail, "elapsed_s": round(time.time() - t0, 1),
    }, ensure_ascii=False, indent=1), encoding="utf-8")


def anchor_stats():
    have = missing = err = 0
    for f in API.glob("*.json"):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                err += 1
            else:
                have += 1
        except Exception:
            err += 1
    print(f"api cache: ok={have} error={err}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "anchor-stats"])
    ap.add_argument("--repos", nargs="*")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--timeout", type=int, default=None, metavar="秒",
                    help="cargo 单次超时秒数；缺省取环境变量 DATED_META_TIMEOUT"
                         "/DATED_RETRY_TIMEOUT（1800/2400）。放宽超时重跑（如"
                         " Codewhale 超时组）时指定，两级超时统一取该值。")
    ns = ap.parse_args()
    if ns.timeout:
        global META_TIMEOUT, RETRY_TIMEOUT
        META_TIMEOUT = RETRY_TIMEOUT = ns.timeout
    if ns.cmd == "anchor-stats":
        anchor_stats()
        return
    repos = ns.repos or sorted(p.name for p in REPOS_T2.iterdir() if p.is_dir())
    (WORK / "proj").mkdir(parents=True, exist_ok=True)
    for r in repos:
        try:
            resolve_dated(r, force=ns.force)
        except Exception as e:  # noqa: BLE001
            print(f"[{r}] EXCEPTION {e}", flush=True)


if __name__ == "__main__":
    main()
