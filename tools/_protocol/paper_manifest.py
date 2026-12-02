# -*- coding: utf-8 -*-
"""最小 shim：供 vendored 的评测协议模块 import。"""
from __future__ import annotations

import os
from pathlib import Path


def paper_dir() -> Path:
    return Path(os.environ.get("HOLOSCOPE_BENCH_CACHE", ".")) / "paper"
