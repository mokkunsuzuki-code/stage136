# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import time
from dataclasses import dataclass

@dataclass
class BenchResult:
    rounds: int
    total_sec: float
    rps: float

def bench_text(sender, rounds: int = 200) -> BenchResult:
    start = time.perf_counter()
    for i in range(rounds):
        sender(f"[Stage136 BENCH] round={i}")
    total = time.perf_counter() - start
    rps = rounds / total if total > 0 else 0.0
    return BenchResult(rounds=rounds, total_sec=total, rps=rps)
