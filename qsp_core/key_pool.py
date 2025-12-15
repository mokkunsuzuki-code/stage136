# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Deque

from qsp_core.key_source import KeyMaterial, get_qkd_material, get_pqc_material

@dataclass
class KeyPool:
    qkd: Deque[KeyMaterial]
    pqc: Deque[KeyMaterial]

    @staticmethod
    def new(prefill: int = 8) -> "KeyPool":
        q = deque([get_qkd_material() for _ in range(prefill)])
        p = deque([get_pqc_material() for _ in range(prefill)])
        return KeyPool(qkd=q, pqc=p)

    def take_qkd(self) -> KeyMaterial:
        if not self.qkd:
            self.qkd.append(get_qkd_material())
        return self.qkd.popleft()

    def take_pqc(self) -> KeyMaterial:
        if not self.pqc:
            self.pqc.append(get_pqc_material())
        return self.pqc.popleft()
