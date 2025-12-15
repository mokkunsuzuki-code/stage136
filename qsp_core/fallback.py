# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations
from typing import List

def client_supported_sig_modes() -> List[str]:
    # HMAC first or SIG first is policy; we allow both.
    return ["SIG_DEMO", "HMAC_DEMO"]

def client_supported_material_modes() -> List[str]:
    return ["PQC+QKD", "QKD", "PQC"]

def choose_sig_mode(client_list: List[str]) -> str:
    # server policy: prefer signature demo (acts as "signed fallback" path)
    if "SIG_DEMO" in client_list:
        return "SIG_DEMO"
    if "HMAC_DEMO" in client_list:
        return "HMAC_DEMO"
    return "HMAC_DEMO"

def choose_material_mode(client_list: List[str]) -> str:
    # prefer triad
    if "PQC+QKD" in client_list:
        return "PQC+QKD"
    if "QKD" in client_list:
        return "QKD"
    if "PQC" in client_list:
        return "PQC"
    return "PQC+QKD"
