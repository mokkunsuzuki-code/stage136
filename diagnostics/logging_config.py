# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations
import logging
import sys

def get_logger() -> logging.Logger:
    logger = logging.getLogger("QSP")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    h = logging.StreamHandler(sys.stdout)
    fmt = logging.Formatter("%(message)s")
    h.setFormatter(fmt)
    logger.addHandler(h)
    return logger
