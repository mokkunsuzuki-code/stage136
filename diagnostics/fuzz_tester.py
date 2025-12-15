# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import os
import random
import struct

from diagnostics.logging_config import get_logger
log = get_logger()

def _rand_bytes(n: int) -> bytes:
    return os.urandom(n)

async def send_random_garbage(host: str = "127.0.0.1", port: int = 9033, rounds: int = 60) -> None:
    """
    Sends malformed frames / random bytes to validate:
    - server does not crash
    - server closes sessions safely
    """
    for i in range(rounds):
        mode = random.choice(["random_bytes", "bad_magic", "short_header"])
        try:
            r, w = await asyncio.open_connection(host, port)
            if mode == "short_header":
                w.write(_rand_bytes(3))
            elif mode == "bad_magic":
                # Fake header prefix
                w.write(b"NOPE" + _rand_bytes(20))
            else:
                w.write(_rand_bytes(random.randint(1, 256)))
            await w.drain()
            w.close()
            await w.wait_closed()
            log.info(f"[ST136][FUZZ][INFO] ROUND {i} mode={mode}")
        except Exception as e:
            log.info(f"[ST136][FUZZ][INFO] ROUND {i} mode={mode} err={e}")
