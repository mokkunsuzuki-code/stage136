# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import json
import os
import traceback
from dataclasses import dataclass
from typing import Optional, Tuple

from transport.message_frame import FrameType, encode_frame, read_frame
from qsp_core.key_manager import KeyManager
from qsp_core.key_switch import choose_key_material, rekey_transcript
from qsp_core.crypto_aead import aead_encrypt
from qsp_core.sig_adapter import load_or_create_server_keypair, sign_rekey, SigKeyPair

from diagnostics.logging_config import get_logger
log = get_logger()

@dataclass
class QSPServerAsync:
    host: str = "127.0.0.1"
    port: int = 9033

    async def start(self) -> None:
        server = await asyncio.start_server(self._handle_client, self.host, self.port)
        addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
        log.info(f"[ST136][SERVER] Listening on {addrs}")
        async with server:
            await server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        sid = 1
        km = KeyManager.new(sid=sid, initial_epoch=1)
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        kp: SigKeyPair = load_or_create_server_keypair(base_dir=base_dir)

        try:
            # Expect HELLO
            f = await read_frame(reader)
            if f.header.ftype != FrameType.HELLO:
                raise ValueError("expected HELLO")

            hello = json.loads(f.payload.decode("utf-8"))
            client_nonce = hello.get("client_nonce", "")
            # Send HELLO_ACK (includes server pubkey if OQS mode)
            ack = {
                "ok": True,
                "sid": sid,
                "epoch": km.epoch,
                "sig_mode": kp.mode,
                "sig_alg": kp.alg,
                "server_pubkey_b64": None,
            }
            if kp.mode == "OQS":
                import base64
                ack["server_pubkey_b64"] = base64.b64encode(kp.public_key).decode("ascii")

            writer.write(encode_frame(FrameType.HELLO_ACK, 0, sid, 1, km.epoch, json.dumps(ack).encode("utf-8")))
            await writer.drain()
            log.info(f"[ST136][SERVER][INFO] Client connected from {peer} sid={sid} sig_mode={kp.mode}")

            seq = 2
            while True:
                fr = await read_frame(reader)

                if fr.header.ftype == FrameType.CLOSE:
                    log.info("[ST136][SERVER][INFO] CLOSE received")
                    break

                if fr.header.ftype == FrameType.REKEY:
                    # Client requests rekey (payload: {"new_epoch": int})
                    req = json.loads(fr.payload.decode("utf-8"))
                    new_epoch = int(req["new_epoch"])
                    new_km = choose_key_material(32)

                    transcript = rekey_transcript(sid=sid, old_epoch=km.epoch, new_epoch=new_epoch, key_material=new_km)
                    sig = sign_rekey(transcript, kp)

                    resp = {
                        "sid": sid,
                        "old_epoch": km.epoch,
                        "new_epoch": new_epoch,
                        "key_material_b64": __import__("base64").b64encode(new_km).decode("ascii"),
                        "sig_mode": kp.mode,
                        "sig_alg": kp.alg,
                    }
                    writer.write(encode_frame(FrameType.REKEY, 0, sid, seq, km.epoch, json.dumps(resp).encode("utf-8"), sig))
                    await writer.drain()
                    km.rekey_to(new_epoch, new_km)
                    log.info(f"[ST136][SERVER][INFO] REKEY applied epoch={km.epoch}")
                    seq += 1
                    continue

                if fr.header.ftype == FrameType.TEXT:
                    # Encrypted payload: nonce||ct
                    try:
                        aead_key = km.derive_aead_key()
                        # For simplicity, server does not decrypt text in this stage; just logs receipt.
                        # (Client success is validated by not crashing + server receiving frames.)
                        log.info(f"[ST136][SERVER][INFO] TEXT sid={fr.header.sid} seq={fr.header.seq} epoch={fr.header.epoch} bytes={len(fr.payload)}")
                    except Exception as e:
                        log.error(f"[ST136][SERVER][ERROR] decrypt failed: {e}")
                    continue

                log.error(f"[ST136][SERVER][ERROR] unknown frame type={fr.header.ftype}")

        except Exception as e:
            log.error(f"[ST136][SERVER][ERROR] Exception: {e}")
            log.error(traceback.format_exc())
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            log.info(f"[ST136][SERVER][INFO] Session closed: {peer}")
