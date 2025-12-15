# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
from dataclasses import dataclass
from typing import Optional

from transport.message_frame import FrameType, encode_frame, read_frame
from qsp_core.key_manager import KeyManager
from qsp_core.key_switch import rekey_transcript
from qsp_core.crypto_aead import aead_encrypt
from qsp_core.sig_adapter import load_client_public_key, save_client_public_key, verify_rekey

from diagnostics.logging_config import get_logger
log = get_logger()

@dataclass
class QSPClientAsync:
    host: str = "127.0.0.1"
    port: int = 9033

    _reader: Optional[asyncio.StreamReader] = None
    _writer: Optional[asyncio.StreamWriter] = None
    _sid: int = 0
    _seq: int = 1
    _km: Optional[KeyManager] = None
    _server_sig_mode: str = "UNKNOWN"
    _server_sig_alg: str = ""
    _server_pubkey: Optional[bytes] = None

    async def connect(self) -> None:
        self._reader, self._writer = await asyncio.open_connection(self.host, self.port)

        hello = {
            "client_nonce": base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        }
        self._writer.write(encode_frame(FrameType.HELLO, 0, 0, self._seq, 0, json.dumps(hello).encode("utf-8")))
        await self._writer.drain()
        self._seq += 1

        ack = await read_frame(self._reader)
        if ack.header.ftype != FrameType.HELLO_ACK:
            raise ValueError("HELLO_ACK not received")
        data = json.loads(ack.payload.decode("utf-8"))
        if not data.get("ok"):
            raise ValueError("server rejected")

        self._sid = int(data["sid"])
        epoch = int(data["epoch"])
        self._server_sig_mode = data.get("sig_mode", "UNKNOWN")
        self._server_sig_alg = data.get("sig_alg", "")

        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        pk = load_client_public_key(base_dir)

        if self._server_sig_mode == "OQS":
            spk_b64 = data.get("server_pubkey_b64")
            if spk_b64:
                server_pk = base64.b64decode(spk_b64.encode("ascii"))
                # Authority model: best practice is "pin this key out-of-band".
                # For demo, if pk not present, we TOFU-save it.
                if pk is None:
                    save_client_public_key(base_dir, server_pk)
                    pk = server_pk
                    log.info("[ST136][CLIENT][INFO] TOFU: saved server public key to server_sig_pk.bin")
                self._server_pubkey = pk
            else:
                self._server_pubkey = pk
        else:
            self._server_pubkey = pk  # may be None

        self._km = KeyManager.new(sid=self._sid, initial_epoch=epoch)
        log.info(f"[ST136][CLIENT][INFO] Connected to {self.host}:{self.port} sid={self._sid} sig_mode={self._server_sig_mode}")

    async def rekey(self) -> None:
        if not self._reader or not self._writer or not self._km:
            raise RuntimeError("not connected")

        new_epoch = self._km.epoch + 1
        req = {"new_epoch": new_epoch}
        self._writer.write(encode_frame(FrameType.REKEY, 0, self._sid, self._seq, self._km.epoch, json.dumps(req).encode("utf-8")))
        await self._writer.drain()
        self._seq += 1

        resp = await read_frame(self._reader)
        if resp.header.ftype != FrameType.REKEY:
            raise ValueError("REKEY response not received")

        body = json.loads(resp.payload.decode("utf-8"))
        km_b64 = body["key_material_b64"]
        new_km = base64.b64decode(km_b64.encode("ascii"))
        old_epoch = int(body["old_epoch"])
        new_epoch2 = int(body["new_epoch"])
        sig_mode = body.get("sig_mode", "UNKNOWN")
        sig_alg = body.get("sig_alg", "")

        # Verify signature (OQS authority model)
        if sig_mode == "OQS":
            if not self._server_pubkey:
                raise ValueError("server public key not pinned")
            transcript = rekey_transcript(self._sid, old_epoch, new_epoch2, new_km)
            ok = verify_rekey(transcript, resp.signature, sig_alg, self._server_pubkey, mode_hint="AUTO")
            if not ok:
                raise ValueError("REKEY signature verify failed")

        self._km.rekey_to(new_epoch2, new_km)
        log.info(f"[ST136][CLIENT][INFO] REKEY OK epoch={self._km.epoch}")

    async def send_text(self, text: str) -> None:
        if not self._writer or not self._km:
            raise RuntimeError("not connected")
        aead_key = self._km.derive_aead_key()
        pt = text.encode("utf-8")
        enc = aead_encrypt(aead_key, epoch=self._km.epoch, seq=self._seq, plaintext=pt, aad=b"QSP136-TEXT")
        self._writer.write(encode_frame(FrameType.TEXT, 0, self._sid, self._seq, self._km.epoch, enc))
        await self._writer.drain()
        self._seq += 1

    async def close(self) -> None:
        if self._writer:
            self._writer.write(encode_frame(FrameType.CLOSE, 0, self._sid, self._seq, self._km.epoch if self._km else 0, b""))
            await self._writer.drain()
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            log.info("[ST136][CLIENT][INFO] Connection closed")
