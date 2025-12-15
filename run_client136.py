# MIT License © 2025 Motohiro Suzuki
import asyncio
from api.qsp_client_async import QSPClientAsync

async def main() -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9033)
    await c.connect()

    # epoch=1 send
    for i in range(10):
        await c.send_text(f"Hello Stage136 msg#{i}")
        await asyncio.sleep(0.03)

    # REKEY (server authority signature)
    await c.rekey()

    # epoch=2 send
    for i in range(5):
        await c.send_text(f"After REKEY msg#{i}")
        await asyncio.sleep(0.03)

    await c.close()

if __name__ == "__main__":
    asyncio.run(main())
