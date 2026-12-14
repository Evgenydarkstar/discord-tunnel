import asyncio
import os
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

from app.discord_http3 import _allows_target, main


class Client(QuicConnectionProtocol):
    async def request(self, token: bytes) -> bytes:
        self.http = H3Connection(self._quic)
        self.result = asyncio.get_running_loop().create_future()
        stream_id = self._quic.get_next_available_stream_id()
        self.http.send_headers(
            stream_id,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"127.0.0.1"),
                (b":path", b"/v1/session"),
                (b"authorization", b"Bearer " + token),
            ],
            end_stream=True,
        )
        self.transmit()
        return await asyncio.wait_for(self.result, 3)

    def quic_event_received(self, event):
        if hasattr(self, "http"):
            for response in self.http.handle_event(event):
                if isinstance(response, HeadersReceived) and not self.result.done():
                    self.result.set_result(dict(response.headers)[b":status"])


class ServerTests(unittest.IsolatedAsyncioTestCase):
    def test_existing_destination_restrictions_survive_the_update(self):
        allowed = ("discord.com",)
        self.assertTrue(_allows_target("cdn.discord.com.", allowed))
        self.assertTrue(_allows_target("8.8.8.8", allowed))
        for target in ("notdiscord.com", "discord.com.example", "127.0.0.1", "224.0.0.1"):
            self.assertFalse(_allows_target(target, allowed), target)

    async def test_standalone_starts_by_ip_and_authenticates_with_existing_ca(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            env = {
                "PUBLIC_IP": "127.0.0.1",
                "DATA_DIR": directory,
                "DISCORD_HTTP3_HOST": "127.0.0.1",
                "VPN_PORT": str(port),
                "DISCORD_HTTP3_TOKEN": "fixture",
                "DISCORD_HTTP3_PORT": "",
                "DISCORD_HTTP3_CERT_PATH": "",
                "DISCORD_HTTP3_KEY_PATH": "",
            }
            ca = data / "certs/_default/ca-cert.pem"
            previous_ca = None
            with patch.dict(os.environ, env):
                for token, status in ((b"fixture", b"200"), (b"invalid", b"401")):
                    heartbeat = data / "run/discord-http3/heartbeat"
                    heartbeat.unlink(missing_ok=True)
                    server = asyncio.create_task(main())
                    try:
                        async with asyncio.timeout(5):
                            while not heartbeat.is_file():
                                if server.done():
                                    server.result()
                                await asyncio.sleep(0.01)
                        if previous_ca is not None:
                            self.assertEqual(ca.read_bytes(), previous_ca)
                        previous_ca = ca.read_bytes()
                        config = QuicConfiguration(
                            is_client=True,
                            alpn_protocols=H3_ALPN,
                            server_name="127.0.0.1",
                            verify_mode=ssl.CERT_REQUIRED,
                            cafile=str(ca),
                        )
                        async with connect(
                            "127.0.0.1", port, configuration=config, create_protocol=Client
                        ) as client:
                            self.assertEqual(await client.request(token), status)
                    finally:
                        server.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await server
