"""Standalone bootstrap for the shared Discord HTTP/3 server."""

import asyncio
import ipaddress
import logging
import os
from pathlib import Path

from .certs import CertificateManager
from .config import Settings, load_settings
from .discord_protocol import is_allowed_destination
from .tunnel import ServerConfig, run_server

DEFAULT_ALLOWED_HOSTS = (
    "discord.com",
    "discord.gg",
    "discord.media",
    "discordapp.com",
    "discordapp.net",
    "discord-attachments-uploads-prd.storage.googleapis.com",
)


def _allows_target(host: str, suffixes: tuple[str, ...]) -> bool:
    if not is_allowed_destination(host):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        name = host.removesuffix(".").lower()
        return any(name == suffix or name.endswith("." + suffix) for suffix in suffixes)
    return True


def _tls_paths(settings: Settings) -> tuple[Path, Path]:
    cert = os.environ.get("DISCORD_HTTP3_CERT_PATH", "").strip()
    key = os.environ.get("DISCORD_HTTP3_KEY_PATH", "").strip()
    if bool(cert) != bool(key):
        raise RuntimeError("DISCORD_HTTP3_CERT_PATH and DISCORD_HTTP3_KEY_PATH must be set together")
    if cert and Path(cert).is_file() and Path(key).is_file():
        return Path(cert), Path(key)
    return CertificateManager(settings).ensure_self_signed_runtime()


async def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "WARNING"))
    settings = load_settings()
    ipaddress.ip_address(settings.public_ip)
    port = int(os.environ.get("DISCORD_HTTP3_PORT", "").strip()
               or os.environ.get("VPN_PORT", "").strip() or "8443")
    if not 1 <= port <= 65535:
        raise RuntimeError("Discord HTTP/3 port must be between 1 and 65535")
    token = os.environ.get("DISCORD_HTTP3_TOKEN", "").strip()
    if not token or len(token.splitlines()) != 1:
        raise RuntimeError("DISCORD_HTTP3_TOKEN must be one nonempty line")
    suffixes = tuple(
        name.strip().rstrip(".").lower()
        for name in os.environ.get(
            "DISCORD_HTTP3_ALLOWED_HOSTS", ",".join(DEFAULT_ALLOWED_HOSTS)
        ).split(",")
        if name.strip().rstrip(".")
    )
    cert, key = _tls_paths(settings)

    await run_server(
        ServerConfig(
            host=os.environ.get("DISCORD_HTTP3_HOST", "0.0.0.0"),
            port=port,
            tokens_file=None,
            cert_path=cert,
            key_path=key,
            state_dir=settings.data_dir,
        ),
        token=token,
        allowed_destination=lambda host: _allows_target(host, suffixes),
    )


if __name__ == "__main__":
    asyncio.run(main())
