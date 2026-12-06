"""ssh_host_keyscan: discover a host key without trusting it.

The behaviour that matters is that a scan is a *read*: it reports what a host
presents and changes no trust state. The rest is making sure an unreachable
host comes back as a result with an error rather than an exception, because
scanning a host that is down is the normal case when adding one.
"""
from __future__ import annotations

import asyncio
from typing import ClassVar

import asyncssh
import pytest

from ssh_mcp.tools.host_tools import ssh_host_keyscan


def _a_real_key() -> asyncssh.SSHKey:
    """A genuine ed25519 key, so export and fingerprint are not stubbed."""
    return asyncssh.generate_private_key("ssh-ed25519")


def _ctx(known_fingerprint: str | None = None):
    from ssh_mcp.config import Settings

    class _KnownHosts:
        def fingerprint_for(self, host: str, port: int = 22) -> str | None:
            return known_fingerprint

    class _Ctx:
        lifespan_context: ClassVar[dict] = {
            "settings": Settings(),
            "hosts": {},
            "known_hosts": _KnownHosts(),
        }

    return _Ctx()


# The tool is wrapped by @mcp_server.tool and @audited; .fn reaches the
# function itself, which is what the other tool tests do.
scan = getattr(ssh_host_keyscan, "fn", ssh_host_keyscan)


@pytest.mark.asyncio
async def test_reports_the_presented_key(monkeypatch):
    key = _a_real_key()
    monkeypatch.setattr(
        asyncssh, "get_server_host_key", lambda **kw: _resolved(key.convert_to_public())
    )

    result = await scan("newhost.example", _ctx(), port=2222)

    assert result.reachable is True
    assert result.port == 2222
    assert len(result.keys) == 1
    entry = result.keys[0]
    assert entry.key_type == "ssh-ed25519"
    assert entry.public_key.startswith("ssh-ed25519 ")
    assert entry.fingerprint.startswith("SHA256:")
    # Nothing was accepted: a scan reports, it does not trust.
    assert result.already_known is False


@pytest.mark.asyncio
async def test_says_already_known_when_the_key_matches_known_hosts(monkeypatch):
    key = _a_real_key().convert_to_public()
    monkeypatch.setattr(
        asyncssh, "get_server_host_key", lambda **kw: _resolved(key)
    )

    result = await scan("enrolled.example", _ctx(known_fingerprint=key.get_fingerprint()))

    assert result.already_known is True


@pytest.mark.asyncio
async def test_a_different_key_is_not_already_known(monkeypatch):
    # The host-was-rebuilt case: it answers, but with a key we have not
    # accepted. It must NOT read as already trusted.
    presented = _a_real_key().convert_to_public()
    other = _a_real_key().convert_to_public()
    monkeypatch.setattr(
        asyncssh, "get_server_host_key", lambda **kw: _resolved(presented)
    )

    result = await scan("rebuilt.example", _ctx(known_fingerprint=other.get_fingerprint()))

    assert result.keys[0].fingerprint == presented.get_fingerprint()
    assert result.already_known is False


@pytest.mark.asyncio
async def test_an_unreachable_host_is_a_result_not_an_exception(monkeypatch):
    def boom(**kw):
        raise OSError("Connection refused")

    monkeypatch.setattr(asyncssh, "get_server_host_key", boom)

    result = await scan("down.example", _ctx())

    assert result.reachable is False
    assert result.keys == []
    assert result.error is not None
    assert "Connection refused" in result.error


@pytest.mark.asyncio
async def test_a_timeout_is_reported_as_one(monkeypatch):
    async def hang(**kw):
        await asyncio.sleep(10)

    monkeypatch.setattr(asyncssh, "get_server_host_key", hang)

    result = await scan("slow.example", _ctx(), timeout=0.05)

    assert result.reachable is False
    assert result.error is not None
    assert "timed out" in result.error


def _resolved(value):
    """Wrap a value in an awaitable, since the real call is a coroutine."""

    async def _inner():
        return value

    return _inner()
