"""Registry fetch + last-known-good cache behaviour.

The property that matters: a MetaMCP outage must not become an SSH outage. So
these tests are mostly about what happens when the fetch FAILS.
"""
from __future__ import annotations

import http.server
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

import pytest

from ssh_mcp.registry import (
    RegistryFetchError,
    fetch_registry_text,
    refresh_known_hosts,
    resolve_hosts_path,
    write_cache_atomically,
)

SAMPLE = '# python-ssh-mcp host registry\n\n[hosts.utpve3]\nhostname = "utpve3.utopian.it"\nuser = "aiuser"\n'


class _Handler(http.server.BaseHTTPRequestHandler):
    body = SAMPLE
    status = 200
    require_token = None  # type: str | None

    def do_GET(self):
        if (
            self.require_token is not None
            and self.headers.get("Authorization") != f"Bearer {self.require_token}"
        ):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"unauthorized")
            return
        self.send_response(self.status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        payload = self.body.encode()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):  # silence the test run
        pass


@pytest.fixture
def server():
    def start(**attrs):
        handler = type("H", (_Handler,), attrs)
        httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        return httpd, f"http://127.0.0.1:{httpd.server_address[1]}/hosts.toml"

    started = []

    def factory(**attrs):
        httpd, url = start(**attrs)
        started.append(httpd)
        return url

    yield factory
    for httpd in started:
        httpd.shutdown()


class _Settings:
    """Stand-in for Settings: resolve_hosts_path only reads attributes."""

    def __init__(self, **kw):
        self.SSH_HOSTS_FILE = kw.get("hosts_file")
        self.SSH_REGISTRY_URL = kw.get("url")
        self.SSH_REGISTRY_TOKEN = kw.get("token")
        self.SSH_REGISTRY_CACHE = kw.get("cache")
        self.SSH_REGISTRY_TIMEOUT = kw.get("timeout", 5.0)
        self.SSH_KNOWN_HOSTS_URL = kw.get("known_hosts_url")
        self.SSH_KNOWN_HOSTS = kw.get("known_hosts")


def test_fetch_returns_body(server):
    assert fetch_registry_text(server(), None, 5.0) == SAMPLE


def test_fetch_sends_bearer_token(server):
    url = server(require_token="s3cret")
    assert fetch_registry_text(url, "s3cret", 5.0) == SAMPLE
    with pytest.raises(RegistryFetchError, match="HTTP 401"):
        fetch_registry_text(url, "wrong", 5.0)


def test_fetch_rejects_an_empty_registry(server):
    # An empty body would parse as "no hosts" and silently take the whole fleet
    # out of reach, so it must be an error rather than a valid answer.
    with pytest.raises(RegistryFetchError, match="empty"):
        fetch_registry_text(server(body="   \n"), None, 5.0)


def test_fetch_reports_a_server_error(server):
    with pytest.raises(RegistryFetchError, match="HTTP 503"):
        fetch_registry_text(server(status=503, body="nope"), None, 5.0)


def test_fetch_reports_an_unreachable_host():
    # Port 1 is reserved and nothing listens there.
    with pytest.raises(RegistryFetchError):
        fetch_registry_text("http://127.0.0.1:1/hosts.toml", None, 1.0)


def test_write_cache_is_atomic_and_private(tmp_path: Path):
    target = tmp_path / "nested" / "registry.toml"
    write_cache_atomically(target, SAMPLE)
    assert target.read_text() == SAMPLE
    assert target.stat().st_mode & 0o777 == 0o600
    # No temp files left behind.
    assert [p.name for p in target.parent.iterdir()] == ["registry.toml"]


def test_write_cache_overwrites_without_losing_the_old_copy(tmp_path: Path):
    target = tmp_path / "registry.toml"
    write_cache_atomically(target, "first")
    write_cache_atomically(target, "second")
    assert target.read_text() == "second"


def test_resolve_without_a_url_uses_the_file(tmp_path: Path):
    hosts_file = tmp_path / "hosts.toml"
    settings = _Settings(hosts_file=hosts_file)
    assert resolve_hosts_path(settings) == hosts_file


def test_resolve_fetches_and_caches(server, tmp_path: Path):
    cache = tmp_path / "cache.toml"
    settings = _Settings(url=server(), cache=cache, hosts_file=tmp_path / "hosts.toml")
    assert resolve_hosts_path(settings) == cache
    assert cache.read_text() == SAMPLE


def test_resolve_falls_back_to_the_cache_when_the_fetch_fails(tmp_path: Path):
    # The whole point: MetaMCP being down must not take the fleet with it.
    cache = tmp_path / "cache.toml"
    write_cache_atomically(cache, SAMPLE)
    settings = _Settings(
        url="http://127.0.0.1:1/hosts.toml",
        cache=cache,
        hosts_file=tmp_path / "hosts.toml",
        timeout=1.0,
    )
    assert resolve_hosts_path(settings) == cache
    assert cache.read_text() == SAMPLE


def test_resolve_falls_back_to_the_file_with_no_cache(tmp_path: Path):
    hosts_file = tmp_path / "hosts.toml"
    settings = _Settings(
        url="http://127.0.0.1:1/hosts.toml",
        cache=tmp_path / "missing.toml",
        hosts_file=hosts_file,
        timeout=1.0,
    )
    assert resolve_hosts_path(settings) == hosts_file


def test_resolve_never_raises_on_a_bad_url(tmp_path: Path):
    settings = _Settings(
        url="not-a-url", cache=tmp_path / "c.toml", hosts_file=tmp_path / "h.toml"
    )
    # Degrades rather than refusing to start.
    assert resolve_hosts_path(settings) == tmp_path / "h.toml"


def test_a_stale_cache_is_not_overwritten_by_a_failed_fetch(tmp_path: Path):
    cache = tmp_path / "cache.toml"
    write_cache_atomically(cache, SAMPLE)
    settings = _Settings(
        url="http://127.0.0.1:1/hosts.toml", cache=cache, hosts_file=None, timeout=1.0
    )
    resolve_hosts_path(settings)
    assert cache.read_text() == SAMPLE


# --- known_hosts delivery ---------------------------------------------------
# Strict host key checking is on, so a host whose accepted key never reaches
# this engine cannot be connected to at all. These cover the delivery, and
# above all that a failed fetch leaves the existing file alone: replacing it
# with nothing would read as a key mismatch on every host at once.

KNOWN = (
    "# Generated by MetaMCP from accepted ssh_host_key_bindings.\n"
    "utpve3.utopian.it,utpve3 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample\n"
)


def test_known_hosts_is_not_fetched_without_a_url(tmp_path):
    target = tmp_path / "known_hosts"
    target.write_text("existing\n")
    assert refresh_known_hosts(_Settings(known_hosts=target)) is False
    assert target.read_text() == "existing\n"


def test_known_hosts_is_written_from_the_endpoint(server, tmp_path):
    target = tmp_path / "known_hosts"
    settings = _Settings(known_hosts_url=server(body=KNOWN), known_hosts=target)
    assert refresh_known_hosts(settings) is True
    assert target.read_text() == KNOWN
    # 0600: it names every host the engine can reach.
    assert oct(target.stat().st_mode)[-3:] == "600"


def test_known_hosts_sends_the_registry_token(server, tmp_path):
    target = tmp_path / "known_hosts"
    url = server(body=KNOWN, require_token="s3cret")
    assert (
        refresh_known_hosts(
            _Settings(known_hosts_url=url, known_hosts=target, token="s3cret")
        )
        is True
    )
    assert target.read_text() == KNOWN


def test_a_failed_fetch_leaves_the_existing_known_hosts_intact(server, tmp_path):
    target = tmp_path / "known_hosts"
    target.write_text(KNOWN)
    settings = _Settings(
        known_hosts_url=server(status=503, body="nope"), known_hosts=target
    )
    assert refresh_known_hosts(settings) is False
    # The point: a control-plane outage must not invalidate every host key.
    assert target.read_text() == KNOWN


def test_a_failed_fetch_does_not_create_an_empty_known_hosts(server, tmp_path):
    target = tmp_path / "known_hosts"
    settings = _Settings(
        known_hosts_url=server(status=500, body="nope"), known_hosts=target
    )
    assert refresh_known_hosts(settings) is False
    assert not target.exists()
