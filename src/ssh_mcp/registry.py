"""Fetch the host registry from MetaMCP instead of reading a local file.

See DESIGN.md §5.7 for the file-based path this sits in front of.

Why this exists: the registry is edited in MetaMCP's admin UI, so the engine
should ask for it rather than having an operator copy a file into the container
and remember to reload. ``hosts.toml`` stays the format on the wire — nothing
about the parser or ``HostPolicy`` changes, which is what keeps this additive.

Three properties it has to have, in priority order:

1. **The engine must never lose its registry because the control plane
   restarted.** Every successful fetch is written to a last-known-good cache,
   and a failed fetch falls back to it. A control-plane outage must not become
   an SSH outage.
2. **A fetch must not be able to half-write the cache.** The write goes to a
   temp file in the same directory and is then renamed, which is atomic on
   POSIX, so a crash mid-write leaves the previous good copy intact.
3. **No new dependency.** ``urllib.request`` is in the stdlib and this is one
   authenticated GET; pulling in httpx for it would be silly.
"""

from __future__ import annotations

import logging
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import Settings

logger = logging.getLogger(__name__)

# A registry is tens of kilobytes. A cap means a misconfigured URL pointing at
# something enormous fails fast instead of filling memory.
MAX_REGISTRY_BYTES = 4 * 1024 * 1024


class RegistryFetchError(RuntimeError):
    """Raised when the registry could not be fetched or looks wrong."""


def fetch_registry_text(url: str, token: str | None, timeout: float) -> str:
    """GET the registry TOML. Raises RegistryFetchError on any failure.

    Deliberately strict about an empty body: an empty registry would parse
    cleanly as "no hosts", silently taking the whole fleet out of reach. A
    control plane that genuinely has no hosts is indistinguishable from one
    that is broken, so this refuses both and the caller keeps its cache.
    """
    # Only http(s). urllib will happily open file: and ftp:, so a typo'd or
    # tampered SSH_REGISTRY_URL could otherwise make the engine read its host
    # registry out of a local file it was never meant to trust.
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise RegistryFetchError(f"{url!r} must be http or https, not {scheme or 'relative'}")

    try:
        # S310 is suppressed because the scheme is checked above; ruff
        # cannot see that guard from here.
        request = urllib.request.Request(url, method="GET")  # noqa: S310
    except ValueError as exc:
        # A malformed URL raises ValueError from Request(), not URLError from
        # urlopen(). Caught here so resolve_hosts_path()'s "never raises"
        # contract holds for a typo'd SSH_REGISTRY_URL — otherwise the engine
        # refuses to start over a config mistake it could degrade past.
        raise RegistryFetchError(f"{url!r} is not a usable URL: {exc}") from exc
    request.add_header("Accept", "text/plain")
    if token:
        request.add_header("Authorization", f"Bearer {token}")

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            status = getattr(response, "status", None) or response.getcode()
            if status != 200:
                raise RegistryFetchError(f"{url} returned HTTP {status}")
            raw = response.read(MAX_REGISTRY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise RegistryFetchError(f"{url} returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RegistryFetchError(f"{url} unreachable: {exc.reason}") from exc
    except OSError as exc:
        raise RegistryFetchError(f"{url} failed: {exc}") from exc

    if len(raw) > MAX_REGISTRY_BYTES:
        raise RegistryFetchError(f"{url} returned more than {MAX_REGISTRY_BYTES} bytes")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RegistryFetchError(f"{url} returned non-UTF-8 content") from exc

    if not text.strip():
        raise RegistryFetchError(f"{url} returned an empty registry")

    return text


def write_cache_atomically(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` via a temp file + rename.

    The temp file is created in the same directory so the rename stays on one
    filesystem, which is what makes it atomic.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        # 0600: the registry names every host and user the engine can reach.
        tmp.chmod(0o600)
        tmp.replace(path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def resolve_hosts_path(settings: Settings) -> Path | None:
    """The path ``load_hosts`` should read, fetching from MetaMCP if configured.

    Returns, in order of preference:

    * the freshly-written cache, when the fetch succeeded;
    * the existing cache, when the fetch failed but a previous one is on disk;
    * ``SSH_HOSTS_FILE``, when no registry URL is configured at all, or when
      the fetch failed and there is no cache to fall back on.

    Never raises: a registry problem degrades to the file-based path rather
    than refusing to start. Starting with a stale registry and a loud warning
    beats not starting at all.
    """
    url = getattr(settings, "SSH_REGISTRY_URL", None)
    if not url:
        return settings.SSH_HOSTS_FILE

    cache = getattr(settings, "SSH_REGISTRY_CACHE", None) or Path(
        "/tmp/ssh-mcp-registry.toml"  # noqa: S108
    )
    cache = Path(cache).expanduser()
    token = getattr(settings, "SSH_REGISTRY_TOKEN", None)
    timeout = float(getattr(settings, "SSH_REGISTRY_TIMEOUT", 10.0))

    try:
        text = fetch_registry_text(str(url), token, timeout)
    except RegistryFetchError as exc:
        if cache.exists():
            logger.warning(
                "registry fetch failed (%s); using last-known-good cache at %s",
                exc,
                cache,
            )
            return cache
        logger.error(
            "registry fetch failed (%s) and no cache exists; falling back to %s",
            exc,
            settings.SSH_HOSTS_FILE,
        )
        return settings.SSH_HOSTS_FILE

    try:
        write_cache_atomically(cache, text)
    except OSError as exc:
        # The fetch worked, so the content is good; only the cache write did
        # not. Returning the stale cache would be worse than using what we
        # just fetched, so write it somewhere disposable and use that.
        logger.warning("could not write registry cache %s (%s)", cache, exc)
        fallback = Path(tempfile.gettempdir()) / "ssh-mcp-registry.toml"
        try:
            write_cache_atomically(fallback, text)
            return fallback
        except OSError:
            logger.error("could not write a registry cache at all; using %s", settings.SSH_HOSTS_FILE)
            return settings.SSH_HOSTS_FILE

    logger.info("registry fetched from %s (%d bytes) -> %s", url, len(text), cache)
    return cache


def refresh_known_hosts(settings: Settings) -> bool:
    """Fetch known_hosts from MetaMCP into ``SSH_KNOWN_HOSTS``.

    Returns True when the file was refreshed, False when there was nothing to
    do or the fetch failed.

    Why this exists: strict host key verification is on, so a host added in
    MetaMCP's UI could not be connected to at all until its accepted host key
    reached this engine. The bindings were recorded in MetaMCP and delivered
    nowhere.

    Nothing else has to change for this to take effect: ``KnownHosts`` reloads
    the file when its mtime moves, so writing it here is enough.

    Failure is non-fatal and leaves the existing file in place — exactly like
    the registry, a control-plane outage must not become an SSH outage. The
    write is atomic, so a crash mid-fetch cannot leave a truncated
    known_hosts, which would read as a host key mismatch.
    """
    url = getattr(settings, "SSH_KNOWN_HOSTS_URL", None)
    if not url:
        return False

    target = Path(settings.SSH_KNOWN_HOSTS).expanduser()
    token = getattr(settings, "SSH_REGISTRY_TOKEN", None)
    timeout = float(getattr(settings, "SSH_REGISTRY_TIMEOUT", 10.0))

    try:
        text = fetch_registry_text(str(url), token, timeout)
    except RegistryFetchError as exc:
        logger.warning(
            "known_hosts fetch failed (%s); keeping %s as it is", exc, target
        )
        return False

    try:
        write_cache_atomically(target, text)
    except OSError as exc:
        # 0600 and in place, or not at all. A partially written known_hosts is
        # worse than a stale one.
        logger.warning("could not write known_hosts %s (%s)", target, exc)
        return False

    logger.info("known_hosts fetched from %s (%d bytes) -> %s", url, len(text), target)
    return True
