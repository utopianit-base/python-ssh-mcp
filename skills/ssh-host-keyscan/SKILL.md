---
description: Discover the host keys a target presents, without trusting them
---

# `ssh_host_keyscan`

**Tier:** read | **Group:** `host` | **Tags:** `{safe, read, group:host}`

**Gate:** none (read tier)

Opens the SSH transport handshake against a raw hostname and port, reports the
host key the target presents, and closes. No credentials are used: the host key
is offered before authentication, so a scan needs no key and no password.

Takes a **hostname, not an alias**, on purpose. This is the operation you run
*before* a host is usable: strict host key checking makes an unknown host refuse
every other tool, so a host that has never been scanned cannot be reached at
all. Without this the operator had to run `ssh-keyscan` by hand on the engine's
own filesystem.

**Nothing is trusted as a result of a scan.** The keys are reported so a human
can compare them out of band and accept them in MetaMCP, which records who
accepted which fingerprint and serves them back as `known_hosts`. Accepting a
key here would turn a deliberate trust decision into a side effect of a read.

## Inputs

| field | type | notes |
|---|---|---|
| `hostname` | str | DNS name or IP. Not an alias -- the host need not exist in the registry |
| `port` | int | Default 22 |
| `timeout` | float | Seconds, default 10 |

## Returns

`HostKeyScanResult`:

| field | type | notes |
|---|---|---|
| `hostname` | str | Echoed back |
| `port` | int | Echoed back |
| `reachable` | bool | Whether the handshake got far enough to see a key |
| `keys` | list | `key_type`, `public_key` (known_hosts form), `fingerprint` (SHA256:...) |
| `already_known` | bool | True when the presented key already matches `known_hosts` |
| `error` | str/None | Why the scan failed, when it did |

Only the key for the algorithm actually negotiated is reported, not every key
the host holds. That is the honest answer to "what would I be trusting if I
connected right now".

## When to call it

- Adding a host: scan, show the fingerprint, have someone accept it.
- A host was rebuilt and now fails verification: scan to see the new key, and
  confirm out of band that the rebuild is the explanation before accepting it.

## When not to

- To test a host that is already enrolled. Use `ssh_host_ping`, which exercises
  the real verified path.
- To make a host work by trusting whatever answers. A key mismatch on a host
  that was not rebuilt is the alarm this tool exists to let you look at, not a
  step to click through.
