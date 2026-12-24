"""B-1138: which ``sandbox.docker.network`` values give a sandbox host-network reach.

A layer-1 leaf: stdlib only, no verdict, no regex (C-135). It ports the *predicate*
OpenClaw's sandbox network policy applies (``network-mode.ts``; the Podman shapes arrived
with vendor PR 217319, merged 2026-12-11, 2026.12.11 onward) and nothing else. Grounded on
the 12.16 triage (W1, W9), not on the installed dist: the dist this tree was written
against carries only the older host / ``container:`` half.

* The vendor compares the network after a JavaScript ``trim()`` and ``toLowerCase()`` --
  ``HOST`` and `` host `` are ``host``.
* Only the driver name is case-insensitive; options are matched as written.
* ``host`` and ``container:<id>`` are dangerous on every backend.
* Only for backend ``podman`` (built-in id, any case, after trim): ``slirp4netns:`` with
  ``allow_host_loopback=true`` (the LAST such option wins), and ``pasta:`` with ``--map-gw``
  (a later ``--no-map-gw`` cancels it), ``--map-host-loopback`` not ``none``, ``-T`` /
  ``--tcp-ns`` not ``none``. Options are comma-separated; a long option may be written as
  any unambiguous prefix (``pasta:--m`` is ambiguous, so it matches nothing).

The vendor predicate is total over strings, so there is no UNKNOWN path; a non-string
network or backend is schema-invalid (the vendor throws) and gets no verdict here.
"""
from __future__ import annotations

# ECMAScript String.prototype.trim() whitespace; identical to checks/_shared._JS_WHITESPACE
# (a test pins the equality). Python's str.strip() is a different set.
_JS_WHITESPACE = (
    "\t\n\x0b\x0c\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)

# Long pasta options this port reads, with the shortest prefix that is unambiguous among
# pasta's own long options (--map-g is shared with --map-guest-addr, --tcp-p with
# --tcp-ports, ...). The minimum for --no-map-gw is deliberately the conservative one.
_MAP_GW = ("--map-gw", "--map-gw")
_NO_MAP_GW = ("--no-map-gw", "--no-map")
_MAP_HOST_LOOPBACK = ("--map-host-loopback", "--map-h")
_TCP_NS = ("--tcp-ns", "--tcp-n")


def js_trim(value: str) -> str:
    return value.strip(_JS_WHITESPACE)


def normalize_network(network) -> str:
    """The vendor's ``normalizeNetworkMode``: trim + lowercase, ``""`` when empty or not a
    string (a non-string has no vendor verdict)."""
    if not isinstance(network, str):
        return ""
    return js_trim(network).lower()


_BUILTIN_BACKENDS = frozenset({"docker", "podman", "ssh"})


def backend_id(value: str) -> str:
    """The vendor's ``resolveSandboxBackendId`` (OpenClaw 12.17+): a built-in backend id
    is matched case-insensitively; a plugin backend id keeps its case. ``value`` is
    already trimmed."""
    low = value.lower()
    return low if low in _BUILTIN_BACKENDS else value


def resolve_backend(agent_sandbox, fallback: str) -> str:
    """``agentSandbox?.backend?.trim() || defaults?.backend?.trim() || "docker"``: a blank
    string falls through (JS ``||``); a non-string is ignored."""
    v = agent_sandbox.get("backend") if isinstance(agent_sandbox, dict) else None
    if isinstance(v, str):
        v = js_trim(v)
        if v:
            return backend_id(v)
    return fallback


def _long_matches(token: str, spec) -> bool:
    name, minimum = spec
    head = token.split("=", 1)[0]
    return len(head) >= len(minimum) and name.startswith(head) and head.startswith(minimum)


def _long_value(token: str, rest: list, index: int):
    """The value of a value-taking long option: ``--opt=value`` or the next element.
    Returns (value or None, elements consumed after this one)."""
    if "=" in token:
        return token.split("=", 1)[1], 0
    if index + 1 < len(rest):
        return rest[index + 1], 1
    return None, 0


def _pasta_host_access(options: str) -> bool:
    parts = [p.strip() for p in options.split(",")]
    map_gw = False
    i = 0
    while i < len(parts):
        tok = parts[i]
        if _long_matches(tok, _NO_MAP_GW) and "=" not in tok:
            map_gw = False
        elif _long_matches(tok, _MAP_GW) and "=" not in tok:
            map_gw = True
        elif _long_matches(tok, _MAP_HOST_LOOPBACK) or _long_matches(tok, _TCP_NS):
            value, used = _long_value(tok, parts, i)
            i += used
            # A missing value is a malformed option: fail closed, as if not "none".
            if value is None or value.strip() != "none":
                return True
        elif tok.startswith("-T") and not tok.startswith("--"):
            if len(tok) > 2:
                value, used = tok[2:], 0
            elif i + 1 < len(parts):
                value, used = parts[i + 1], 1
            else:
                value, used = None, 0
            i += used
            if value is None or value.strip() != "none":
                return True
        i += 1
    return map_gw


def _slirp_host_access(options: str) -> bool:
    allowed = False
    for opt in options.split(","):
        key, sep, val = opt.strip().partition("=")
        if sep and key.strip() == "allow_host_loopback":
            allowed = val.strip().lower() == "true"
    return allowed


def host_access_reason(network, backend: str):
    """Why this network gives host reach, or None. ``network`` is the raw config value,
    ``backend`` the resolved backend name. Reasons: ``host``, ``container``, ``podman``."""
    net = normalize_network(network)
    if not net:
        return None
    if net == "host":
        return "host"
    if net.startswith("container:"):
        return "container"
    if isinstance(backend, str) and backend_id(js_trim(backend)) == "podman":
        # Only the driver NAME is case-insensitive: pasta's options are case-sensitive
        # (-T is --tcp-ns, -t is --tcp-ports, a different thing), so the options are read
        # from the trimmed original, not the lowercased copy.
        driver, sep, options = js_trim(network).partition(":")
        driver = driver.strip().lower()
        if sep:
            if driver == "slirp4netns" and _slirp_host_access(options):
                return "podman"
            if driver == "pasta" and _pasta_host_access(options):
                return "podman"
    return None
