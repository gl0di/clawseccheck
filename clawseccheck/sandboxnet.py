"""B-1138: which ``sandbox.docker.network`` values give a sandbox host-network reach.

A layer-1 leaf: stdlib only, no verdict, no regex (C-135). It ports the *predicate*
OpenClaw's sandbox network policy applies (``src/agents/sandbox/network-mode.ts``; the
Podman shapes arrived with vendor PR 217319, merged 2026-12-11) and nothing else. The port
follows the 2026.12.20 dist statement by statement and was compared with that function on
21,883 ``pasta``/``slirp4netns`` strings with no difference.

* The vendor compares the network after a JavaScript ``trim()`` and ``toLowerCase()`` --
  ``HOST`` and `` host `` are ``host``.
* Only the driver name is case-insensitive; options are matched as written, not trimmed.
* ``host`` and ``container:<id>`` are reported on every backend.
* Only for backend ``podman`` (built-in id, any case, after trim): ``slirp4netns:`` whose
  LAST ``allow_host_loopback=`` option is exactly ``=true``, and ``pasta:`` options that
  give host reach under the vendor's parser (long options by unique prefix, short option
  clusters, ``--``, and its fail-closed handling of unknown or value-less options).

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

# pasta's long options as the vendor lists them; order matters only for readability, a
# prefix has to match exactly one of them. The first group takes a value.
_PASTA_ARGUMENT_OPTIONS = frozenset(
    "log-file socket fd ns-ifname pcap pid mtu address netmask mac-addr gateway interface "
    "outbound dns search hostname dhcp-boot tcp-ports udp-ports tcp-ns udp-ns userns netns "
    "ns-mac-addr dns-forward runas log-size outbound-if4 outbound-if6 map-host-loopback "
    "map-guest-addr dns-host socket-path fqdn repair-path stats conf-path".split()
)
_PASTA_OPTIONS = tuple(sorted(_PASTA_ARGUMENT_OPTIONS)) + tuple(
    "debug quiet foreground stderr help no-tcp no-udp no-icmp no-dhcp no-dhcpv6 no-ndp no-ra "
    "no-splice splice-only freebind no-map-gw ipv4-only ipv6-only one-off dhcp-dns "
    "no-dhcp-dns dhcp-search no-dhcp-search no-netns-quit trace version config-net "
    "no-copy-routes no-copy-addrs netns-only host-lo-to-ns-lo vhost-user print-capabilities "
    "migrate-exit migrate-no-linger chroot-fallback".split()
)
_PASTA_SHORT_WITH_VALUE = "lscFIpPmanMgioDSHtuTU"
_PASTA_SHORT_FLAGS = "dqfeh461"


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


def _pasta_host_access(options: str) -> bool:
    """The vendor's ``hasPastaHostAccess`` over the comma-separated options."""
    parts = options.split(",")
    map_gw = "--map-gw" in parts
    args = [p for p in parts if p != "--map-gw"]
    n = len(args)
    no_map_gw = loopback = tcp_open = tcp_closed = dangling = unsure = False
    has_tcp_ns = "-T" in args or "--tcp-ns" in args
    i = 0

    def take():
        nonlocal i
        i += 1
        return args[i] if i < n else None

    while i < n:
        tok = args[i]
        if tok == "--" and not unsure:
            break
        name = value = None
        if tok.startswith("--") and tok != "--":
            head, sep, tail = tok[2:].partition("=")
            found = [head] if head in _PASTA_OPTIONS else [
                o for o in _PASTA_OPTIONS if o.startswith(head)]
            if len(found) != 1:
                unsure = True
                i += 1
                continue
            name = found[0]
            if name in _PASTA_ARGUMENT_OPTIONS:
                if sep:
                    value = tail
                elif not unsure or name in ("map-host-loopback", "tcp-ns"):
                    value = take()
                if not sep and value is None and i >= n - 1:
                    dangling = True
        elif tok.startswith("-") and tok != "-":
            for k in range(1, len(tok)):
                char = tok[k]
                if char in _PASTA_SHORT_WITH_VALUE:
                    name = "tcp-ns" if char == "T" else None
                    value = tok[k + 1:]
                    if not value:
                        value = take() if (not unsure or name == "tcp-ns") else None
                    if value is None and i >= n - 1:
                        dangling = True
                    break
                if char not in _PASTA_SHORT_FLAGS:
                    unsure = True
        elif not unsure:
            break
        if name == "no-map-gw" and not unsure:
            no_map_gw = True
        elif name == "map-host-loopback":
            if value != "none":
                loopback = True
            elif not unsure:
                loopback = False
                no_map_gw = True
        elif name == "tcp-ns":
            tcp_open = tcp_open or value != "none"
            tcp_closed = tcp_closed or (value == "none" and not unsure)
        i += 1
    return bool(
        (map_gw and not no_map_gw)
        or loopback
        or tcp_open
        or (has_tcp_ns and not tcp_closed)
        or (dangling and (not no_map_gw or not tcp_closed))
    )


def _slirp_host_access(options: str) -> bool:
    last = None
    for opt in options.split(","):
        if opt.startswith("allow_host_loopback="):
            last = opt
    return last == "allow_host_loopback=true"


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
        driver = driver.lower()
        if sep:
            if driver == "slirp4netns" and _slirp_host_access(options):
                return "podman"
            if driver == "pasta" and _pasta_host_access(options):
                return "podman"
    return None
