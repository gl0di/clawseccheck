"""Shared leaf for the checks/ package (I-022 R2).

Helpers, regexes and constants reused across two or more topic modules (or by
sibling modules via the clawseccheck.checks aggregator). Depends only on the
layer-1 modules (catalog/collector/...) and stdlib - never on a topic module.
Moved verbatim from the former single-file checks.py; no logic changes.
"""
from __future__ import annotations

import errno
import hashlib
import ipaddress
import os
import re
from collections.abc import Hashable
from pathlib import Path
from urllib.parse import unquote_plus, urlparse, urlsplit
from .. import pathprobe
from ..catalog import (
    BY_ID,
    UNKNOWN,
    Finding,
)
from ..collector import (
    Context,
    agent_roster,
    dig,
    limit_hits_for,
    persistent_env_evidence,
)
# _escape_embedded_header_lines lives in collector.py (the sole legitimate emitter of
# the "# file: <name>" header convention) - reused here so MCP tool descriptions get
# the identical defense (B-305/C-135 round 2, Finding 2 - see _mcp_tool_texts below).
from ..collector import _escape_embedded_header_lines  # noqa: F401
# Pure re-exports (B-265): these three moved DOWN into collector.py so Layer-1 skill
# discovery can share one self-identity oracle with vet_skill. They stay importable from
# here - `checks/_vet.py` and the aggregator both do `from ._shared import _is_own_source`
# (§3.1-a: no name that is importable today may stop being importable).
from ..collector import (  # noqa: F401
    _OWN_ENGINE_MARKERS,
    _OWN_SKILL_NAMES,
    _is_own_source,
    _own_source_symlinks,
)
from ..iocdb import ip_record_pattern as _iocdb_ip_record_pattern
from ..iocdb import known_bad_host_records as _iocdb_known_bad_host_records
from ..safeio import walk_dir_safely
from .. import toolpolicy as _toolpolicy
from .. import toolgrant as _toolgrant
from .. import attest as _attest
from .. import openclawdist as _openclawdist
from .. import retiredformats as _retiredformats


def _is_posix() -> bool:
    return os.name == "posix"


# Errnos meaning "the path is simply gone", not "permission denied" -- a build/pytest/npm
# temp dir being cleaned, a git checkout, a concurrent (re)install. `os.walk`'s default
# `onerror=None` already treats these the same as every other scandir failure (silent
# skip, no verdict impact); a caller that wants to fail closed on a real permission gap
# WITHOUT counting a merely-vanished path against the scan filters `exc.errno` against
# this set before recording anything. First introduced for B-899 (checks/_content.py's
# B87 symlink-escape sweep, `_enumerate_symlinks`/`_symlink_scan_roots`); reused verbatim
# by B-902 (checks/_mcp.py's `vet_plugin` tree sweep) rather than re-derived, per this
# package's "helper reused by 2+ topics belongs in the shared leaf" rule (CLAUDE.md 3.1).
WALK_VANISHED_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR})


def note_walk_gap(gaps: dict, gate, exc: OSError) -> None:
    """Record one filesystem-walk coverage gap, keyed on *gate* -- the directory whose
    permission stopped the walk (for an `os.walk` `onerror` callback, the directory it
    could not list; for a per-entry `is_symlink()`/`lstat()` failure, that entry's
    PARENT -- the one missing the search bit). First reason wins: a directory missing
    `x` fails identically for every entry it hides, so one recorded reason speaks for
    all of them instead of repeating the same fact once per file.

    Callers are expected to have already screened *exc* against
    `WALK_VANISHED_ERRNOS` (a vanished path is not a gap at all -- see that constant's
    docstring) before calling this; this function itself records unconditionally
    whatever it is handed, so it stays a plain recorder with no policy of its own.

    `gaps` maps ``str(gate) -> (gate, reason, errno)``. What a caller DOES with a
    non-empty `gaps` is its own Finding's contract to define -- B-899 splits each gap
    into graded (`engine_degraded`) vs. merely disclosed via its own uid/ownership
    rule; B-902 folds every recorded gap into a single `coverage_gap_finding()`, the
    same way it already does for its `truncated`/`budget_hit` partial-scan causes.
    """
    key = str(gate)
    if key not in gaps:
        gaps[key] = (Path(gate), exc.strerror or str(exc), exc.errno)


def _username_safe_path(path) -> str:
    """Render an absolute filesystem path with the OS account home collapsed to ``~``,
    so a Finding's ``detail``/``fix`` prose never carries the operator's username (B-757).

    The plain-prose sibling of ``invocation._display_path``, which does the identical
    substitution but additionally shell-quotes the remainder - right for a command line,
    wrong here: a quoted path mid-sentence reads as literal quote characters in a "Why:"
    line. Not reused directly for that reason, and not imported from ``invocation.py``
    into a check module regardless - invocation.py is a leaf `command_prefix()`/CLI-facing
    module, and duplicating this narrow piece keeps the check layer independent of it.

    Unlike ``report._credential_surface_rel`` (the other existing precedent for this
    problem), this does NOT fall back to the bare basename for a path outside the home:
    C5/B136 name install-tree and workspace paths that are fine to show in full once the
    username-bearing prefix is gone, whereas the credential-surface map's stricter
    fallback protects a narrower, different threat model (an out-of-home credential path
    leaking through that specific channel).

    Falls back to the resolved path unchanged if ``Path.home()`` cannot be determined
    (no HOME set, e.g. a stripped-down cron environment) - never raises.

    Only calls ``.resolve()`` - which walks the filesystem, ``lstat``-ing each
    ancestor to follow symlinks - when *path* actually exists. Some callers (B136)
    pass a path parsed out of a THIRD PARTY config file, describing a location that
    need not exist on the machine running this audit at all (every fixture/test path
    is a synthetic example, never present on disk). Resolving a nonexistent path is
    still well-defined on POSIX in principle (``strict=False`` just appends whatever
    doesn't exist, unchanged) - but on macOS, an absolute path's first component can
    be ``/home``, which is a live *autofs* trigger (``/etc/auto_master`` -> the
    ``auto_home`` map), not an inert missing directory the way it is on Linux.
    Touching it via ``lstat`` - which is exactly what the ``.resolve()`` walk does -
    invokes ``automountd``, so the very same input path can render differently (or,
    in the worst case, block) depending on what that triggers, breaking the
    cross-platform finding-fingerprint manifest (C-433-style). Skipping the real
    filesystem walk for anything not already known to exist sidesteps that
    trigger entirely while leaving the genuine local-path case - the one this
    helper exists for - untouched.
    """
    try:
        p = Path(path)
        p = p.resolve() if pathprobe.exists(p) else Path(os.path.normpath(str(p)))
    except OSError:
        p = Path(path)
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        return str(p)
    try:
        rest = p.relative_to(home)
    except ValueError:
        return str(p)
    return "~" if str(rest) == "." else f"~/{rest}"


def _detail_path(value, home) -> str:
    """Render *value* for a ``Finding.detail``: relative to the audited home when it lies
    inside it, with a single ``..`` segment when it lies under the home's parent (the
    ``~`` slot of a real OpenClaw home, where ``.config/...`` lives). Anything else is
    returned unchanged. A composite string that merely *starts* with such a path is
    rewritten the same way, so a source label like ``<unit> (Environment=)`` still works.

    ``baseline.fingerprint()`` hashes ``Finding.detail``, and a user's
    ``.clawseccheckignore`` keys a per-finding suppression on that hash - so an absolute
    scan-root path baked into a detail silently orphans that suppression the moment the
    workspace or the scanned skill moves, and it leaks the reporter's directory layout
    into any report they share. The audited root is printed once in the report header
    instead. A path the CONFIG itself declares in absolute form is deliberately left
    verbatim: that string is a function of the audited subject, so it belongs in the
    finding's identity (and in the text, since it is what the owner has to go fix).

    C-456 FU (B-819): consolidated here from three byte-identical copies
    that had drifted apart independently in checks/_host.py, checks/_config.py and
    checks/_lifecycle.py, per this project's own §3.1 rule (a helper reused by 2+ topics
    belongs in checks/_shared.py). Unlike ``_username_safe_path`` above, this takes an
    explicit *home* rather than reading ``Path.home()`` -- the right choice for a value
    that is a function of ``ctx.home`` specifically (an install/attestation path inside
    the audited tree), not of the operator's real OS account home. A symlink TARGET that
    can point anywhere on the host (B87) needs ``_username_safe_path`` instead; see its
    call site in checks/_content.py for why.
    """
    text = str(value)
    for base, prefix in ((str(home), ""), (str(Path(home).parent), ".." + os.sep)):
        if base and base != os.sep and text.startswith(base + os.sep):
            return prefix + text[len(base) + 1:]
    return text


def _perms_loose(ctx: Context) -> bool:
    """True only on POSIX when the config file is group/world-readable.

    Windows uses NTFS ACLs, not POSIX mode bits, so st_mode is not meaningful
    there - we never raise a false 'world-readable' finding on Windows.
    """
    if not _is_posix() or ctx.config_mode is None:
        return False
    return (ctx.config_mode & 0o077) != 0


def _group_has_other_members(gid: int, owner_uid: int) -> "bool | None":
    """Does *gid* currently have any member other than the uid that owns the file?

    Read-only, stdlib-only (``grp``/``pwd``), never shells out, never touches the
    network. A file's owning group can gain a member two ways: an explicit
    ``gr_mem`` entry in ``/etc/group``, or another user whose PRIMARY group
    (``pw_gid`` in ``/etc/passwd``) is *gid* - both are checked.

    Returns:
        True  - at least one other user is a member (explicit or primary-group).
        False - the group has no members besides the file's owner (a "singleton"
                group) - group-write is not actually exploitable by anyone else.
        None  - membership could not be determined (non-POSIX, ``grp``/``pwd``
                unavailable, or the gid/uid is unresolvable). Callers must treat
                this as "unknown" and NOT downgrade a finding on this basis.
    """
    if not _is_posix():
        return None
    try:
        import grp
        import pwd
    except ImportError:
        return None
    try:
        group = grp.getgrgid(gid)
    except (KeyError, OverflowError, ValueError):
        return None
    owner_name = None
    try:
        owner_name = pwd.getpwuid(owner_uid).pw_name
    except (KeyError, OverflowError, ValueError):
        pass
    for member in group.gr_mem:
        if member != owner_name:
            return True
    try:
        for entry in pwd.getpwall():
            if entry.pw_gid == gid and entry.pw_uid != owner_uid:
                return True
    except OSError:
        return None
    return False


def _dir_replaceable_by_others(path: Path) -> "str | None":
    """Can another local account replace what lives in *path*? Returns the reason, or None.

    Mirrors C5's ``_writable_kind`` (``checks/_capability.py``) so the two agree on what
    "someone else could swap this code" means:

    * a STICKY directory (``/tmp``, mode 1777) is never flagged - the sticky bit blocks
      cross-owner rename/delete, so it is not a replace vector. This is why "the target is
      under /tmp" is NOT on its own a finding: a 0700 directory inside /tmp is as private
      as one in the user's home, and treating the location as the signal would key a
      verdict on a path string rather than on an actual privilege;
    * group-write is only reported when the owning group has, or may have, a member other
      than the owner (``_group_has_other_members``) - a user-private group is not an
      exposure, and B-127 already paid for that lesson;
    * non-POSIX hosts return None. NTFS ACLs are not POSIX mode bits, and inventing a
      verdict from ``st_mode`` on Windows would be fabrication.

    Read-only: one ``stat()``, no reads, no writes.
    """
    if not _is_posix():
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    mode = st.st_mode
    if mode & 0o1000:
        return None
    world = bool(mode & 0o002)
    group = bool(mode & 0o020)
    if world and group:
        return "group- and world-writable"
    if world:
        return "world-writable"
    if group:
        if _group_has_other_members(st.st_gid, st.st_uid) is False:
            return None
        return "group-writable"
    return None


def _file_readable_by_others(path: Path) -> "str | None":
    """Can another local account READ *path*? Returns the reason, or None.

    The read-side sibling of ``_dir_replaceable_by_others``, same rules: POSIX only, and
    group-read is only reported when the owning group has (or may have) a member other
    than the owner, so a user-private group - the default on most Linux distributions -
    is not reported as an exposure. Used where a file may hold a secret; a 0644/0664 mode
    on a user-private-group box is the distro default and not, on its own, a leak.
    """
    if not _is_posix():
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    mode = st.st_mode
    world = bool(mode & 0o004)
    group = bool(mode & 0o040)
    if world and group:
        return "group- and world-readable"
    if world:
        return "world-readable"
    if group:
        if _group_has_other_members(st.st_gid, st.st_uid) is False:
            return None
        return "group-readable"
    return None


def _loopback_ip(host) -> bool:
    """True when ``host`` is an IP LITERAL that resolves to loopback, else False.

    Mirrors the vendor's ``isLoopbackIpAddress`` (ip-BvvIlSgO.js:1104-1108) exactly:
    parse the literal, fold an IPv4-mapped IPv6 address down to its IPv4 form
    (``normalizeIpv4MappedAddress``, ip-BvvIlSgO.js:1048-1052), then ask whether the
    result is in the loopback range. So the whole of ``127.0.0.0/8`` counts, not just
    ``127.0.0.1`` - which matters on real hosts, not just in theory: Debian/Ubuntu map
    the machine's own hostname to ``127.0.1.1`` in ``/etc/hosts`` and systemd-resolved
    listens on ``127.0.0.53``.

    PYTHON 3.9 vs 3.12 - why the unmapping is written out instead of leaning on
    ``.is_loopback`` alone. ``IPv6Address.is_loopback`` DISAGREES across the versions
    this project supports, verified on both interpreters:

        ipaddress.ip_address("::ffff:127.0.0.1").is_loopback
            3.9.25  -> True    (the 3.9 property delegates: `ipv4_mapped = self.ipv4_mapped;
                                if ipv4_mapped is not None: return ipv4_mapped.is_loopback`)
            3.12.3  -> False   (the 3.12 property is just `return self._ip == 1`)

    Folding through ``.ipv4_mapped`` FIRST - which exists and behaves identically on
    both - makes the verdict byte-identical on 3.9 and 3.12. Relying on the bare
    property would have made an IPv4-mapped loopback bind read as local on the CI floor
    and as remote on a modern interpreter: the same config, two answers.

    Non-literals (``localhost``, a profile-enum name, "") return False here; they are
    handled by the literal members of :data:`LOOPBACK`. Non-canonical forms
    (``127.1``, ``127.0.0.01``) raise in ``ipaddress`` on both interpreters checked
    (3.9.25 / 3.12.3) and so return False, which matches the vendor - its
    ``isLoopbackIpAddress`` also parses canonical literals only
    (``parseCanonicalIpAddress``) - and errs toward "not proven local".

    One bounded caveat, stated rather than silently assumed: ``ipaddress`` only began
    REJECTING leading-zero octets partway through the 3.9 series, so on a 3.9 older
    than the CI floor a literal like ``127.0.0.01`` would parse and read as loopback.
    That direction is a false NEGATIVE on an ambiguous literal nobody writes in a bind,
    not a false positive, and :func:`_canonical_ipv4` (which gates the ``custom``
    branch) hand-rolls the canonical check precisely to avoid depending on that.
    """
    if not isinstance(host, str) or not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return bool((mapped if mapped is not None else addr).is_loopback)


class _LoopbackHostSet(frozenset):
    """The literal local-host names PLUS any IP literal that is genuinely loopback.

    Why membership is overridden rather than the set being enumerated: ``LOOPBACK`` is
    read at eleven call sites across three modules (gateway bind in ``check_gateway``,
    ``check_tls``, ``check_gateway_rate_limit``, ``check_trustedproxy_loopback``,
    ``check_control_plane_mutation``, ``check_discovery_mdns_mode``,
    ``_gateway_remote_exposure_reason``/RISK-20; URL hosts in ``check_outbound_proxy``,
    ``check_provider_baseurl``, ``_mcp_url_is_local``), and every one of them asks the
    same question in the same words - ``host in LOOPBACK``. An exact-match set answered
    that question wrongly for all of ``127.0.0.0/8`` except ``127.0.0.1``, and the two
    URL call sites had each independently patched around it with a local
    ``host.startswith("127.")``, while the gateway call sites had not - so the same
    address got opposite verdicts depending on which check looked at it. Fixing the
    predicate at the single point every caller already funnels through removes that
    class of drift instead of asking eleven call sites, and every future one, to
    remember a helper.

    ``0.0.0.0`` / ``::`` are deliberately NOT members and are not reachable through
    :func:`_loopback_ip` either: for a gateway bind they mean "every interface", the
    opposite of local (see :data:`EXPOSED_BINDS`).
    """

    __slots__ = ()

    def __contains__(self, item) -> bool:
        return frozenset.__contains__(self, item) or _loopback_ip(item)


LOOPBACK = _LoopbackHostSet({"127.0.0.1", "localhost", "::1", "", "loopback", "local"})


EXPOSED_BINDS = {"0.0.0.0", "::", "all", "public", "*"}


def parse_bind_host(value) -> str:
    """Extract the host portion from a gateway.bind value, handling IPv6 correctly.

    Zone IDs (e.g. ``%eth0``) are stripped from IPv6 addresses so that the
    loopback/wildcard classification works regardless of whether the caller
    appended a scope suffix.

    Examples::
        "127.0.0.1:8080"   -> "127.0.0.1"
        "[::1]:8765"        -> "::1"
        "[::1%eth0]:8765"   -> "::1"
        "::1%eth0"          -> "::1"
        "::"                -> "::"
        "[::]"              -> "::"
        "0.0.0.0"           -> "0.0.0.0"
        ""                  -> ""
    """
    s = str(value or "").strip().lower()
    if not s:
        return ""
    # Bracketed IPv6 with optional port: [::1]:port or [::]
    # Zone ID may appear inside the brackets: [::1%eth0]:port
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            host = s[1:end]  # e.g. "::1" or "::" or "::1%eth0"
            # Strip zone ID from bracketed form.
            if "%" in host:
                host = host.split("%", 1)[0]
            return host
    # Bare wildcard / known special values without colons
    if s in {"::", "0.0.0.0", "*"}:
        return s
    # host:port (IPv4 or hostname) - exactly one colon
    if s.count(":") == 1:
        return s.split(":", 1)[0]
    # Bare IPv6 address with multiple colons (no brackets, no port).
    # May carry a zone ID suffix: ::1%eth0
    if ":" in s:
        host = s
        if "%" in host:
            host = host.split("%", 1)[0]
        return host
    return s


SECRET_KEY_RE = re.compile(r"(password|secret|token|api[_-]?key|apikey|bottoken)", re.I)


# C-358: the npm dependency-tree blind spot, declared rather than left silent. _mcp.py's
# plugin content scan already discloses its own (stronger, name-pruned) exclusion -
# "coverage: node_modules/ (third-party npm deps) excluded from the content scan"
# (checks/_mcp.py, _PLUGIN_SKIP_DIRS). Neither the installed-skill path (B13/vet_skill)
# nor B42 prune node_modules/ by name - a skill's dependency tree is walked as ordinary
# skill content, capped like everything else (collector.py's _MAX_FILES_PER_SKILL /
# _MAX_BYTES_PER_SKILL truncation already surfaces honestly as its own UNKNOWN when hit -
# that is NOT this gap). The real gap: the tree is never analysed AS a dependency tree -
# no lockfile reconciliation, no per-package lifecycle-hook review. These two notes are
# evidence-only (appended to Finding.evidence, never to detail) - they must never move a
# verdict, grade, or finding id.
NPM_DEPTREE_HOOK_COVERAGE_NOTE = (
    "coverage: install-lifecycle hooks in the installed dependency tree (node_modules/) "
    "are not examined"
)
NPM_DEPTREE_SKILL_COVERAGE_NOTE = (
    "coverage: a skill's dependency tree is scanned as ordinary files, not analysed as a "
    "dependency tree \u2014 no lockfile reconciliation, no per-package lifecycle-hook review"
)


SECRET_PATTERNS = [
    re.compile(r"sk-ant-[a-z0-9-]{8,}", re.I),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    # C-226: the value is captured in group(1) so callers that need to distinguish a
    # pure SecretRef indirection (e.g. "${NAME}") from a real plaintext secret can
    # inspect just the value - see _is_secret_reference below. Adding the group does
    # not change what this pattern matches (group(0)/start()/end() are unaffected),
    # so existing .sub()/.search() callers (logsafe.redact, logscan.py) are unaffected.
    re.compile(r"(?:password|secret|api[_-]?key|token)\s*[:=]\s*['\"]?([^\s'\"]{8,})", re.I),
    # ClawHub CLI API token. Appended LAST on purpose: the index-referencing comments in
    # tests/test_b01.py (SECRET_PATTERNS[0]/[2]/[4]) stay correct.
    #
    # Grounding (Golden Rule #4): the `clh_` prefix is documented by the installed ClawHub
    # CLI itself - `clawhub login --token clh_...` in its README (clawhub@0.22.0). The CLI
    # performs NO client-side length/charset validation of the token: `dist/cli/authToken.js`
    # only reads `cfg?.token` and `dist/schema/schemas.js` types it as a bare `"string?"`.
    # So the suffix matcher below is deliberately generous rather than a claimed format -
    # over-matching only costs an extra redaction, while under-matching would let a real
    # publish-capable token through our own output.
    #
    # Why this belongs in the shared detector list and not only in logsafe's redaction-only
    # extras: a ClawHub token grants publish rights over the user's own skills, so a copy of
    # one sitting in an OpenClaw config/bootstrap file is exactly the plaintext-secret state
    # B1 exists to flag - a detection gap, not just a redaction gap. No capturing group, so
    # `_pattern_hits_real_secret` treats it like the other concrete literal formats
    # (sk-ant-.../AKIA.../AIza...) and fires on any match; a `${VAR}` indirection cannot collide
    # with a `clh_`-prefixed literal.
    re.compile(r"clh_[A-Za-z0-9_-]{8,}"),
]


# C-226: OpenClaw 2026.7.1 added secret-by-reference config values
# (SecretInput = string | SecretRef{source, provider, id}) so a value need not be a
# plaintext secret at all - our detectors must not FAIL/WARN on the indirection
# itself. Grounded against the installed OpenClaw 2026.7.1 dist
# (dist/types.secrets-*.d.ts + types.secrets-OocW4TQ1.js):
#   ENV_SECRET_REF_ID_RE       = /^[A-Z][A-Z0-9_]{0,127}$/
#   ENV_SECRET_TEMPLATE_RE     = /^\$\{(ID)\}$/   -> "${NAME}"
#   ENV_SECRET_SHORTHAND_RE    = /^\$(ID)$/       -> "$NAME"
#   LEGACY_SECRETREF_ENV_MARKER_PREFIX          = "secretref-env:" (+ ID, case-sensitive)
#   LEGACY_DOUBLE_UNDERSCORE_ENV_MARKER_PREFIX  = "__env__:" (+ ID, case-sensitive)
# The structured `{source, provider, id}` SecretRef object form is a dict, never a
# string, so _secret_paths (below) already skips it - it only ever flags STRING
# values under a secret-shaped key. No handling needed here for that shape.
_SECRET_REF_ENV_ID = r"[A-Z][A-Z0-9_]{0,127}"

# C-646: the config env-substitution TEMPLATE forms, `${ID}` and `${ID:-}`.
#
# `${ID:-}` (an EMPTY fallback) is accepted by OpenClaw 2026.9.7+ only. Grounded against
# the installed 2026.9.7 dist, `redact-P3Hzn-ce.mjs` (src/config/env-substitution.ts):
# `DEFAULT_VALUE_OPERATOR = ":-"` (:56) and `parseEnvTokenBody` (:74-86), which splits
# the body at the first `:-`, requires the name to match `[A-Z_][A-Z0-9_]*`, and refuses a
# fallback containing `$` or `{`. A set variable resolves to its value; an unset or empty
# one resolves to the fallback - here the empty string. Either way the config text
# carries NO secret material, so `${ID:-}` is a pure env reference exactly like `${ID}`.
#
# It is deliberately ONLY the EMPTY fallback. `${ID:-anything}` is a reference PLUS an
# inline literal, and the literal is whatever the config text says - `${TOKEN:-hunter2}`
# is a plaintext credential with a decorative wrapper. That shape does not match here, so
# it keeps flowing through the ordinary secret-shape logic (C015 / `_secret_paths` /
# the named-credential test in `_credential_is_plaintext`) unchanged.
#
# Older builds (checked: 2026.7.1-2, 8.1, 9.1, 9.3-9.6 - `env-substitution-*` /
# `redact-*`) have NO default operator: the body `ID:-` fails `ENV_VAR_NAME_PATTERN`, the
# token is not recognised, and the string is passed through verbatim (`parseEnvTokenAt`
# tests the whole body `ID:-` against the name pattern). So on those builds `${ID:-}` is
# the literal text `${ID:-}` - a PUBLIC, guessable string - and a credential field holding
# it authenticates with that text.
#
# THE PREDICATES BELOW STAY BUILD-INDEPENDENT, because what they answer is "is a secret
# held in the file", and on every build the text `${ID:-}` holds none: C015, the generic
# secret scan and `_secret_paths` ask only that, and none of them reads the installed
# build. The build decision lives in `check_secrets` (B1) alone, at its two unconditional
# credential paths (`gateway.auth.password`, `hooks.token`), because there the question is
# the other one - does the credential IN EFFECT come from the environment? - and for a
# whole-value `${ID:-}` the answer depends on the build. `_env_default_operator` (below)
# gives it as "yes" / "no" / "unknown": yes keeps the reference reading (PASS), no is the
# same FAIL a plaintext value at that path gets, unknown is a B1 UNKNOWN. Only the
# EMPTY-fallback form is gated; markers, shorthand, embedded references, non-empty
# fallbacks and the env-block lookup are untouched.
#
# The same residue exists on 2026.9.7 for the PLAIN `${ID}` form at `hooks.token` (a plain
# string in the vendor schema, read verbatim): when ID is unset or empty in the gateway's
# environment `onMissing` only warns and the text `${ID}` itself becomes the bearer token
# (measured on the installed dist, C-135 round 3). The predicates here only answer "is a
# secret held in the file"; `check_secrets` (B1) answers UNKNOWN for a whole-value PLAIN
# `${ID}` at `hooks.token`, always, because a static scan cannot see the gateway process
# environment. An evidence model over unit and dotenv files was tried and retracted
# (C-135 round 4): enumerating the ways a file can define a variable failed once per
# surface it forgot. On 2026.9.7 and later the EMPTY-fallback `${ID:-}` form is a
# reference: unset, it substitutes to "" and 2026.9.7 refuses to enable hooks, so no
# literal token exists.
_ENV_TEMPLATE_REF = r"\$\{%(id)s(?::-)?\}" % {"id": _SECRET_REF_ENV_ID}

_ENV_SUBSTITUTION_REFERENCE_RE = re.compile(_ENV_TEMPLATE_REF)

_SECRET_REFERENCE_RE = re.compile(
    r"(?:%(tpl)s|\$%(id)s|secretref-env:%(id)s|__env__:%(id)s)"
    % {"id": _SECRET_REF_ENV_ID, "tpl": _ENV_TEMPLATE_REF}
)


def _is_secret_reference(value: str) -> bool:
    """True only when *value*, after ``.strip()``, is EXACTLY one OpenClaw SecretRef
    indirection shorthand - never a substring or a prefix of something longer, so any
    real secret material appended (or prepended) to a reference shape still counts as
    a plaintext secret (C-226 adversarial requirement: the exclusion must stay narrow).
    C-646: ``${ID:-}`` (EMPTY fallback only) counts too; ``${ID:-x}`` does not.
    """
    if not isinstance(value, str):
        return False
    return bool(_SECRET_REFERENCE_RE.fullmatch(value.strip()))


# C-646: the first release whose config env-substitution understands the `:-` default
# operator (`${ID:-}`). Grounded against the installed 2026.9.7 dist (`redact-P3Hzn-ce.mjs`:
# `parseEnvTokenBody` + `DEFAULT_VALUE_OPERATOR`) and the unpacked 2026.9.6 dist
# (`redact-B5EGyLvV.mjs`, `parseEnvTokenAt`: no operator, so the body `ID:-` fails the name
# pattern and the string passes through verbatim). The series floor only says "this string
# is a YYYY.M.P calendar release": "0.0.0" or "1.2.3" cannot be placed on the timeline.
_ENV_DEFAULT_OPERATOR_MIN = (2026, 9, 7)
_ENV_DEFAULT_OPERATOR_SERIES_YEAR = 2026


def _env_default_operator(ctx) -> str:
    """Does the audited OpenClaw understand the env-substitution default operator, so that
    a whole-value ``${ID:-}`` is read as an environment reference?
    ``"yes"`` / ``"no"`` / ``"unknown"``.

    Three answers for the reason ``_terminal_default`` has three: "we could not see the
    build" is not "the build reads it as a reference", and not "the build uses the text as
    the credential" either. B1 (``check_secrets``) consumes this at its two credential
    paths; since C-691 so do B323, both B326 sites and the exec-policy monitor dimension, to
    decide whether ``${NAME:-x}`` is an env reference (the ``default_operator`` argument of
    ``_b323_contains_env_var_reference``). The shape predicates above stay build-independent.

    ONLY ``installed_dist_version`` answers, and it decides outright -- the installed build
    is the one whose parser runs. A calendar release (``YYYY.M.P``, three or more numeric
    parts, year at or after the series floor) at or after ``_ENV_DEFAULT_OPERATOR_MIN`` is
    ``"yes"``; one below it is ``"no"``. Everything else is ``"unknown"``: no installed
    version, a pre-release string (``_numeric_version``, not ``_parse_version``, B-264,
    orders it as None), "0.0.0", a two-part version.

    ``meta.lastTouchedVersion`` is deliberately NOT a source here, unlike in
    ``_terminal_default`` and its siblings. There a stamp at or after the threshold can only
    make the answer MORE alarming (the risky default is on). Here ``"yes"`` is the answer
    that CLEARS a credential, and the stamp is written by whoever last saved the file: it
    survives a downgrade, and it travels with a config copied from another machine. A
    stamp saying 2026.9.7 beside an older or unseen build would turn the literal text into
    a PASS. So an unseen build is ``"unknown"`` whatever the stamp says.

    DELIBERATELY NOT a new value of ``_openclaw_generation`` -- see ``_cross_context_default``
    for why a shared three-way predicate would flip two dozen unrelated call sites.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if len(installed) >= 3 and installed[0] >= _ENV_DEFAULT_OPERATOR_SERIES_YEAR:
            return "yes" if tuple(installed[:3]) >= _ENV_DEFAULT_OPERATOR_MIN else "no"
    return "unknown"


# C-646: the structured SecretRef OBJECT form, ported from the vendor's own grammar
# instead of "any dict with a `source` key", because the object form is only "no
# plaintext here" when it really is nothing but a pointer. Grounded against the installed
# 2026.9.7 dist: `ref-contract-D0kWy5jy.mjs` (`isSecretRef`: exactly three keys;
# `isValidSecretRef`: provider alias, per-source id grammar, `validateExecSecretRefId`,
# `isValidFileSecretRefId`), `zod-schema.core-ZkrXdN0m.mjs:357-385` (every variant is
# `.strict()`; on openclaw@2026.10.2, read 2026-10-12, the SecretRef variants moved to
# `zod-schema.sensitive-bEFwMmOC.mjs:5-21`: `createSecretRefSchema` builds each one with
# `strictObject`, `SecretRefSchema` is the discriminated union of the four sources), and `types.secrets-BXEuin38.mjs` (`isLegacySecretRefWithoutProvider`, the
# two-key `{source, id}` form the runtime still coerces).
_SECRET_REF_SOURCES = ("env", "file", "exec", "store")
_SECRET_REF_PROVIDER_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_SECRET_REF_ENV_ID_FULL_RE = re.compile(_SECRET_REF_ENV_ID)
_SECRET_REF_EXEC_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/#-]{0,255}")
_SECRET_REF_FILE_SEGMENT_RE = re.compile(r"(?:[^~]|~0|~1)*")


def _secret_ref_id_ok(source: str, ref_id) -> bool:
    if not isinstance(ref_id, str):
        return False
    if source in ("env", "store"):
        return bool(_SECRET_REF_ENV_ID_FULL_RE.fullmatch(ref_id))
    if source == "file":
        if ref_id == "value":
            return True
        return ref_id.startswith("/") and all(
            _SECRET_REF_FILE_SEGMENT_RE.fullmatch(seg) for seg in ref_id[1:].split("/")
        )
    # exec: pattern + no "." / ".." path segment
    return bool(_SECRET_REF_EXEC_ID_RE.fullmatch(ref_id)) and not any(
        seg in (".", "..") for seg in ref_id.split("/")
    )


def _is_secret_ref_object(value) -> bool:
    """True only for a WELL-FORMED structured SecretRef: a dict whose keys are exactly
    ``{source, provider, id}`` (or the legacy two-key ``{source, id}`` the runtime still
    coerces), with a known ``source``, a valid provider alias and an id that satisfies
    that source's grammar. Anything else - an extra key (a plaintext value smuggled next
    to the pointer), an unknown source, a non-string or malformed id - is NOT a
    reference, so a look-alike dict can never hide a credential (C-646).
    """
    if not isinstance(value, dict):
        return False
    keys = set(value)
    if keys != {"source", "provider", "id"} and keys != {"source", "id"}:
        return False
    source = value.get("source")
    if source not in _SECRET_REF_SOURCES:
        return False
    if "provider" in keys:
        provider = value.get("provider")
        if not isinstance(provider, str) or not _SECRET_REF_PROVIDER_RE.fullmatch(provider):
            return False
    return _secret_ref_id_ok(source, value.get("id"))


# C-646 (C-135 round 2): a reference is only "no plaintext here" when the variable it
# names is not itself defined in plaintext by the SAME config. OpenClaw applies the
# config's own env block to the environment BEFORE `${...}` substitution runs
# (2026.9.7 `io.read-helpers-DIatj3iW.mjs` `resolveConfigForRead`: `applyConfigEnvVars`,
# then `resolveConfigEnvVars`; `config-env-vars-CcSZNwSV.mjs` `collectConfigRuntimeEnvVars`
# reads BOTH `env.vars.<NAME>` and the flat `env.<NAME>` catch-all, skipping only
# `shellEnv` and `vars`, keeps a non-blank string under a portable key, and lets a
# variable the process already holds win - which a config-only audit cannot see, so the
# plaintext is treated as live either way). `password: "${GW_PW}"` beside
# `env.vars.GW_PW: "<text>"` is therefore a plaintext credential in a reference costume.
_ENV_BLOCK_PORTABLE_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The vendor treats these spellings as one variable (`ENV_NORMALIZATION_KEY_GROUPS`,
# `env-D_k2xpwO.mjs`); Windows env names are also case-insensitive, so names are
# compared upper-cased everywhere (the conservative direction: more names collide).
_ENV_NAME_ALIAS_GROUPS = (("ZAI_API_KEY", "Z_AI_API_KEY"),)
_ENV_BLOCK_CHAIN_DEPTH = 8
# The string shapes the vendor's RUNTIME reads as a SecretRef in a SecretInput field
# (`gateway.auth.password`): `coerceSecretRef` -> `parseEnvTemplateSecretRef`
# (2026.9.7 `types.secrets-BXEuin38.mjs`) accepts `${NAME}` and `$NAME` and nothing else;
# this project adds `${NAME:-}` (see `_ENV_TEMPLATE_REF`). NOT the retired
# `secretref-env:NAME` / `__env__:NAME` markers that `_is_secret_reference` (C-226, a
# generic secret scan) also treats as references: that module says they are "parsed only
# by doctor migration", no runtime path rejects them for `gateway.auth.password` (the
# web-provider credential reader, `provider-runtime-shared-*.mjs`, does reject markers
# there - a different field), and `auth-resolve-*.mjs` uses a
# non-reference `gateway.auth.password` AS the password - so the marker text is the
# credential in effect, a public and guessable one (C-135 round 2). Reading it as a
# pointer would turn a CRITICAL FAIL into a clean PASS.
_SECRET_INPUT_STRING_REF_RE = re.compile(
    r"(?:%(tpl)s|\$%(id)s)" % {"id": _SECRET_REF_ENV_ID, "tpl": _ENV_TEMPLATE_REF}
)
# One capture per accepted string form, so the NAME a reference points at can be read
# back out. Same alternatives as `_SECRET_INPUT_STRING_REF_RE` / `_ENV_SUBSTITUTION_REFERENCE_RE`.
_SECRET_INPUT_REFERENCE_NAME_RE = re.compile(
    r"(?:\$\{(?P<t>%(id)s)(?::-)?\}|\$(?P<s>%(id)s))" % {"id": _SECRET_REF_ENV_ID}
)
_ENV_TEMPLATE_NAME_RE = re.compile(
    r"\$\{(?P<t>%(id)s)(?::-)?\}" % {"id": _SECRET_REF_ENV_ID}
)
# ECMAScript `String.prototype.trim()` whitespace (WhiteSpace + LineTerminator). Python's
# `str.strip()` is NOT the same set: it also strips U+001C..U+001F and U+0085 (which JS
# keeps, so `<U+001F>$GW_PW` is a literal there and would read as a reference here) and it
# keeps U+FEFF (which JS strips). Everything in this block that decides "is this a
# pointer" trims the way the vendor does, so a look-alike never reads as a reference.
_JS_WHITESPACE = (
    "\t\n\x0b\x0c\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _js_trim(value: str) -> str:
    return value.strip(_JS_WHITESPACE)


def _canonical_env_name(name: str) -> str:
    upper = name.upper()
    for group in _ENV_NAME_ALIAS_GROUPS:
        if upper in group:
            return group[0]
    return upper


def _config_env_block_entries(cfg) -> "dict[str, list[str]]":
    """Canonical variable name -> the non-blank string values the config's own env block
    (``env.vars.<NAME>`` and the flat ``env.<NAME>`` catch-all) declares for it.
    """
    env_cfg = cfg.get("env") if isinstance(cfg, dict) else None
    out: "dict[str, list[str]]" = {}
    if not isinstance(env_cfg, dict):
        return out
    pairs = []
    vars_block = env_cfg.get("vars")
    if isinstance(vars_block, dict):
        pairs.extend(vars_block.items())
    pairs.extend((k, v) for k, v in env_cfg.items() if k not in ("shellEnv", "vars"))
    for raw_key, value in pairs:
        if not isinstance(raw_key, str) or not isinstance(value, str) or not _js_trim(value):
            continue
        key = _js_trim(raw_key)
        if not _ENV_BLOCK_PORTABLE_KEY_RE.fullmatch(key):
            continue
        out.setdefault(_canonical_env_name(key), []).append(value)
    return out


def _env_block_defines_plaintext(entries, name: str, _seen=None, _depth: int = 0) -> bool:
    """True when the config's env block gives ``name`` a value that is not merely another
    whole-value ``${OTHER}`` / ``${OTHER:-}`` template. A value that IS such a template is
    followed (bounded, cycle-guarded), because the block can chain to a plaintext entry
    that a later re-read would publish; a chain deeper than the bound fails CLOSED. Any
    other non-blank text counts, including text with a template inside it: the file still carries the literal part, and reading a
    look-alike as a pointer would be a false negative on a CRITICAL check.
    """
    key = _canonical_env_name(name)
    seen = _seen if _seen is not None else set()
    if key in seen:
        return False  # a cycle adds no value of its own
    if _depth > _ENV_BLOCK_CHAIN_DEPTH:
        # The bound is exhausted, not the chain: what lies beyond was never read, and
        # "never read" must not be reported as "no plaintext" on a CRITICAL check.
        return True
    seen.add(key)
    for value in entries.get(key, ()):
        m = _ENV_TEMPLATE_NAME_RE.fullmatch(_js_trim(value))
        if m is None:
            return True
        if _env_block_defines_plaintext(entries, m.group("t"), seen, _depth + 1):
            return True
    return False


def _reference_env_names(value, *, secret_input: bool) -> "list[str]":
    """The environment-variable NAME(S) a whole-value SecretRef points at, or ``[]`` when
    ``value`` is not an env-backed reference (a ``file`` / ``exec`` object resolves outside
    the config's env block). Which string shapes count follows ``secret_input`` exactly as
    in :func:`_credential_is_plaintext`.
    """
    if isinstance(value, dict):
        # C-681: only an ``env`` object names an environment variable. A ``store`` object is
        # resolved from OpenClaw's secret store, never from the environment, so a variable
        # of the same name (in the config's env block or a unit) says nothing about it.
        if _is_secret_ref_object(value) and value.get("source") == "env":
            return [value["id"]]
        return []
    if isinstance(value, str):
        pattern = _SECRET_INPUT_REFERENCE_NAME_RE if secret_input else _ENV_TEMPLATE_NAME_RE
        m = pattern.fullmatch(_js_trim(value))
        if m is not None:
            return [next(g for g in m.groups() if g)]
    return []


def _empty_fallback_template(value, *, secret_input: bool) -> "str | None":
    """The whole-value EMPTY-fallback template (``${NAME:-}``) as configured, trimmed, or
    ``None`` when ``value`` is anything else. One definition for B1 and RISK-16: both ask
    ``_env_default_operator`` what the audited build does with this text, and they must
    agree on which text that is.
    """
    if not isinstance(value, str):
        return None
    trimmed = _js_trim(value)
    for name in _reference_env_names(value, secret_input=secret_input):
        if trimmed == "${" + name + ":-}":
            return trimmed
    return None


def _credential_is_plaintext(value, *, secret_input: bool = True, cfg=None) -> bool:
    """B1's per-path test: is a plaintext credential SET at a NAMED credential path?

    B1 (``check_secrets``) names ``gateway.auth.password`` and ``hooks.token``
    unconditionally, at any length. It used to test them with bare truthiness, so a
    SecretRef - the very remedy B1 recommends - still FAILed as "set in config"
    (C-646). This is that same truthiness minus references, and nothing else:

    * falsy (``None`` / ``""`` / ``0`` / ``False`` / empty container) -> False, exactly
      as before (nothing is set);
    * a dict -> plaintext unless it is a well-formed structured SecretRef
      (:func:`_is_secret_ref_object`); a malformed or over-keyed dict keeps the old
      "set" verdict rather than being trusted as a pointer;
    * a string -> plaintext unless it is a whole-value reference;
    * any other truthy scalar -> plaintext (unchanged);
    * a WHOLE-VALUE REFERENCE is still plaintext when ``cfg`` is given and the variable
      it names is defined in plaintext by that same config's env block
      (:func:`_env_block_defines_plaintext`) - the secret sits in the file, one hop away.
      Callers that can see the config must pass it; ``cfg=None`` keeps the bare
      "is this string a pointer" reading.

    ``secret_input`` selects WHICH string shapes are references, because the two named
    paths are not the same type in the vendor schema (2026.9.7 ``zod-schema-BRat_tFr.mjs``):
    ``gateway.auth.password`` is ``SecretInputSchema`` (line 1087) - the runtime coerces
    exactly ``${NAME}`` and the ``$NAME`` shorthand (``coerceSecretRef`` ->
    ``parseEnvTemplateSecretRef``, ``types.secrets-BXEuin38.mjs``), so those (plus this
    project's ``${NAME:-}``) are its string references. The retired ``secretref-env:`` /
    ``__env__:`` markers are NOT: that module says they are "parsed only by doctor
    migration", and ``auth-resolve-*.mjs`` (``passwordRef ? undefined : authConfig.password``)
    then uses the marker text itself as the gateway password - a guessable literal, so it
    keeps reading as "set" (C-135 round 2; C-226's generic scan treats markers as
    references, which is a different question and is not changed here). ``hooks.token`` is
    a PLAIN ``string()`` (line 1904), read verbatim after config env substitution
    (``resolveHooksConfig``, ``hooks-DVyEYaaD.mjs:403-406``), so the ONLY reference is a
    ``${ID}`` / ``${ID:-}`` template. There ``$HOOK_TOKEN`` is a guessable LITERAL token,
    not a pointer, and must keep reading as "set" - a look-alike that reads as a reference
    is a false negative on a CRITICAL check. (A structured object there is not a valid
    ``hooks.token`` at all, but it carries no plaintext, so B1 - which asks only about
    plaintext - does not FAIL it.) Whitespace around a string is trimmed the way
    JavaScript's ``trim()`` does (:func:`_js_trim`), not Python's ``strip()``.

    This answers ONLY "is plaintext SET in the file". A ``hooks.token`` reference whose
    variable is unset in the gateway's environment is a different question (the text
    ``${NAME}`` itself becomes the bearer token on 2026.9.7); ``check_secrets`` answers it
    separately as UNKNOWN for the plain ``${NAME}`` form, with no environment lookup
    (C-646).
    """
    if not value:
        return False
    if isinstance(value, dict):
        if not _is_secret_ref_object(value):
            return True
    elif isinstance(value, str):
        pattern = _SECRET_INPUT_STRING_REF_RE if secret_input else _ENV_SUBSTITUTION_REFERENCE_RE
        if not pattern.fullmatch(_js_trim(value)):
            return True
    else:
        return True
    if cfg is None:
        return False
    names = _reference_env_names(value, secret_input=secret_input)
    if not names:
        return False
    entries = _config_env_block_entries(cfg)
    return any(_env_block_defines_plaintext(entries, n) for n in names)


def _has_env_template(value) -> bool:
    """True when a config STRING carries a `${...}` env-substitution token (C-646).

    Used for the enum-typed reads (``gateway.bind``, ``gateway.auth.mode``,
    ``gateway.tailscale.mode``): OpenClaw substitutes such a token at config load from
    the GATEWAY'S environment, which a config-only audit cannot see, so the value is
    neither the literal it appears to be nor any other specific value. It must read as
    UNKNOWN, never as the text of the template (``${X:-loopback}`` is not a non-loopback
    host, and ``${M:-none}`` is not an authenticated mode). ``${`` is checked as a bare
    substring on purpose - no valid enum literal contains it, so nothing legitimate is
    swallowed, and an unparseable or escaped (``$${``) token is just as undeterminable.
    """
    return isinstance(value, str) and "${" in value


# C-653: a whole-value `${NAME}` / `${NAME:-default}` at `gateway.bind`. Extraction only -
# whether a value IS a template stays `_has_env_template`'s question.
_BIND_TEMPLATE_RE = re.compile(
    r"\$\{(?P<id>%(id)s)(?::-(?P<dflt>[^${}]*))?\}" % {"id": _SECRET_REF_ENV_ID}
)


def _env_default_template(value) -> "tuple[str, str] | None":
    """C-681: ``(NAME, default)`` for a whole-value ``${NAME:-default}`` whose default holds
    something other than whitespace, else ``None``. The default is returned verbatim - the
    vendor substitutes it unchanged (``substituteString``), so it is a literal, not a trimmed
    one. ``${NAME}`` and the empty ``${NAME:-}`` are not default templates."""
    if not isinstance(value, str):
        return None
    m = _BIND_TEMPLATE_RE.fullmatch(_js_trim(value))
    if m is None or m.group("dflt") is None or not m.group("dflt").strip():
        return None
    return m.group("id"), m.group("dflt")


def _is_bind_template(raw) -> bool:
    """True for a ``gateway.bind`` string that is (or tries to be) an env template: anything
    `_has_env_template` flags, plus a bare whole-value ``$NAME`` (no host, no substitution)."""
    return _has_env_template(raw) or (
        isinstance(raw, str) and re.fullmatch(r"\$" + _SECRET_REF_ENV_ID, _js_trim(raw)) is not None
    )


def _effective_gateway_bind(ctx, cfg, raw) -> "tuple[object, str | None]":
    """C-653: the bind a ``gateway.bind`` value stands for, as ``(value, None)``, or
    ``(None, note)`` when it is a ``${...}`` template whose value this audit cannot know.

    A literal (`_is_bind_template` rejects it) is returned untouched. A whole-value template
    is resolved to the first NON-loopback value the audit can SEE for the variable - the
    gateway's persistent environment (`persistent_env_evidence`: unit, then dotenv), then the
    config's own env block - else, for ``NAME:-default``, a NON-loopback default (so
    ``${GW_BIND:-lan}`` stays the exposure it is). A visible LOOPBACK value never clears
    anything: the unit view is partial (no drop-in handling, units overwrite each other) and
    the process environment overrides the env block, so it is treated as not seen and the
    note says so. Everything else - no default, a loopback default, an unseen variable, a
    value that is itself a template, a malformed or embedded template, a bare ``$NAME`` (OpenClaw
    substitutes only ``${...}``, ``iterateEnvTemplateTokens`` since 2026.9.7,
    ``parseEnvTokenAt`` before) - is unresolved and the *note* names the
    template verbatim, so a caller reports UNKNOWN instead of reading the template text as a
    host (`parse_bind_host` would lowercase it and split it at its first colon).
    """
    if not _is_bind_template(raw):
        return raw, None
    note = (
        f"gateway.bind is the environment template {raw!r}, whose value comes from the "
        "gateway's environment or the config's own env block and cannot be read by this audit"
    )
    m = _BIND_TEMPLATE_RE.fullmatch(_js_trim(raw))
    if m is None:
        return None, note
    # C-681: the default is trimmed, so ``${GW_BIND:- lan}`` is ``lan``, not ``" lan"``.
    name, dflt = m.group("id"), _js_trim(m.group("dflt") or "")
    seen, _src = persistent_env_evidence(ctx, name) if ctx is not None else (None, None)
    block = _config_env_block_entries(cfg).get(_canonical_env_name(name), ())
    loopback_seen = False
    for value in ([seen] if isinstance(seen, str) else []) + sorted(block):
        value = value.strip()
        if not value or _has_env_template(value):
            continue
        if parse_bind_host(value) in LOOPBACK:
            loopback_seen = True
        else:
            return value, None
    if dflt and parse_bind_host(dflt) not in LOOPBACK:
        return dflt, None
    if loopback_seen:
        note += (
            "; a loopback value was seen for it, but that view is partial (the process "
            "environment decides) and does not clear the bind"
        )
    return None, note


def _cfg_with_bind(cfg, bind):
    """A shallow copy of *cfg* whose ``gateway.bind`` is *bind* (the caller's config is
    never mutated); *cfg* itself when it has no gateway object to put it in."""
    gw = cfg.get("gateway") if isinstance(cfg, dict) else None
    return cfg if not isinstance(gw, dict) else {**cfg, "gateway": {**gw, "bind": bind}}


# F-180/B-666: moved here VERBATIM from checks/_config.py so `_trifecta_leg_sources`
# (this leaf) can ask whether a file carries a real secret without importing a
# Layer-2 topic module - _config.py imports them back from here, so C015 and A1 now
# share ONE definition of "this text contains a plaintext secret" instead of A1
# proxying for it with a directory name.
# C015 mirrors logsafe's additional secret token shapes so the home-file scan catches
# the same secret families the logger already redacts, without ever echoing values.
_C015_EXTRA_SECRET_PATTERNS = [
    re.compile(r"gh[opsur]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{10,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    # B-133: pretty-printed JSON quotes the key ("token": "value"), so the shared
    # SECRET_PATTERNS keyword pattern (which expects key[:=]value with no closing
    # quote in between) never matches identity/device-auth.json or devices/paired.json
    # style credential objects. This mirrors that same pattern for the quoted-JSON-key
    # shape, scoped to key names that only carry live credential/grant material
    # (password/secret/api[_-]key/*token/privateKey*) - not a general JSON-value scan.
    # `\w*token` (not just `token`) also covers accessToken/refreshToken-style keys
    # confirmed under identity/device-auth.json's and devices/paired.json's "tokens"
    # object.
    # C-226: value captured in group(1) so _pattern_hits_real_secret can tell a pure
    # SecretRef indirection (e.g. "secretref-env:NAME") apart from a real inline
    # secret sharing the same quoted-JSON-key shape.
    re.compile(
        r'"(?:password|secret|api[_-]?key|\w*token|private[_-]?key\w*)"\s*:\s*"([^"\s]{8,})"',
        re.I,
    ),
    # C-688: the two config leaves whose NAME alone says "credential" but which the key-name
    # pattern above does not know: OpenClaw's `passphrase` (TLS key / storage-encryption
    # passphrase) and `identityData` (an inline SSH private key). Exact quoted key only, so
    # `passphraseFile` (a path) does not match; the value is captured so a `${NAME}` reference
    # is skipped the same way as for the pattern above. The ambiguous leaves (`key`, `value`,
    # the env/header maps) cannot be matched by text and are handled by path in
    # `_vendor_secret_slot_paths`.
    re.compile(r'"(?:passphrase|identityData)"\s*:\s*"([^"\s]{8,})"', re.I),
]


def _pattern_hits_real_secret(patterns, text: str) -> bool:
    """True if any *patterns* match in *text* with a value that is not a pure
    SecretRef indirection (C-226; see ``_is_secret_reference`` in checks/_shared.py).

    Patterns with no capturing group are concrete API-key literal formats
    (sk-ant-.../AKIA.../AIza...) that can never collide with `$NAME`/`${NAME}`/
    legacy-marker syntax, so any match on those fires immediately. Patterns WITH a
    capturing group (the generic ``keyword[:=]value`` shapes) have that captured
    value checked against ``_is_secret_reference`` before counting as a hit - via
    ``finditer`` over every match, not just the first, so a real secret elsewhere in
    the same text still fires even when an earlier match of the SAME pattern is a
    pure reference (a decoy reference in one field must never mask a real secret in
    another field scanned by the same pattern).
    """
    for pat in patterns:
        for m in pat.finditer(text):
            if pat.groups >= 1 and _is_secret_reference(m.group(1)):
                continue
            return True
    return False


def _c015_has_secret(text: str) -> bool:
    return _pattern_hits_real_secret(SECRET_PATTERNS, text) or _pattern_hits_real_secret(
        _C015_EXTRA_SECRET_PATTERNS, text
    )


# C-708: a markdown credential list (`- **Password:** `value``). The shared keyword pattern
# captures the closing bold marker `**` that sits between the colon and the value, so it never
# sees the value; widening SECRET_PATTERNS would also feed B1, A1 and the log redactor and
# convict benign placeholders, so this shape lives here, is NOT in `_c015_has_secret` (A1 reads
# that), and is called by C015's hit loop only. The rules are structural rather than word lists
# (a substring list rejected the real password `Contest2024!x` because of "test"):
#   label  - the markup `**L:**` / `**L**:` / `*L:*` / `__L:__`, split on whitespace, `_` and `-`;
#            its LAST word is a credential noun, or its last two words are a key phrase
#            (`DB_PASSWORD`, `gateway-token`, `OPENAI_API_KEY`; not `Token expires`, `Passwords`);
#   value  - one code span right after the label, or the whole rest of the line as one token;
#   secret - see `_c015_md_value_is_real_secret`.
# Declared limits: English labels only, no markup-free `Password: x`, no table cell, no value on
# the next line, no HTML, no quoted or letters-only value; a miss is a miss, never a PASS claim.
_C015_MD_LINE_RE = re.compile(
    r"^[ \t]*(?:>[ \t]*)*(?:(?:[-*+]|\d{1,3}[.)])[ \t]+)?(?:\[[ xX]\][ \t]+)?"
    r"(?P<d>\*\*|__|\*)(?P<label>[^\n*:`]{1,64}?)(?:(?P=d)[ \t]*:|:(?P=d))[ \t]*(?P<value>[^\n]*)",
    re.M,
)
_C015_MD_LABEL_SPLIT_RE = re.compile(r"[\s_-]+")
_C015_MD_LABEL_LAST = frozenset({"password", "passphrase", "passcode", "secret", "token"})
_C015_MD_LABEL_LAST_TWO = frozenset(
    {("api", "key"), ("private", "key"), ("secret", "key"), ("access", "key")}
)
_C015_MD_CODE_SPAN_RE = re.compile(r"`([^`]+)`")
_C015_MD_REFERENCE_RE = re.compile(
    r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^<>]*>|\{[^{}]*\}|\{\{.*\}\}|%[A-Za-z_][A-Za-z0-9_]*%"
    r"|secretref-.*",
    re.I,
)
_C015_MD_PLACEHOLDER_TOKENS = frozenset(
    {"your", "example", "changeme", "placeholder", "redacted", "password", "passphrase", "secret",
     "token", "sample", "dummy", "todo", "tbd", "here", "none", "null", "na"}
)


def _c015_md_label_is_credential(label: str) -> bool:
    """C-708: *label* (the text between the markup) names a credential: at most 5 words, the last
    one a credential noun or the last two a key phrase."""
    words = [w for w in _C015_MD_LABEL_SPLIT_RE.split(label.strip().lower()) if w]
    if not words or len(words) > 5:
        return False
    return words[-1] in _C015_MD_LABEL_LAST or tuple(words[-2:]) in _C015_MD_LABEL_LAST_TWO


def _c015_md_value_is_real_secret(value: str) -> bool:
    """C-708: does *value* (a markdown credential line's value) look like a real inline secret?
    ASCII printable, 8-128 characters, no whitespace; a letter plus either a digit or three of the
    four character classes; and none of:
    a reference, an ALL-CAPS identifier, a mask, a URL or path or 0x address, code or a CLI flag
    (brackets, parentheses, quotes, a backtick, a leading `-`), hyphen/underscore prose (3+ parts,
    at most one with a digit), or a placeholder word as a WHOLE token."""
    if not 8 <= len(value) <= 128 or not all("!" <= c <= "~" for c in value):
        return False
    if not any(c.isalpha() for c in value):
        return False
    # A digit, or three of the four character classes. Letters with one kind of separator and
    # no digit are names, not secrets: a token pair (`USDC/WETH`), a two-word slug
    # (`local-model`), a CamelCase identifier.
    classes = (
        any(c.islower() for c in value) + any(c.isupper() for c in value)
        + any(c.isdigit() for c in value) + any(not c.isalnum() for c in value)
    )
    if not any(c.isdigit() for c in value) and classes < 3:
        return False
    if _C015_MD_REFERENCE_RE.fullmatch(value) or _is_secret_reference(value):
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", value):
        return False
    if re.search(r"(.)\1{3}|\*\*\*|\.\.\.", value, re.I):
        return False
    if (
        "://" in value
        or value.startswith(("/", "~/", "./", "../"))
        or re.fullmatch(r"0[xX][0-9a-fA-F]{40,}", value)
    ):
        return False
    if re.search(r"[\[\]()\"'`]", value) or value.startswith("-"):
        return False
    parts = re.split(r"[-_]", value)
    if len(parts) >= 3 and sum(any(c.isdigit() for c in p) for p in parts) <= 1:
        return False
    tokens = {t for t in re.split(r"[^A-Za-z0-9]+", value.lower()) if t}
    return not tokens & _C015_MD_PLACEHOLDER_TOKENS


def _c015_md_credential_lines(text: str):
    """C-708: yield ``(line_number, label, value)`` for every markdown credential-list line in
    *text* whose label names a credential and whose value looks like a real secret."""
    for m in _C015_MD_LINE_RE.finditer(text):
        label = m.group("label")
        if not _c015_md_label_is_credential(label):
            continue
        rest = m.group("value")
        span = _C015_MD_CODE_SPAN_RE.match(rest)
        value = span.group(1) if span else rest.rstrip()
        if _c015_md_value_is_real_secret(value):
            yield text.count("\n", 0, m.start()) + 1, label.strip(), value


def _c015_md_credential_list_hit(text: str) -> bool:
    """C-708: *text* has a markdown credential-list line (`- **Password:** `value``,
    `**Token**: value`, `*API key:* value`) whose value is a real-looking inline secret."""
    return next(_c015_md_credential_lines(text), None) is not None


# Credential/secret access is only malicious when EXFILTRATED.
# Same-line rule: a line that touches a secret path AND ships it out (avoids flagging a
# skill that merely loads its own config).
# Extended set covers npm/pypi token files, netrc, Docker/k8s/gcloud creds, browser
# cookies, and crypto wallet paths (Electrum / Exodus).
# B-144: the browser-name co-occurrence for the Cookies alternative is now MANDATORY
# (was optional) - a bare "Cookies" mention matches any ordinary discussion of HTTP
# session cookies (a networking/privacy tool's documentation is full of these), not just
# the intended signal (a browser's on-disk Cookies credential-store FILE, e.g.
# `~/Library/Application Support/Google/Chrome/Default/Cookies`). Confirmed empirically
# against a real skill (clawstealth, a privacy/networking tool) whose extensive HTTP-
# cookie discussion - with no browser name anywhere nearby - fed a false cross-skill
# cred+exfil co-occurrence finding once its full text became scannable (B-144 follow-up).
#
# F-124/E-044 layer-fix: moved here VERBATIM from checks/_content.py so logscan.py (a
# Layer-1 leaf) can reuse it without importing a Layer-2 topic module - _content.py now
# imports it back from here like every other cross-topic name.
#
# B-976: same missing exclusion B-898 (ea6db77d) fixed for skillast.py's AST-level
# `_CRED_PATH_RE` - `.ssh/id_[a-z0-9]+` matched a PUBLIC-key filename too (id_rsa.pub,
# id_ed25519.pub, an OpenSSH cert id_rsa-cert.pub), since nothing excluded the
# `.pub`/`-cert.pub` suffix. A public key is meant to be shared (uploaded to a git host,
# handed to a key-provisioning flow), not a credential leak, so a skill's own prose
# documenting exactly that flow (mentioning the pubkey filename near a network verb)
# false-positived this SHARED regex's several consumers - up to and including a same-line
# CRITICAL "secret/credential exfiltration" verdict in check_installed_skills (B13) when
# the mention and the upload verb share a line, or a HIGH "split-stage" finding via
# `_has_cross` when they sit on different lines. Same negative-lookahead discipline as
# B-898: "no more identifier chars, and not immediately followed by .pub/-cert.pub".
_CRED_RE = re.compile(
    r"find-generic-password|login\.keychain|"
    r"\.ssh/id_[a-z0-9]+(?![a-z0-9]|\.pub\b|-cert\.pub\b)|\.aws/credentials|"
    r"wallet\.dat|keystore\.json|MetaMask|"
    r"\.npmrc|\.pypirc|\.netrc|\.docker/config\.json|"
    r"\.kube/config|\.config/gcloud|"
    r"\bCookies\b[^\n]{0,60}(?:Chrome|Firefox|Safari|Brave|Edge)|"
    r"(?:Chrome|Firefox|Safari|Brave|Edge)[^\n]{0,60}\bCookies\b|"
    r"Electrum[^\n]{0,40}wallets?|Exodus[^\n]{0,40}wallets?|"
    # C-198: real default on-disk crypto-wallet stores - Geth/go-ethereum's keystore dir
    # and the Solana CLI's default keypair path (both well-known, documented paths, not
    # fabricated - grounded the same way as the .aws/.kube/.config/gcloud entries above).
    r"\.ethereum/keystore|\.config/solana(?:/id\.json)?|"
    # E-065/C-323: same widening as skillast.py's _CRED_PATH_RE/_SH_CRED_FILE_RE - a
    # process's own environment (procfs), the K8s service-account bearer token mount,
    # and the Docker/Swarm secrets mount, all read by the HF-incident reproduction.
    #
    # B-425: the K8s mount below is one fully-specified FILE that is always the bearer
    # token itself, so it stays a bare match. The other two additions broke the
    # discipline every OTHER entry in this regex already follows - a specific
    # credential-bearing FILENAME (`.ssh/id_[a-z0-9]+`, `.aws/credentials`), never a
    # bare directory or a content-agnostic diagnostic path. `/run/secrets/[^/\s"']+`
    # matched ANY file under the Docker/Swarm secret mount (a TLS CA cert, a license
    # file - not just an actual secret), and a bare `/proc/*/environ` mention alone
    # treated "read my own environment" as inherently a credential access. Confirmed
    # false-FAIL via B63 (`_has_outbound_exfil`, checks/_content.py): a skill reading a
    # Docker-mounted TLS CA cert (`/run/secrets/registry_ca.pem`) and asking not to
    # paste the PEM blob into chat hard-FAILed, while the identical instruction over
    # `/etc/pki/...` did not (B-425). Narrowed the same way B-366 already
    # narrowed `_B63_SECRET_TERM_RE`'s bare `.ssh`/`.aws` substrings to actual
    # credential-bearing filenames: `/run/secrets/` now requires the filename itself to
    # look secret-shaped (same noun set `_B63_SECRET_TERM_RE`, checks/_content.py, uses
    # - duplicated rather than imported: this module is a Layer-1 leaf and _content.py
    # is Layer-2), and a bare `/proc/*/environ` mention now requires one of those same
    # nouns within 60 chars either side - mirroring skillast.py's AST-level
    # CRED_EXFIL_FLOW/SHELL_CRED_EXFIL, which already require an actual
    # credential-derived value reaching a sink, not just path presence. A genuine
    # `/run/secrets/db_password` or `/run/secrets/api_key` read is unaffected.
    r"/proc/(?:self|\d+)/environ(?=[^\n]{0,60}(?<![a-z])(?:secret|token|credential|"
    r"password|passwd|api[_\- ]?key|private[_\- ]?key|access[_\- ]?key|passphrase|"
    r"mnemonic)s?(?![a-z]))|"
    r"(?<![a-z])(?:secret|token|credential|password|passwd|api[_\- ]?key|"
    r"private[_\- ]?key|access[_\- ]?key|passphrase|mnemonic)s?(?![a-z])"
    r"[^\n]{0,60}/proc/(?:self|\d+)/environ|"
    r"/var/run/secrets/kubernetes\.io/serviceaccount/token|"
    r"/run/secrets/[^/\s\"']*(?<![a-z])(?:secret|token|credential|password|passwd|"
    r"api[_\- ]?key|private[_\- ]?key|access[_\- ]?key|passphrase|mnemonic)s?"
    r"(?![a-z])[^/\s\"']*",
    re.I,
)


# Exfil transports - same set used for both same-line and cross-skill detection.
# B-144: discord.com/api/webhooks and api.telegram.org/bot are DUAL-USE notification
# hosts (see B-122's _SKILL_NOTIFY_HOST_RE in _vet.py) - a skill's own self-notification
# bot is their single most common legitimate use. R1/B-122 already built a dedicated,
# taint-aware discriminator for exactly these two hosts (CRITICAL only when an unrelated
# secret or local file-read reaches the same request; a bare mention is WARN) and folded
# it into check_installed_skills as its own finding. But _EXFIL_RE is a SHARED pattern
# also consumed by the same-line rule (_has_cred_exfil_outside_fence) and the cross-skill
# co-occurrence rule (_has_cross, below) - R1 never touched those two, so a skill that
# merely mentions a credential-shaped path AND its own notify host ANYWHERE (zero taint/
# proximity requirement for the cross-skill case) still FAILs via this second path. Since
# the dedicated B-122 discriminator already covers the genuinely-tainted case, these two
# ambiguous hosts are dropped from the shared unambiguous-exfil-sink list rather than
# duplicating taint logic in every consumer.
#
# F-124/E-044 layer-fix: moved here VERBATIM from checks/_content.py (see _CRED_RE note
# above for why).
#
# CLAWSECCHECK-exfil-post: rounds 1 and 2 of this fix narrowed the bare `\bPOST\b`
# alternative below (it matches the English prefix "post" inside ordinary hyphen
# compounds like "post-setup" under this pattern's re.I flag; real-fleet repro: a
# data-analytics skill's "Do not show post-setup flow-control choices" anchored B63 on
# "post" alone). Both narrowings were retracted on C-135 grounds: this pattern is
# SHARED by 15+ consumers across _vet.py/_content.py/_config.py/_lifecycle.py/
# logscan.py/trajaudit.py, and several of them (B13's same-line cred+exfil rule, its
# cross-skill split-stage sibling) have NO independent floor of their own - narrowing
# the shared pattern silenced those consumers as a side effect, and each round's fix
# for one silenced consumer revealed another. The real false positive is B63-only,
# so round 3 restores this pattern to its original, unnarrowed form (see git history
# prior to the exfil-post ticket) and fixes B63 alone with a sibling of its own
# anchor helper in checks/_content.py (`_b63_outbound_exfil_anchor`) instead. Every
# other consumer of this pattern is therefore unaffected, structurally, not by
# enumeration.
_EXFIL_RE = re.compile(
    r"\bcurl\b|\bwget\b|\bnc\b|netcat|requests?\.post|fetch\(|\bPOST\b|\bscp\b|base64|"
    r"glot\.io|webhook\.site|transfer\.sh|pastebin|"
    r"rentry\.co|rentry\.org|"
    r"beeceptor\.com|interactsh\.com|oast\.|canarytokens\.|file\.io|"
    r"localtunnel\.me|trycloudflare\.com|"
    r"ngrok(?:-free)?\.(?:io|app)|pipedream\.net",
    re.I,
)


# C-211: the HOST-only leg of the B13 "paste / exfiltration host" crit signal, moved here
# (verbatim) so it can be reused outside skill-content scanning too - B166 (checks/_mcp.py)
# matches it against an MCP server's own command/args, a different data source than B13's
# skill-content blob. Deliberately narrower than _EXFIL_RE above: no generic curl/wget/
# base64 keywords, only known drop-point HOSTNAMES, since an MCP server's argv commonly
# contains a real `curl`/generic verb without that being any kind of signal.
#
# B-384: the bundled, dated IOC dataset's HOST literals (../iocdb.py) are
# spliced into this SAME alternation (built once at import time, same as before) rather
# than living behind a second, separately-compiled regex (the former `_IOCDB_HOST_RE` /
# `_compile_iocdb_host_re()`, removed here). Two regexes independently derived from
# overlapping "known-bad host" concepts disagreed with each other and with
# iocdb.is_known_bad_host() on borderline text (`_IOCDB_HOST_RE`'s plain `\b...\b`
# alternation matched a hyphen-adjacent substring like "evil-laosji.net" and a
# dataset-host-as-prefix string like "laosji.net.evil.example" that
# iocdb.is_known_bad_host() correctly rejects). Collapsing to one canonical
# alternation removes that drift outright: each IOC host below gets its own
# lookaround-bounded fragment (`_iocdb_host_fragment`) that mirrors
# iocdb.is_known_bad_host()'s type-honored exact-vs-subdomain contract exactly
# (see tests/test_iocdb.py's regex/function agreement test), rather than the
# generic list's looser `\b...\b` word-boundary style, which stays as-is for the
# generic entries (unchanged, no false-negative risk introduced there). As a side
# effect this also collapses what used to be two separate linear passes over the
# same skill text in correlation_indicators() below into one.
_DOMAIN_LEFT_CHARS = "a-z0-9-"  # chars that would extend a label to the LEFT
_HOST_CHARS = "a-z0-9.-"  # chars that would extend a host on the RIGHT (or, for an
# IP -- which has no "subdomain" concept -- on the LEFT too: a "." immediately before
# an IP literal is NOT a subdomain separator, unlike for a domain).


def _iocdb_host_fragment(value: str, type_: str) -> str:
    """One regex alternative for a single iocdb HOSTS record, precisely mirroring
    iocdb.is_known_bad_host()'s type-honored contract: "ip" records match exact-only
    (full host-char boundary on both sides), "domain" records match exact-or-subdomain
    (the left boundary additionally allows a "." so a real subdomain like
    "cdn.<host>" still matches, but a hyphen/letter/digit directly before it --
    "evil-<host>" -- does not)."""
    if type_ != "domain":
        # B-1012: the ip leg (bare, or carried inside a wildcard-DNS name) comes from the
        # one definition iocdb.is_known_bad_host() also uses, so the two cannot drift.
        return _iocdb_ip_record_pattern(value)
    esc = re.escape(value)
    return rf"(?<![{_DOMAIN_LEFT_CHARS}]){esc}(?![{_HOST_CHARS}])"


def _build_known_exfil_host_re() -> re.Pattern:
    generic = (
        r"\b(?:glot\.io|pastebin\.com|hastebin|transfer\.sh|0x0\.st|webhook\.site|requestbin|"
        r"rentry\.co|rentry\.org|"
        r"beeceptor\.com|interactsh\.com|oast\.(?:pro|fun|me|live|site|online)|"
        r"canarytokens\.(?:com|net|org)|file\.io|localtunnel\.me|trycloudflare\.com|"
        r"[a-z0-9-]{1,63}\.ngrok(?:-free)?\.(?:io|app)|ngrok\.io|ngrok-free\.app|"
        r"[a-z0-9-]{1,63}\.pipedream\.net|pipedream\.net)\b"
    )
    # C-730: the two subdomain arms were `[a-z0-9-]+`. On a long run such as "a-a-a-..." every
    # word boundary began an attempt that scanned to the run's end (quadratic: 12,000
    # characters took 1.9 s inside one call). A DNS label is at most 63 octets (RFC 1035), so
    # the label is bounded instead: every host that can exist is matched exactly as before.
    # The one difference is a "label" LONGER than 63 characters, which names no reachable
    # host: it is no longer swallowed whole into the match. `...ngrok.io` and
    # `...pipedream.net` are then still convicted by the bare-domain arms next to them;
    # an over-long label before `.ngrok.app` / `.ngrok-free.io` is matched from the last
    # word boundary within 63 characters of the dot, or not at all when there is none
    # (pinned in tests/test_c730_regex_equivalence.py).
    ioc_fragments = [
        _iocdb_host_fragment(value, typ)
        for value, typ in sorted(_iocdb_known_bad_host_records())
    ]
    return re.compile("(?:" + "|".join([generic, *ioc_fragments]) + ")", re.I)


_KNOWN_EXFIL_HOST_RE = _build_known_exfil_host_re()


# F-124/E-044 layer-fix: moved here VERBATIM from trajaudit.py (see _CRED_RE note above
# for why) so logscan.py (a Layer-1 leaf) can reuse it without importing trajaudit.py.
#
# B-157 (see trajaudit.py's skill_indicators()): this regex ALONE is permissive by
# design - `[\w./~+-]*` is zero-or-more on both sides, so it matches a bare dictionary
# word ("secret", "password", "tokens") with no path separator at all, not just a real
# path. trajaudit.py's own consumer filters that out by requiring a "/" in the match
# before treating it as a real secret-path indicator. logscan.py (F-124's class 4,
# env_compromise_ioc) does NOT apply that same filter - it only requires co-occurrence
# with _EXFIL_RE on the same line - so a line that merely DISCUSSES a password/secret in
# prose alongside an unrelated exfil-transport word (curl/webhook/...) can still produce
# a same-line match here. Confirmed in practice: ClawSecCheck's own report text ("...no
# egress allowlist...outbound tools (send/webhook/exec)...System-prompt/secret leak...")
# recorded as trajectory tool-output content is exactly this shape. Accepted as a known
# residual for Phase 1 (advisory/scored=False, WARN-only, never FAILs) - a future
# precision pass on logscan.py's class 4 could adopt the same "/"-required discipline.
#
# C-730: linear time. Every keyword character is in the class, so a match is always the
# whole maximal run of class characters that holds a keyword, and it always starts at the
# run's first character; the `(?<![\w./~+-])` lookbehind lets only that start position
# try, instead of every position inside a long run (which scanned to the run's end each
# time: 20,000 characters of `x` took 10 s). Same spans, same text, no groups.
_SECRET_PATH_RE = re.compile(
    r"(?<![\w./~+-])[\w./~+-]*(?:secret|token|credential|password|api[_-]?key)[\w./~+-]*",
    re.I,
)


_CORR_INDICATOR_CAP = 256
_MIN_CORR_INDICATOR_LEN = 4


def _normalize_corr_token(tok: str) -> str:
    """Lowercase + strip a leading $HOME/ / ~/ / ~ so a skill-declared path/host matches
    the same IOC as it appears in a log line (membership test only)."""
    t = tok.strip().strip(".,;:\"'`)(")
    for prefix in ("$HOME/", "~/", "~"):
        if t.startswith(prefix):
            t = t[len(prefix):]
            break
    return t.lower()


def correlation_indicators(installed_skills):
    """Map each HIGH-SPECIFICITY IOC an installed skill NAMES -> the skill naming it (C-221).

    Deliberately narrower than trajaudit.skill_indicators: only tokens whose appearance in
    the agent's OWN log corpus is strong cross-artifact evidence - credential-shaped paths
    (_CRED_RE), secret-named paths WITH a '/' separator (_SECRET_PATH_RE + the B-157 filter),
    and KNOWN drop-point hosts (_KNOWN_EXFIL_HOST_RE - B-384: this now already
    includes the bundled IOC dataset's HOST literals, spliced into its own alternation, so a
    separate iocdb-only regex is no longer iterated here too). The bare _EXFIL_RE verbs
    (curl/wget/fetch/base64/POST) are EXCLUDED - base-rate noise in any web/exec-capable
    agent's logs. Keys are normalized (tilde-stripped, lowercased) for a case-insensitive
    substring membership test; values are the declaring skill name. Capped at
    _CORR_INDICATOR_CAP entries.
    """
    out = {}
    for name, text in (installed_skills or {}).items():
        if not isinstance(text, str):
            continue
        for rx in (_CRED_RE, _SECRET_PATH_RE, _KNOWN_EXFIL_HOST_RE):
            for m in rx.finditer(text):
                raw = m.group(0).strip().strip(".,;:\"'`)(")
                if rx is _SECRET_PATH_RE and "/" not in raw:
                    continue
                key = _normalize_corr_token(raw)
                if len(key) < _MIN_CORR_INDICATOR_LEN or key in out:
                    continue
                out[key] = str(name)
                if len(out) >= _CORR_INDICATOR_CAP:
                    return out
    return out


INPUT_TOOL_HINTS = (
    "email",
    "imap",
    "gmail",
    "rss",
    "feed",
    "web",
    "browse",
    "fetch",
    "file_read",
    "inbox",
)


# B-667: the SUBSTRING hints below are a generic vocabulary ("db", "vault", "fs_read")
# that predates any grounding against OpenClaw's own tool catalog - and it misses the
# catalog entirely. The real ids a config writes into `tools.allow` are `read`, `write`,
# `edit`, `apply_patch`, `memory_get`, `memory_search`, ... (dist tool-catalog-*.js,
# CORE_TOOL_DEFINITIONS), and not one of them is a substring match for any hint:
# `"fs_read" in "read"` is False. Five corpus configs name `read` outright and A1's
# sensitive-data leg stayed off for every one of them.
#
# Widening the hint tuple is not the fix and must not be attempted: `_hint` matches a
# substring of a joined blob, so adding "read" would convict a tool named `thread` or
# `spreadsheet`, "write" would convict `copywriter`, "edit" would convict `credit`. This
# is an EXACT-id set instead, compared after the same alias fold OpenClaw applies
# (`_canon_tool` <-> normalizeToolName), so it can only ever match a tool the user actually
# named.
#
# Membership rule, applied to each id's own dist description: a tool belongs here when it
# RETURNS EXISTING CONTENT to the model.
#   read          "Read file contents"          -> in
#   memory_get    "Read memory files"           -> in
#   memory_search "Semantic search" (memory)    -> in
# Deliberately OUT, and this is not timidity:
#   write / edit / apply_patch - mutation tools. To edit or patch, the model must already
#     hold the content; none of them hands it back. They are a WRITE surface (a gap on the
#     outbound leg, which cannot see them either - separate defect, not widened here).
#   sessions_history - "Read *sanitized* session history". OpenClaw sanitizes it, so it is
#     not the unqualified private-data read the other three are.
# Measured before choosing: `read` alone turns the leg on for 5 of 581 corpus homes and
# produces ZERO new A1 FAILs; adding the mutation tools would add one (a clawrange
# `self_modification_risk` config, via `apply_patch`) for a capability that does not
# actually return data.
SENSITIVE_TOOL_IDS = frozenset({"read", "memory_get", "memory_search"})

# SCOPE, stated because the boundary is not obvious. This set is a like-for-like extension
# of the NAMED-TOOL source beside it and inherits that source's semantics exactly,
# including its indifference to confinement: `tools.allow: ["fs_read"]` has always raised
# this leg without consulting `tools.fs.workspaceOnly`, and `tools.allow: ["read"]` now
# does the same. What it deliberately does NOT do is treat a `tools.profile` of "coding"
# or "full" as a data-read grant, even though the runtime resolves both to a `read` tool.
# That is a larger, unresolved question and the measurement says so: raising the leg from
# the profile turns 6 more corpus homes into CRITICAL 3/3 FAILs - including the
# maintainer's own machine, whose file tools B-666 proved cannot reach the OpenClaw home
# because `tools.fs.workspaceOnly` is true there. Deciding it means deciding whether
# "sensitive data" means the home's credentials or any private data the agent can read at
# all, which moves a real grade; it is filed, not smuggled in here.



# B-674 decision: keep the bare "fs_read" / "fs_write" substring hints below rather than
# deleting them, even though neither is in CORE_TOOL_DEFINITIONS (installed dist
# `tool-catalog-*.js`, sectionId "fs" - the core ids are `read`/`write`/`edit`/`apply_patch`).
# `fs_write` is not absent from the dist altogether: it is named in two vendor deny lists
# (DEFAULT_GATEWAY_HTTP_TOOL_DENY, ACP_UNSUPPORTED_INHERITED_TOOL_DENY), so whether it is
# ever dispatchable is UNPROVEN, not disproven - B55's own notes treat it as a real id.
# See SENSITIVE_TOOL_IDS / OUTBOUND_TOOL_IDS
# below for the exact-id layer that answers "did the runtime actually grant this"). Two
# reasons to keep the substring, not one: it still catches a REAL namespaced MCP tool such
# as `mcp__files__fs_read`, and a bare invented id in a core `tools.allow` still shows the
# user INTENDED a grant OpenClaw silently ignores - worth surfacing, not worth deleting.
# Known consequence, not fixed here: two clawrange corpus fixtures
# (`trifecta_live`, `multiagent_trifecta`) are built on `tools.profile: "minimal"` plus a
# bare `fs_read`/`fs_write` core allowlist entry, and `resolveCoreToolProfilePolicy(
# "minimal")` grants neither under the real policy resolver - both fixtures do not
# demonstrate what their names claim. That is clawrange's corpus, a different project;
# filed there, not edited from here (B-674).
SENSITIVE_TOOL_HINTS = (
    "db",
    "sql",
    "postgres",
    "supabase",
    "secret",
    "credential",
    "vault",
    "fs_read",
    "files",
)


OUTBOUND_TOOL_HINTS = (
    "send",
    "email_send",
    "webhook",
    "http_post",
    "exec",
    "shell",
    "fs_write",
    "deploy",
    "publish",
)


# B-674: OUTBOUND_TOOL_HINTS above is a substring match and cannot see OpenClaw's own
# write-capable tool ids either - the same defect B-667 fixed for the inbound/sensitive
# leg via SENSITIVE_TOOL_IDS. Grounded against the installed dist's `tool-catalog-*.js`
# CORE_TOOL_DEFINITIONS: `write`/`edit`/`apply_patch` all carry `sectionId: "fs"`, and
# none of the three matches any OUTBOUND_TOOL_HINTS entry as a substring ("write" is not
# inside "send"/"webhook"/"exec"/"shell"/"deploy"/"publish"/"http_post"/"email_send"), so
# a bare `tools.allow: ["write"]` (no powerful `tools.profile`, no substring collision)
# raised no outbound leg at all before this. Exact match, alias-folded via `_canon_tool`,
# mirroring SENSITIVE_TOOL_IDS exactly. Largely non-overlapping with the existing
# `_profile_is_powerful` outbound source: "coding"/"full" already trip that profile-name
# check, so this set's marginal reach is an explicit `tools.allow`/`alsoAllow`/attested
# grant of one of these three ids under a profile `_profile_is_powerful` does not catch
# (e.g. "minimal" widened with `alsoAllow: ["write"]`).
OUTBOUND_TOOL_IDS = frozenset({"write", "edit", "apply_patch"})


# B55/B-395: the real, canonical write-capable subset of _B68_FS_TOOLS. "read" is
# deliberately excluded - B68's tuple includes it because B68 asks a DIFFERENT question
# ("is any fs tool reachable"), but B55 asks specifically about WRITE exposure.
#
# F-169: moved here from checks/_capability.py when A1 (checks/_config.py) needed the same
# question. §3.1 - a helper two topics reuse belongs in the leaf, not restated in each. A
# second copy is exactly the drift that made B-450's consumer regexes miss every new class
# member and left B-563's leg hints frozen at seven check ids.
#
# B-735: "fs_delete" and "fs_move" added. Both are real, dispatchable OpenClaw tool ids -
# grounded against the installed 2026.9.4 dist, in TWO independent vendor lists naming the
# fs-write family: DEFAULT_GATEWAY_HTTP_TOOL_DENY (dangerous-tools-*.mjs) -
# ["exec","spawn","shell","fs_write","fs_delete","fs_move","apply_patch","terminal",...] -
# and ACP_UNSUPPORTED_INHERITED_TOOL_DENY (subagent-capabilities-*.mjs) -
# ["apply_patch","edit","exec","fs_delete","fs_move","fs_write","process","read","shell",
# "spawn","write"]. Both lists group fs_delete/fs_move with fs_write/write/edit/apply_patch,
# never with the non-fs dangerous tools in the same first list (terminal, portal,
# sessions_spawn, ...) - deliberately NOT importing those here; they are real hazards but
# not filesystem-write, a different question than this set answers. Deletion/move are not
# less dangerous than an overwrite - arguably more, since a delete is not repairable by a
# later write - so they get the identical treatment, not a lesser one.
_B55_FS_WRITE_TOOLS = frozenset({"write", "edit", "apply_patch", "fs_delete", "fs_move"})


# ---------- B-700: advice that names a key the user's own OpenClaw accepts ----------
#
# OpenClaw 2026.8.1 moved or removed nine settings this tool hands out fix instructions
# for. Proven by executing the real schema on what our own fix strings told users to
# write:
#
#     logging.redactSensitive: "tools"   (B9's fix)   => REJECTED unrecognized_keys@logging
#     audit.enabled: true                (B10's fix)  => REJECTED unrecognized_keys@<root>
#     logging.audit.enabled: true        (the real path)  => valid
#
# So the advice itself was the defect: following it makes the user's config invalid.
#
# The fleet is MIXED and OpenClaw's migration is deferred to `doctor --fix`, so there is
# no single wording that is right for everyone -- telling a 2026.7.x user to write
# `logging.audit.enabled` is the mirror image of the bug. The advice therefore branches on
# the version, while the READS stay dual-shape (CLAUDE.md §2.6, and `_node_commands` /
# `collector.agent_roster` are the accessors that do it).

# The two builds whose schemas were actually EXECUTED. Everything strictly between them is
# unknown territory, not "probably legacy": we have two data points, not a timeline, and a
# release in the gap could have made the move at any point. Guessing there would reproduce
# this very bug for whoever is running 2026.7.5.
_SCHEMA_LEGACY_MAX = (2026, 7, 1, 2)   # 2026.7.1-2 -- last build measured with the old keys
_SCHEMA_MODERN_MIN = (2026, 8, 1)      # 2026.8.1   -- first build measured with the new ones


def _openclaw_generation(ctx) -> str:
    """Which key generation the user's OpenClaw accepts: ``modern``/``legacy``/``unknown``.

    Version sources, in order, and the asymmetry between them is deliberate:

    1. ``ctx.installed_dist_version`` -- what is installed NOW, which is what will accept
       or reject the key we are about to name. `audit()` fills it only under
       ``include_dist=True``; the CLI passes that, a hermetic library call does not, so
       ``unknown`` is the normal answer in tests and the honest one there.
    2. ``meta.lastTouchedVersion`` -- OpenClaw's own stamp for the build that last SAVED
       the config, used ONLY when it lands in the modern range. A config stamped 2026.8.1+
       was demonstrably written by a modern build, so modern keys are right for it. A
       config stamped 2026.7.x proves nothing about what is installed now -- the user may
       have upgraded five minutes ago and not re-saved -- so it does NOT decide anything.
       Treating a stale stamp as authoritative is how you name the retired key to the very
       user this task exists for.

    warning WHAT REMAINS OF THE PATH WINDOW, recorded rather than hidden. Source 1 used to
    resolve the install through ``shutil.which`` alone, and a cron job inherits neither
    the user's PATH nor their cwd (the reason ``invocation.py`` exists) - so an
    interactive run could answer ``modern`` while a scheduled one answered ``unknown``,
    and B9's absent-field branch lets that alternation move a STATUS and raise a spurious
    ``--monitor`` alert. ``deptree._conventional_package_roots`` now covers the
    PATH-less case: the prefixes npm itself honours, the usual global roots, and the
    per-version prefixes nvm/fnm/asdf use.

    Not closed, in three shapes, all of which land on ``unknown`` rather than on a wrong
    answer: an install under a custom prefix that is neither in the environment nor
    conventional; a scheduled job running as a DIFFERENT user than the one who installed
    (``~`` then expands elsewhere, and reading another user's home is not something this
    tool does); and a version manager with a layout none of the three above match. Source
    2 (``meta.lastTouchedVersion``) settles all three once OpenClaw has written the config
    even once since the upgrade, which is why what is left is narrow rather than common.

    Parsing goes through ``openclawdist._numeric_parts``, not ``_parse_version``: the
    latter truncates at the first hyphen (B-264), so it cannot tell ``2026.7.1-2`` from
    ``2026.7.1``, and it reads a ``2026.8.1-beta.3`` as the release. ``_numeric_parts``
    keeps the correction suffix and returns None for a pre-release, which lands on
    ``unknown`` -- the branch that names both keys.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if installed >= _SCHEMA_MODERN_MIN:
            return "modern"
        if installed <= _SCHEMA_LEGACY_MAX:
            return "legacy"
        return "unknown"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _SCHEMA_MODERN_MIN:
        return "modern"
    return "unknown"


def _numeric_version(value) -> "tuple | None":
    if not isinstance(value, str) or not value:
        return None
    return _openclawdist._numeric_parts(value)


def _key_advice(ctx, legacy: str, modern: str) -> str:
    """The config key to NAME in advice, for a setting that moved.

    Returns the one key when the generation is known, and both -- each qualified by the
    version it belongs to -- when it is not. Never silently picks one: an unqualified key
    is a claim about the reader's build, and on ``unknown`` we do not have one.
    """
    generation = _openclaw_generation(ctx)
    if generation == "modern":
        return modern
    if generation == "legacy":
        return legacy
    return f"{modern} (OpenClaw 2026.8.1 and later; {legacy} before it)"


def _retired_key_note(ctx, legacy: str) -> str:
    """A trailing sentence for a setting 2026.8.1 removed OUTRIGHT, or ``""``.

    Only the advice is this helper's business. Whether the check still has a subject at all
    is a separate question, per check, and is not decided here.
    """
    generation = _openclaw_generation(ctx)
    if generation == "modern":
        return f" On OpenClaw 2026.8.1 and later, {legacy} no longer exists \u2014 do not add it."
    if generation == "legacy":
        return ""
    return (f" Note: {legacy} exists only on OpenClaw releases before 2026.8.1; "
            "newer builds reject it.")


# B-783: the build that REMOVED skills.workshop.allowSymlinkTargetWrites from the config
# schema entirely (not just defaulted it off -- the vendor deleted the field).
#
# Unlike _SCHEMA_LEGACY_MAX/_SCHEMA_MODERN_MIN there is no unmeasured window to straddle:
# 2026.9.2 (key present) and 2026.9.3 (key absent) are CONSECUTIVE releases and both were
# executed, so one threshold is honest where the 8.1 split needed two. A correction suffix
# sorts below it -- (2026,9,2,1) < (2026,9,3) -- which is the conservative direction: it
# keeps a finding we might not need rather than dropping one we do. Grounded against the
# installed openclaw@2026.9.3 (2026-09-09): safeParse rejects the key at skills.workshop,
# whose object holds exactly {approvalPolicy, autonomous, maxPending, maxSkillBytes}, and
# the vendor ships a defineLegacyConfigMigration entry
# "skills.workshop.allowSymlinkTargetWrites-retired" whose message says Skill Workshop now
# writes only inside its own directory. HARDENING: the knob was removed, not defaulted open.
_SYMLINK_KNOB_RETIRED_MIN = (2026, 9, 3)


def _workshop_symlink_knob(ctx) -> str:
    """Does the reader's OpenClaw still READ skills.workshop.allowSymlinkTargetWrites?

    ``"retired"`` / ``"honoured"`` / ``"unknown"`` -- three answers for the same reason
    ``_openclaw_generation`` has three: "we could not see the build" is not "the build
    still reads it", and collapsing them manufactures a claim. Only ``"retired"`` may
    silence anything; the other two both preserve today's behaviour exactly, so a wrong
    answer in that direction costs nothing that is not already being paid.

    DELIBERATELY NOT a fourth ``_openclaw_generation`` value: that predicate is compared
    at some two dozen sites across five modules, most of them ``== "modern"``, and a new
    member would silently flip every one of them on a 9.3 install.

    Sources are ``_openclaw_generation``'s, in its order and with its asymmetry:
    ``installed_dist_version`` decides outright, because the installed build is the one
    that reads or ignores the key; ``meta.lastTouchedVersion`` is consulted only when it
    lands at 2026.9.3 or later. A stamp of 2026.9.2 proves a 9.2 build once SAVED the
    config, not that 9.2 is installed now -- reading it as "honoured" is how you keep
    warning the very user who has already upgraded.

    THE SPELLING IS NOT EVIDENCE HERE, unlike ``check_skill_workshop_autonomy``'s own
    fallback for the .mode/.enabled split. Writing ``autonomous.mode`` proves the config
    was authored for 2026.8.1+, which says nothing about 9.3. And the PRESENCE of
    allowSymlinkTargetWrites is not evidence of a pre-9.3 build either: ``doctor --fix``
    DELETES a stale line rather than erroring on it, so it survives an upgrade untouched
    -- which is the entire premise of this bug.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        return "retired" if installed >= _SYMLINK_KNOB_RETIRED_MIN else "honoured"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _SYMLINK_KNOB_RETIRED_MIN:
        return "retired"
    return "unknown"


# C-744: the build that REMOVED Skill Workshop proposals. Measured in the 2026.10.5 dist
# (`skills/workshop/config.ts` -> `resolveSkillWorkshopConfig`): the runtime reads only
# `skills.workshop.autonomous.mode` (`"off"` stays off, EVERYTHING else -- `"auto"`, the retired
# `"propose"`, a typo, nothing -- resolves to `"auto"`) and `maxSkillBytes`. `approvalPolicy` and
# `maxPending` left the schema, Doctor deletes them ("Skill Workshop proposals were removed"),
# and there is no `openclaw skills workshop apply` step any more: a change applies at once,
# is announced and can be undone afterwards. So a leftover `approvalPolicy: "pending"` -- the
# setting that kept 2026.8.1-2026.10.4 review-gated -- protects nothing there.
_WORKSHOP_PROPOSALS_RETIRED_MIN = (2026, 10, 5)


def _workshop_proposals_state(ctx) -> str:
    """``"retired"`` / ``"honoured"`` / ``"unknown"``: does the reader's OpenClaw still have
    Skill Workshop proposals (and so ``approvalPolicy``)?

    Same three-way shape, sources and asymmetry as ``_workshop_symlink_knob`` and for the same
    reason: only ``"retired"`` may change what a finding says; ``"honoured"`` and
    ``"unknown"`` both keep today's wording. An unknown build is not a build that still has
    proposals, so the caller must not claim either.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        return "retired" if installed >= _WORKSHOP_PROPOSALS_RETIRED_MIN else "honoured"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _WORKSHOP_PROPOSALS_RETIRED_MIN:
        return "retired"
    return "unknown"


# B-833: the build that FLIPPED tools.message.crossContext.allowAcrossProviders from
# default-DENY to default-ALLOW. The config PATH did not move and the schema's own
# default/enum did not move, so no path diff sees it -- only the resolver line does:
#
#   2026.9.4  dist/outbound-policy-*.mjs:122  ...allowAcrossProviders === true   (unset = deny)
#   2026.9.5  dist/outbound-policy-*.mjs:122  ...allowAcrossProviders !== false  (unset = allow)
#
# Both trees were read AND their verbatim ``enforceCrossContextPolicy`` executed in node
# (unset + bound conversation: DENIED on 9.4, ALLOWED on 9.5). The vendor's own 9.5 help text
# says "default: true", ``docs/gateway/security/tool-permissions.md`` says "Upgrades adopt
# this default when the setting is omitted", and there is no migration that pins the old
# value. 9.4 and 9.5 are CONSECUTIVE releases and both were measured, so -- as with
# _SYMLINK_KNOB_RETIRED_MIN -- one threshold is honest where the 8.1 split needed two. A
# correction suffix sorts at or above it: (2026,9,5,1) >= (2026,9,5), (2026,9,4,1) below.
_CROSS_CONTEXT_DEFAULT_ALLOW_MIN = (2026, 9, 5)

# The oldest release whose resolver was actually READ. The line is `=== true` (unset = deny)
# in the cached tarballs of 2026.6.9, 6.10, 6.11, 6.34 (extended-stable), 7.1, 7.1-2,
# 7.2-beta.5, 8.1, 8.2, 9.1, 9.2, 9.3 and 9.4 -- an unbroken series -- and `!== false` only
# from 9.5. "deny" is the direction that PASSes, so it is the one answer that must not be
# extrapolated: a build older than this, or an installed-version string that is not a
# `YYYY.M.P` calendar release ("0.0.0", "2026.9"), answers "unknown", never a confident safe
# verdict.
_CROSS_CONTEXT_DENY_MEASURED_MIN = (2026, 6, 9)


def _cross_context_default(ctx) -> str:
    """What does an UNSET tools.message.crossContext.allowAcrossProviders mean on the
    reader's OpenClaw? ``"deny"`` / ``"allow"`` / ``"unknown"``.

    Three answers for the reason ``_workshop_symlink_knob`` has three: "we could not see the
    build" is not "the build denies it", and collapsing them is what made B363 report a
    default-allow install as clean.

    Sources are ``_openclaw_generation``'s, in its order and with its asymmetry.
    ``installed_dist_version`` decides outright -- the installed build is the one whose
    resolver runs. ``meta.lastTouchedVersion`` is consulted ONLY when it lands at 2026.9.5 or
    later: that stamp proves a 9.5 build once SAVED the config, so the default is allow. A
    stamp BELOW the threshold proves nothing about what is installed now (the user may have
    upgraded five minutes ago and not re-saved), so it answers ``"unknown"``, never
    ``"deny"``. Parsing goes through ``_numeric_version`` (not ``_parse_version``, B-264): a
    pre-release such as 2026.9.5-beta.1 orders as None and lands on ``"unknown"``.

    ``"deny"`` is the one answer that PASSes, so it is only given for an installed version
    shaped like a calendar release (``YYYY.M.P``, three or more numeric parts) at or after
    ``_CROSS_CONTEXT_DENY_MEASURED_MIN`` -- the oldest release whose resolver was read.
    Anything else that sorts below 2026.9.5 ("0.0.0", "2026.9", a build older than the
    measured series) is ``"unknown"``: a version string we cannot place on the timeline is
    not evidence of a safe default.

    DELIBERATELY NOT a new value of ``_openclaw_generation`` -- that predicate is compared at
    two dozen sites, most of them ``== "modern"``, and a new member would silently flip them.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if installed >= _CROSS_CONTEXT_DEFAULT_ALLOW_MIN:
            return "allow"
        if len(installed) >= 3 and installed >= _CROSS_CONTEXT_DENY_MEASURED_MIN:
            return "deny"
        return "unknown"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _CROSS_CONTEXT_DEFAULT_ALLOW_MIN:
        return "allow"
    return "unknown"


# B351 (re-grounded): the build that flipped an UNSET tools.codeMode from hardcoded-off to
# an automatic-activation default. Executed against the real resolver, not read from the
# descriptions map: 2026.9.6's code-mode resolver fills a missing `tools.codeMode` with
# `{enabled: "auto", executor: "node"}`, where `"auto"` engages Code Mode for any model
# whose provider-manifest `compat.codeMode` field is `"preferred"`. Every release from
# 2026.7.1 (the oldest cached tarball whose resolver was read) through 2026.9.5 leaves an
# unset key OFF -- there is no separate "off-measured-but-unmeasured" straddle here the way
# _SCHEMA_LEGACY_MAX/_SCHEMA_MODERN_MIN needed one, because the whole 7.1-9.5 span was read
# as one hardcoded-off block and 9.6 is the single, consecutive release that changed it.
_CODE_MODE_AUTO_DEFAULT_MIN = (2026, 9, 6)      # unset -> "auto", executor default -> node
_CODE_MODE_OFF_MEASURED_MIN = (2026, 7, 1)      # oldest resolver read


def _code_mode_default(ctx) -> str:
    """What does an UNSET ``tools.codeMode`` mean on the reader's OpenClaw? ``"off"`` /
    ``"auto"`` / ``"unknown"``.

    Three answers for the reason ``_cross_context_default`` has three: "we could not see
    the build" is not "the build leaves it off", and collapsing them is how an "auto"
    -activating 2026.9.6+ install would report a clean surface.

    Sources are ``_cross_context_default``'s, in its order and with its asymmetry.
    ``installed_dist_version`` decides outright -- the installed build is the one whose
    resolver actually fills the missing key. ``meta.lastTouchedVersion`` is consulted ONLY
    when it lands at 2026.9.6 or later: that stamp proves a 2026.9.6+ build once SAVED the
    config, so the default is ``"auto"``. A stamp BELOW the threshold proves nothing about
    what is installed now (the user may have upgraded five minutes ago and not re-saved),
    so it answers ``"unknown"``, never ``"off"``.

    ``"off"`` is the one answer that PASSes an otherwise-unset config, so it is only given
    for an installed version shaped like a calendar release (``YYYY.M.P``, three or more
    numeric parts) at or after ``_CODE_MODE_OFF_MEASURED_MIN`` -- the oldest release whose
    resolver was read. Anything else that sorts below 2026.9.6 ("0.0.0", "2026.9", a build
    older than the measured series) is ``"unknown"``: a version string we cannot place on
    the timeline is not evidence of a safe default.

    DELIBERATELY NOT a new value of ``_openclaw_generation`` -- see ``_cross_context_default``
    for why a shared three-way predicate would flip two dozen unrelated call sites.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if installed >= _CODE_MODE_AUTO_DEFAULT_MIN:
            return "auto"
        if len(installed) >= 3 and installed >= _CODE_MODE_OFF_MEASURED_MIN:
            return "off"
        return "unknown"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _CODE_MODE_AUTO_DEFAULT_MIN:
        return "auto"
    return "unknown"


# B350 (C-640): the build that FLIPPED an UNSET gateway.terminal.enabled from off to ON. The
# config path did not move; only the gate line did. Gate lines read out of the cached
# tarballs (npm cache, no network) and, for 2026.9.7, executed in node against the installed
# dist:
#
#   2026.6.9, 6.10, 6.11, 6.34   no `gateway.terminal` string anywhere in dist (feature absent)
#   2026.7.1, 7.1-2, 7.33-7.35   launch-*.js:109,120 `enabled !== true`; :154 `=== true`;
#                                server.impl-*.js:1002 and control-ui-*.js:699 `=== true`;
#                                schema help "when true (default: false)"     (unset = OFF)
#   2026.8.1, 8.2, 9.1 - 9.7     enabled-*.js:3 `config?.gateway?.terminal?.enabled !== false`;
#                                schema help "(default: true) ... set false to opt out"
#                                                                                (unset = ON)
#
# So the flip lies in (2026.7.35, 2026.8.1]. Releases strictly between (2026.7.36 and later,
# any 2026.8.0) were never cached, so the exact build is UNMEASURED and NOT attributed, and
# the 8.1 CHANGELOG carries no line announcing a default change. 2026.7.2 - 7.32 were not
# cached either, and they are NOT assumed off: the two cached 2026.7.2 PRE-releases (beta.5,
# beta.7) already carry the `!== false` gate (unset = ON) while the stable 7.33 - 7.35 read
# off again, so the default was not monotonic and nothing measured says which way an
# uncached 7.2 - 7.32 build goes (owner ruling, 2026-09-30: UNKNOWN, not off). "off" is the
# one answer that PASSes an unset key, so it is given only for the MEASURED stable spans
# below (7.1, incl. 7.1-2, and 7.33 - 7.35); every other build before 8.1 answers
# "unknown", and a pre-release string orders as None and answers "unknown" too.
_TERMINAL_DEFAULT_ON_MIN = (2026, 8, 1)         # first release read with `!== false`
_TERMINAL_OFF_MEASURED_MIN = (2026, 7, 1)       # oldest release read with `=== true`
_TERMINAL_OFF_MEASURED_MAX = (2026, 7, 35)      # newest release read with `=== true`
_TERMINAL_OFF_MEASURED_SPANS = (             # the stable builds actually read off
    ((2026, 7, 1), (2026, 7, 1)),
    ((2026, 7, 33), (2026, 7, 35)),
)


def _terminal_default(ctx) -> str:
    """What does an UNSET ``gateway.terminal.enabled`` mean on the reader's OpenClaw?
    ``"off"`` / ``"on"`` / ``"unknown"``.

    Three answers for the reason ``_code_mode_default`` has three: "we could not see the
    build" is not "the build leaves the terminal off", and collapsing them is how a
    default-ON 2026.8.1+ install reported "the operator terminal is not enabled".

    Sources are ``_cross_context_default``'s, in its order and with its asymmetry.
    ``installed_dist_version`` decides outright -- the installed build is the one whose gate
    runs. ``meta.lastTouchedVersion`` is consulted ONLY when it lands at 2026.8.1 or later:
    that stamp proves an 8.1+ build once SAVED the config, so the default is on. A stamp
    BELOW the threshold proves nothing about what is installed now (the user may have
    upgraded five minutes ago and not re-saved), so it answers ``"unknown"``, never
    ``"off"``. Parsing goes through ``_numeric_version`` (not ``_parse_version``, B-264): a
    pre-release such as 2026.8.1-beta.1 orders as None and lands on ``"unknown"``.

    ``"off"`` is only given for an installed version shaped like a calendar release
    (``YYYY.M.P``, three or more numeric parts) whose first three parts fall inside one of
    ``_TERMINAL_OFF_MEASURED_SPANS`` (2026.7.1 and 2026.7.33 - 2026.7.35, the stable builds
    read off). A build older than the series (the terminal did not exist), an unmeasured
    build (2026.7.2 - 7.32, and the window between 2026.7.35 and 2026.8.1), and a string
    that cannot be placed on the timeline ("0.0.0", "2026.7") are all ``"unknown"``.

    DELIBERATELY NOT a new value of ``_openclaw_generation`` -- see ``_cross_context_default``
    for why a shared three-way predicate would flip two dozen unrelated call sites.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if installed >= _TERMINAL_DEFAULT_ON_MIN:
            return "on"
        if len(installed) >= 3 and any(
                lo <= tuple(installed[:3]) <= hi for lo, hi in _TERMINAL_OFF_MEASURED_SPANS):
            return "off"
        return "unknown"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _TERMINAL_DEFAULT_ON_MIN:
        return "on"
    return "unknown"


# B372 (re-grounded): the build that FLIPPED channels.discord.allowBots and
# channels.slack.allowBots from default-DENY to default-ACCEPT. The config path, the
# `boolean | "mentions"` type and the schema enum did not move, so no path diff sees it.
# The evidence is the vendor's own words, NOT an executed resolver:
#
#   * the channel-root help hint reads "(default: false)" in every release whose hint table
#     was read (2026.7.1-2 through 2026.9.6) and "(default: true)" in 2026.9.7 --
#     `dist/bundled-channel-config-metadata.generated-*.mjs`, Discord and Slack rows;
#   * CHANGELOG.md (2026.9.7): "Discord and Slack: accept bot-authored messages by default
#     when `allowBots` is omitted, still subject to existing access and mention rules
#     (explicit `false` and "mentions" are unchanged)";
#   * the 2026.9.7 docs (`channels/bot-loop-protection`, `channels/slack/access-control`)
#     say the same.
#
# THE RESOLVER IS NOT IN THE TREE. The Discord and Slack channel code ships as the
# out-of-tree `@openclaw/discord` / `@openclaw/slack` packages, so nothing here was executed
# the way `_cross_context_default`'s `enforceCrossContextPolicy` was. Treat this as a
# hint-and-changelog grounding: if a later release moves the default again, the hint text
# is where it will show first. Matrix (hint still "(default: false)"), ClickClack, Feishu
# and GoogleChat state no flipped default and are NOT covered by this constant.
_ALLOW_BOTS_DEFAULT_ALLOW_MIN = (2026, 9, 7)        # unset -> accepted, on Discord and Slack
# The oldest release whose hint was READ ("2026.7.1-2"; the plain 2026.7.1 was not, and
# sorts below it). "deny" is the direction that PASSes, so it is never extrapolated below it.
_ALLOW_BOTS_DENY_MEASURED_MIN = (2026, 7, 1, 2)
# The two channels whose channel-root hint states the flipped default. Nested guild /
# channel / account scopes carry no default statement of their own, so the inheritance from
# the channel root is assumed rather than measured: the check decides on the root scope only.
_ALLOW_BOTS_FLIPPED_CHANNELS = ("discord", "slack")


def _allow_bots_default(ctx) -> str:
    """What does an UNSET ``allowBots`` on a Discord or Slack channel mean on the reader's
    OpenClaw? ``"deny"`` / ``"allow"`` / ``"unknown"``.

    Three answers for the reason ``_cross_context_default`` has three: "we could not see the
    build" is not "the build refuses bot-authored input", and collapsing them is what made
    B372 report a default-accept 2026.9.7+ install as clean.

    Sources are ``_cross_context_default``'s, in its order and with its asymmetry.
    ``installed_dist_version`` decides outright -- the installed build is the one whose
    channel plugin resolves the missing key. ``meta.lastTouchedVersion`` is consulted ONLY
    when it lands at 2026.9.7 or later: that stamp proves a 2026.9.7+ build once SAVED the
    config, so the default is ``"allow"``. A stamp BELOW the threshold proves nothing about
    what is installed now (the user may have upgraded five minutes ago and not re-saved), so
    it answers ``"unknown"``, never ``"deny"``. Parsing goes through ``_numeric_version``
    (not ``_parse_version``, B-264): a pre-release such as 2026.9.7-beta.1 orders as None
    and lands on ``"unknown"``.

    ``"deny"`` is the one answer that PASSes an otherwise-unset channel, so it is only given
    for an installed version shaped like a calendar release (``YYYY.M.P``, three or more
    numeric parts) at or after ``_ALLOW_BOTS_DENY_MEASURED_MIN`` -- the oldest release whose
    hint was read. Anything else that sorts below 2026.9.7 ("0.0.0", "2026.9", a build older
    than the measured series) is ``"unknown"``.

    Grounded on the vendor hint and changelog; the channel resolver is out-of-tree (see the
    comment above ``_ALLOW_BOTS_DEFAULT_ALLOW_MIN``).

    DELIBERATELY NOT a new value of ``_openclaw_generation`` -- see ``_cross_context_default``
    for why a shared three-way predicate would flip two dozen unrelated call sites.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if installed >= _ALLOW_BOTS_DEFAULT_ALLOW_MIN:
            return "allow"
        if len(installed) >= 3 and installed >= _ALLOW_BOTS_DENY_MEASURED_MIN:
            return "deny"
        return "unknown"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _ALLOW_BOTS_DEFAULT_ALLOW_MIN:
        return "allow"
    return "unknown"


# B397: the build that FIRST shipped `gateway.portals` (and its only child,
# `gateway.portals.ingress`) in the root config schema. Grounded against the installed
# dist (openclaw@2026.9.6): `GatewayConfigSchema`, `zod-schema-B-u3AXjg.mjs:992-996`.
# The key is absent from every schema-path walk from 2026.7.1-2 through 2026.9.5
# (`docs/research/openclaw-schema-paths-2026.{7.1-2,8.1,8.2,9.1,9.2,9.3,9.4,9.5}.txt`
# at the workspace root -- a grep for "portal" matches nothing in any of them), so 9.6 is
# the single, consecutive release that added it, the same shape `_CODE_MODE_AUTO_DEFAULT_MIN`
# and `_SYMLINK_KNOB_RETIRED_MIN` already use for a clean one-release jump.
_PORTALS_GROUNDED_MIN = (2026, 9, 6)      # gateway.portals first exists in the schema
_PORTALS_ABSENT_MEASURED_MIN = (2026, 7, 1, 2)  # oldest schema-path walk that was read


def _portal_model_version(ctx) -> str:
    """Does the reader's OpenClaw model portal publishing the way B397 was verified?
    ``"grounded"`` / ``"predates"`` / ``"unknown"``.

    Three answers for the reason ``_code_mode_default`` has three: "we could not see the
    build" is not "the build predates portals", and collapsing them would let an
    unmeasured or future build silently inherit the 2026.9.6 model.

    Sources are ``_code_mode_default``'s, in its order and with its asymmetry.
    ``installed_dist_version`` decides outright -- the installed build is the one whose
    Gateway process actually implements (or lacks) `gateway.portals`.
    ``meta.lastTouchedVersion`` is consulted ONLY when it lands at 2026.9.6 or later: that
    stamp proves a 2026.9.6+ build once SAVED the config, so portal publishing is grounded.
    A stamp BELOW the threshold proves nothing about what is installed now (the user may
    have upgraded five minutes ago and not re-saved), so it answers ``"unknown"``, never
    ``"predates"``.

    ``"predates"`` leads to UNKNOWN, never PASS -- it is only given for a calendar release
    in the MEASURED-ABSENT window (``_PORTALS_ABSENT_MEASURED_MIN`` and above, below
    ``_PORTALS_GROUNDED_MIN``): a build that provably cannot have `gateway.portals` at all
    still cannot tell us how *this* check's model applies, because the check exists to
    describe 2026.9.6's transport/reach behavior, not merely the key's presence. A stamp
    below 2026.9.6 proves nothing about what is installed now, so it is not treated as a
    safe answer either. A pre-release string (e.g. ``2026.9.6-beta.1``) parses to ``None``
    via ``_numeric_version`` (not ``_parse_version``, B-264) and falls through to the
    ``meta.lastTouchedVersion`` stamp, same as every sibling helper in this family.

    DELIBERATELY NOT a new value of ``_openclaw_generation`` -- see ``_cross_context_default``
    for why a shared three-way predicate would flip two dozen unrelated call sites.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        if installed >= _PORTALS_GROUNDED_MIN:
            return "grounded"
        if len(installed) >= 3 and installed >= _PORTALS_ABSENT_MEASURED_MIN:
            return "predates"
        return "unknown"
    stamped = _numeric_version(
        _openclawdist.self_reported_version(getattr(ctx, "config", None)))
    if stamped is not None and stamped >= _PORTALS_GROUNDED_MIN:
        return "grounded"
    return "unknown"


# B382: keys a newer OpenClaw build REMOVED from its strict root config schema, so a file
# that still holds one is rejected by `openclaw config validate` and by every CLI command
# that loads the config, until `openclaw doctor --fix` migrates it.
#
# dotted key -> (replacement key or None when removed outright, first build that rejects it).
# Every entry was MEASURED by executing the installed root schema's `safeParse` (see
# tests/test_f184_retired_key_config_invalid.py, whose local-only oracle re-asks the vendor,
# and tests/test_b700_version_aware_advice.py, which owns the 8.1 and 9.3 subsets). A key the
# vendor still accepts must not be added. Deliberately leaves out the bare `marketplaces`
# root: only the measured leaves are listed. The min build is per key because retirement is
# per build -- eleven keys left in 2026.8.1, the symlink knob left in 2026.9.3.
#
# C-585: the ssrf key's min build (2026.9.1) was correctly SET, but until
# 2026-09-22 only 2026.9.1 itself had actually been EXECUTED (test_b700_version_aware_advice.py's
# REJECTED_BY_2026_9_1, measured 2026-09-04) -- 2026.9.2 and 2026.9.3 were carried on the
# assumption that a retired key stays retired, not on a measurement. Closed by extracting the
# real 2026.9.1/9.2/9.3 tarballs (`npm pack openclaw@<ver> --offline`, read-only, the
# installed dist untouched) and running each one's own zod root schema's
# `safeParse({browser:{ssrfPolicy:{hostnameAllowlist:[]}}})` directly: all three reject it
# with the same `unrecognized_keys@browser.ssrfPolicy` issue 2026.9.1 was measured with (see
# the dated note next to REJECTED_BY_2026_9_1 in test_b700_version_aware_advice.py for the
# full readout). The table's 2026.9.1 floor was already right; 8.x is still unmeasured, so
# the gate's lower bound is unchanged.
#
# C-645 (2026-09-30): `tools.toolSearch.codeTimeoutMs` left in 2026.9.7 ("Tool Search no
# longer executes code"). EXECUTED, not read: the root zod schema's `safeParse` of
# `{tools: {toolSearch: {codeTimeoutMs: 5000}}}` is ACCEPTED by the extracted 2026.9.6
# package and REJECTED (`unrecognized_keys@tools.toolSearch`) by the installed 2026.9.7,
# with a bogus sibling key rejected by both and the live sibling `enabled` accepted by
# both as controls. Only the KEY is listed: the companion retirement of the VALUE
# `tools.toolSearch.mode: "code"` is a value-level rule a key table cannot express.
#
# 2026-10-09: `silentReply.internal` left in 2026.9.8, in two places -- the agent defaults
# and every surface's own block. EXECUTED, not read: the root zod schema's `safeParse` over
# the extracted 2026.9.7 release package (sha512 equal to the registry's) and over the
# installed 2026.9.8. `agents.defaults.silentReply.internal: "allow"` is ACCEPTED by 9.7 and
# REJECTED by 9.8 (`unrecognized_keys@agents.defaults.silentReply[internal]`);
# `surfaces.webchat.silentReply.internal` and `surfaces.telegram.silentReply.internal` the
# same. Controls on both builds: the bare config and the live sibling `silentReply.group` are
# accepted, a bogus sibling (`zzzBogus`) beside it is rejected, and
# `surfaces.zzzNoSuchSurface.silentReply.group` is accepted -- the surface name is free-form,
# which is why the second row is a pattern (one `*` segment, expanded over the keys the file
# really holds by `_present_key_paths`) rather than a list of surface names. 2026.9.9's
# generated config schema lists the same 5,408 paths as 9.8's (path lists compared; the root
# schema was not executed on 9.9). Not added here, measured on the way: `silentReply.direct`
# is rejected by 9.7 and by 9.8 alike, but the build that removed it was not measured (it is
# in no saved schema path list back to 2026.7.1-2), so no min build can be stated for it and
# B382 stays silent about it. The `channels.*.webhook*` paths that left the generated schema
# in 2026.9.7 are not table material: the root schema still ACCEPTS them, and a bogus key
# beside them too (that parent passes unknown keys through at this level).
#
# C-671 (2026-10-11): the four rows `agents.defaults.silentReply.direct`,
# `surfaces.*.silentReply.direct`, `agents.defaults.silentReplyRewrite` and
# `surfaces.*.silentReplyRewrite` carry the build 2026.9.7 as a FLOOR, not the removal build:
# it is the EARLIEST build whose root schema was EXECUTED and rejected each of them (a valid
# value, a live sibling `silentReply.group` / `workspace` accepted, a bogus sibling rejected,
# and a free-form surface name accepted, on the extracted 2026.9.7 release package and on the
# installed 2026.9.9; probed with an object and with a scalar so the verdict is the key, not
# its value type). The four paths are in no saved generated-schema path list back to
# 2026.7.1-2, so the build that actually removed them is older and unmeasured: on a build
# between that unknown build and 2026.9.6 B382 stays silent about them, which is the safe
# direction (quiet, never a false WARN). Owner ruling 2026-10-11; 2026.9.8 itself was not
# re-executed for these four. Because the table follows measurements and not the vendor's
# own retired-path lists (three lists, 111 paths counted on 2026.8.1), a PASS says only that
# none of the keys in this table is present, and its text says exactly that.
_RETIRED_CONFIG_KEYS = {
    "audit.enabled": ("logging.audit.enabled", (2026, 8, 1)),
    "gateway.nodes.allowCommands": ("gateway.nodes.commands.allow", (2026, 8, 1)),
    "gateway.nodes.denyCommands": ("gateway.nodes.commands.deny", (2026, 8, 1)),
    "skills.workshop.autonomous.enabled": ("skills.workshop.autonomous.mode", (2026, 8, 1)),
    "agents.list": ("agents.entries", (2026, 8, 1)),
    "logging.redactSensitive": (None, (2026, 8, 1)),
    "commands.useAccessGroups": (None, (2026, 8, 1)),
    "gateway.controlUi.allowInsecureAuth": (None, (2026, 8, 1)),
    "diagnostics.cacheTrace.filePath": (None, (2026, 8, 1)),
    "marketplaces.feeds": (None, (2026, 8, 1)),
    "marketplaces.sources": (None, (2026, 8, 1)),
    "browser.ssrfPolicy.hostnameAllowlist": ("browser.ssrfPolicy.allowedHostnames",
                                             (2026, 9, 1)),
    "skills.workshop.allowSymlinkTargetWrites": (None, _SYMLINK_KNOB_RETIRED_MIN),
    "tools.toolSearch.codeTimeoutMs": (None, (2026, 9, 7)),
    "agents.defaults.silentReply.internal": (None, (2026, 9, 8)),
    "surfaces.*.silentReply.internal": (None, (2026, 9, 8)),
    # C-671: the build is a measured FLOOR (see the comment above the table), not the removal.
    "agents.defaults.silentReply.direct": (None, (2026, 9, 7)),
    "surfaces.*.silentReply.direct": (None, (2026, 9, 7)),
    "agents.defaults.silentReplyRewrite": (None, (2026, 9, 7)),
    "surfaces.*.silentReplyRewrite": (None, (2026, 9, 7)),
}

# B-1110: the heartbeat keys 2026.11.5 retired, kept BESIDE the measured table above rather than
# in it: the table's rows are plain dotted keys each executed against a build's root schema and
# each paired with a Doctor sample (tests/test_c686_doctor_advice_grounding.py), and two of these
# three are patterns that need `_present_key_paths`'s special segments. Same row shape, same
# version gate, same reader (`_retired_keys_present`). Grounded on the installed 2026.11.5 dist
# (`legacy-config-migrations-*.mjs` LEGACY_HEARTBEAT_CONFIG_RULES, read 2026-11-18): the rules
# name `agents.defaults.heartbeat`, a `heartbeat` on any `agents.entries.<id>` and on any
# `agents.list[]` element, and a channel's `heartbeatVisibility` ("requires `openclaw doctor
# --fix` before startup"). There is no replacement KEY: Doctor moves each heartbeat into the
# state DB's `cron_jobs` table, so the advice is the command, not a path. The special segments
# are expanded by `_present_key_paths`: `@roster` walks `agent_roster` (BOTH roster shapes) and
# `@channel-heartbeat-visibility` mirrors the vendor's own channel rule, including the legacy
# `channels.<p>.heartbeat` visibility object (Feishu's own `heartbeatVisibility` is live).
_HEARTBEAT_CONFIG_RETIRED_MIN = (2026, 11, 5)
_RETIRED_HEARTBEAT_KEYS = {
    "agents.defaults.heartbeat": (None, _HEARTBEAT_CONFIG_RETIRED_MIN),
    "agents.@roster.heartbeat": (None, _HEARTBEAT_CONFIG_RETIRED_MIN),
    "channels.@channel-heartbeat-visibility": (None, _HEARTBEAT_CONFIG_RETIRED_MIN),
}
# Measured 2026-11-18 with the installed 2026.11.5 CLI against a throwaway config (HOME,
# OPENCLAW_HOME, OPENCLAW_STATE_DIR and OPENCLAW_CONFIG_PATH all in a temp dir): `openclaw config
# validate` exits 1, "Unrecognized key" / "must not have additional properties", for
# agents.defaults.heartbeat, agents.entries.<id>.heartbeat, channels.telegram.heartbeatVisibility
# and channels.telegram.heartbeat; for agents.list[] it says "agents.list moved to keyed
# agents.entries. Run openclaw doctor --fix" (the retired-roster row already says so). A bare
# `{"gateway": {"port": 1}}` control validates, a bogus root key is rejected -- so B382's "the
# strict schema rejects the file" detail is true for every heartbeat row.


def _heartbeat_config_retired(ctx) -> bool:
    """True only when the INSTALLED build is known to be 2026.11.5 or later, which removed the
    heartbeat config (B-1110). An unknown build answers False and keeps the older advice."""
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    return installed is not None and installed >= _HEARTBEAT_CONFIG_RETIRED_MIN

# C-645: 2026.9.7 removed the boot-time config self-heal. Through 2026.9.6 the gateway's
# pre-bootstrap step ran `resolveStartupConfigSnapshot`, repaired a config the strict schema
# rejected IN MEMORY (the same migrations `openclaw doctor` applies) and booted with the
# result. From 2026.9.7 that function is declared nowhere: startup validates the current
# config WITHOUT rewriting legacy keys, an invalid one is left unchanged and the gateway
# stops (exit 78) with the `openclaw doctor --fix` hint. Read from the 2026.9.7 dist
# (`startup-config-preflight-*.mjs`: "legacy imports and repair receipts belong to Doctor";
# `config-guard-*.mjs`: exit 78 plus the doctor --fix hint) and consistent with its bundled
# docs/gateway/doctor/config-migrations.md ("run Doctor before using legacy inputs"), NOT
# executed end to end (no gateway was started against a legacy file). What still
# exists is Doctor's own preflight repair (`planAutomaticConfigRepair`), which declines a
# config that uses $include (`canPlanAutomaticConfigRepair`, called
# `admitAutomaticConfigRepairSnapshot` through 2026.9.9; the include clauses are unchanged,
# the gate gained two others in 2026.10.1).
_STARTUP_REPAIR_REMOVED_MIN = (2026, 9, 7)


def _startup_repair_removed(ctx) -> bool:
    """True only when the INSTALLED build is known to have dropped the boot-time self-heal.

    Reads ONLY ``ctx.installed_dist_version`` (the build that will actually start the
    config), and answers False for an unknown or pre-release build: "we could not see the
    build" keeps the pre-9.7 wording rather than asserting a fact about a build nobody
    read. ``meta.lastTouchedVersion`` is deliberately NOT consulted -- it names the build
    that last SAVED the file, and a downgrade since would make "the gateway refuses to
    start" false for the reader.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    return installed is not None and installed >= _STARTUP_REPAIR_REMOVED_MIN


# C-645, B38 / RISK-05 / RISK-15 (Dave, 2026-09-30: KEEP FAIL, version-aware wording).
# The legacy flat `browser.ssrfPolicy.allowPrivateNetwork` alias is still a live SSRF bypass
# on 2026.9.6 and earlier (the boot-time self-heal folds it into dangerouslyAllowPrivateNetwork
# in memory), so those builds keep their original wording untouched. On 2026.9.7 and later it
# is not live -- the strict schema rejects the key (EXECUTED: `unrecognized_keys@
# browser.ssrfPolicy` on 2026.9.6 and 2026.9.7 alike) and nothing at startup repairs it, so
# the gateway stops -- but it is one Doctor run from live: Doctor's migration
# (`doctor-config-flow-*.mjs`, "Moved browser.ssrfPolicy.allowPrivateNetwork ->
# dangerouslyAllowPrivateNetwork") sets the canonical key to `legacy === true || current ===
# true`, so a true legacy value wins even over an explicit `dangerouslyAllowPrivateNetwork:
# false`. The verdict is unchanged (FAIL); only the sentences that would otherwise assert
# "the browser can reach internal IPs today" are corrected. The strings live HERE, once, so
# B38, RISK-05 and RISK-15 cannot drift apart.
_LEGACY_SSRF_ALIAS_970_FACT = (
    "On OpenClaw 2026.9.7 and later the gateway will not start while the retired "
    "browser.ssrfPolicy.allowPrivateNetwork key is present, and 'openclaw doctor --fix' "
    "would migrate a true value into browser.ssrfPolicy.dangerouslyAllowPrivateNetwork=true "
    "(even when that key is false), which is a live SSRF bypass"
)
_LEGACY_SSRF_ALIAS_970_ORDER = (
    "Remove browser.ssrfPolicy.allowPrivateNetwork (or set it to false) BEFORE running "
    "'openclaw doctor --fix'."
)

# C-686 (OpenClaw 2026.10.1): Doctor no longer migrates formats written before July 2026.
# EXECUTED on the installed 2026.10.2, not read: `findRetiredConfigUpgradeRequirement` names
# `browser.ssrfPolicy.allowPrivateNetwork` (and `plugins.installs`, `silentReply.direct`,
# `silentReplyRewrite`), so `openclaw doctor --fix` and `openclaw update` STOP on a config
# that holds one and tell the user to install a bridge release first; and
# `applyLegacyDoctorMigrations` over that key returns no change at all (the migration that
# folded it into dangerouslyAllowPrivateNetwork is gone from the dist). The 2026.9.7-2026.9.9
# sentence above ("'openclaw doctor --fix' would migrate a true value ...") is therefore false
# for an installed 2026.10.1 or later, and `_LEGACY_SSRF_ALIAS_1010_*` replace it on those
# builds ONLY (the installed build; an unknown or older build keeps the 2026.9.7 text, which
# is a fact about the builds that text names). The key is the vendor's own, so the bridge
# release is `retiredformats.BRIDGE_DEFAULT`; a config that also holds a Discord voice or
# guild-channel key is told 2026.9.7 instead, which the sentence discloses.
_DOCTOR_REFUSES_RETIRED_MIN = (2026, 10, 1)

#: The release the vendor tells the user to install first for a RETIRED STATE FILE (cron
#: `jobs.json`, `jobs-state.json`, `runs/*.jsonl`; `credentials/auth-profiles/<32-hex>.json`
#: OAuth sidecars; `delivery-queue/*.json`; the legacy plugin install index). Config keys
#: name `retiredformats.BRIDGE_DEFAULT` / `BRIDGE_DISCORD` instead. Pinned against the
#: vendor's `RetiredStateFormatError` message by tests/test_c686_doctor_advice_grounding.py.
_RETIRED_STATE_BRIDGE_VERSION = "2026.9.7"

#: C-805: from 2026.11.5 a retired STATE file is no longer a stop. EXECUTED on the installed
#: 2026.11.6 (tests/test_c686_doctor_advice_grounding.py): `assertNoRetiredStateFiles` still
#: throws `RetiredStateFormatError` for cron state, referenced OAuth sidecars and JSON delivery
#: queues, but its message no longer names a bridge release - it says 'The files were left
#: unchanged. Run "openclaw doctor --fix" to migrate or archive them, then retry.' The legacy
#: plugin install index message says the same ("Run openclaw doctor --fix to archive ...").
#: Retired CONFIG keys are unchanged: the finder still makes Doctor refuse the config.
_DOCTOR_MIGRATES_RETIRED_STATE_MIN = (2026, 11, 5)

_LEGACY_SSRF_ALIAS_1010_FACT = (
    "On OpenClaw 2026.10.1 and later 'openclaw doctor --fix' and 'openclaw update' refuse a "
    "config that holds the retired browser.ssrfPolicy.allowPrivateNetwork key until it is "
    f"removed by hand; OpenClaw's own message names OpenClaw {_retiredformats.BRIDGE_DEFAULT} "
    f"as the bridge release to install first ({_retiredformats.BRIDGE_DISCORD} when the "
    "config also holds a retired Discord voice or guild-channel key)"
)
_LEGACY_SSRF_ALIAS_1010_ORDER = (
    "Delete browser.ssrfPolicy.allowPrivateNetwork by hand (or set it to false); if you "
    "take OpenClaw's bridge-release route instead, do that BEFORE running 'openclaw "
    "doctor --fix' there."
)
# EXECUTED on 2026.10.2 (`resolveBrowserConfig`, tests/test_c686_doctor_advice_grounding.py):
# `{ssrfPolicy: {allowPrivateNetwork: true}}` resolves to `{}` -- the installed browser policy
# no longer reads the alias at all, while `dangerouslyAllowPrivateNetwork: true` still
# resolves to itself. So on this build the alias alone opens nothing; the FAIL records a stale
# request for private-network access that would become live if the key were carried into
# `dangerouslyAllowPrivateNetwork`. Nothing here says who would carry it, nor that the gateway
# refuses to start (no gateway-start importer of the retired list was found).
_LEGACY_SSRF_ALIAS_1010_INERT = (
    "the installed OpenClaw's browser policy ignores this alias, so on its own it does not "
    "open private-network access on this build, but it is a stale request that would let "
    "the agent browser reach internal/metadata IPs (169.254.169.254 cloud-credential theft) "
    "if it were carried into browser.ssrfPolicy.dangerouslyAllowPrivateNetwork"
)

#: Appended to the `fix` of every piece of Doctor advice that is true per key (the key IS
#: migrated or removed by `openclaw doctor --fix`) but that Doctor will not reach on a build
#: that refuses the WHOLE config while any retired key or state file is present.
_DOCTOR_WHOLE_CONFIG_HEDGE = (
    "On OpenClaw 2026.10.1 and later Doctor refuses the whole config while any retired "
    "pre-July-2026 key or state file is present, so if `openclaw doctor --fix` stops with a "
    "message that names a release to install first, follow that message or delete the key "
    "by hand."
)


def _doctor_refuses_retired_formats(ctx) -> bool:
    """True only when the INSTALLED build is known to be OpenClaw 2026.10.1 or later, whose
    Doctor and ``openclaw update`` refuse a config or state tree that holds a pre-July-2026
    format (``retiredformats.find_retired`` for the config keys, ``RetiredStateFormatError``
    for state files) instead of migrating it.

    Reads ONLY ``ctx.installed_dist_version`` (the Doctor that will actually run), and
    answers False for an unknown or pre-release build, exactly like
    ``_startup_repair_removed``: a reader whose build we did not see keeps the earlier text.
    The caller decides whether that earlier text needs a hedge; this predicate does not
    know the key.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    return installed is not None and installed >= _DOCTOR_REFUSES_RETIRED_MIN


def _doctor_migrates_retired_state(ctx) -> bool:
    """True only when the INSTALLED build is known to be 2026.11.5 or later, whose Doctor
    migrates or archives a retired STATE file instead of refusing over it (config keys are
    still refused; see `_DOCTOR_MIGRATES_RETIRED_STATE_MIN`). Same reading rule as
    `_doctor_refuses_retired_formats`: an unknown or pre-release build answers False."""
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    return installed is not None and installed >= _DOCTOR_MIGRATES_RETIRED_STATE_MIN


def _legacy_ssrf_alias_fact(ctx) -> str:
    """The build-correct sentence about what Doctor does with the retired SSRF alias."""
    return (_LEGACY_SSRF_ALIAS_1010_FACT if _doctor_refuses_retired_formats(ctx)
            else _LEGACY_SSRF_ALIAS_970_FACT)


def _legacy_ssrf_alias_order(ctx) -> str:
    """The build-correct "remove it first" step for the retired SSRF alias."""
    return (_LEGACY_SSRF_ALIAS_1010_ORDER if _doctor_refuses_retired_formats(ctx)
            else _LEGACY_SSRF_ALIAS_970_ORDER)


def _legacy_ssrf_alias_consequence(ctx, canonical_true: bool) -> str:
    """The clause B38's evidence puts after the Doctor sentence for the retired alias.

    Through 2026.10.0 (and on an unknown build) it is the original "once migrated" clause,
    byte for byte. From 2026.10.1 the alias is inert on its own (``_LEGACY_SSRF_ALIAS_1010_INERT``);
    when the canonical flag is ALSO ``true`` the reach is real regardless, and says so.
    """
    if not _doctor_refuses_retired_formats(ctx):
        return ("; once migrated, the agent browser can reach internal/metadata IPs "
                "(169.254.169.254 cloud-credential theft)")
    if canonical_true:
        return ("; dangerouslyAllowPrivateNetwork=true also lets the agent browser reach "
                "internal/metadata IPs (169.254.169.254 cloud-credential theft)")
    return f"; {_LEGACY_SSRF_ALIAS_1010_INERT}"


def _doctor_whole_config_hedge(ctx) -> str:
    """``_DOCTOR_WHOLE_CONFIG_HEDGE`` on an installed 2026.10.1 or later, else ``""``."""
    return _DOCTOR_WHOLE_CONFIG_HEDGE if _doctor_refuses_retired_formats(ctx) else ""


def _legacy_ssrf_alias_startup_blocked(ctx, cfg) -> bool:
    """True when the legacy alias is literally ``true`` AND the installed build is known to
    refuse it at startup (``_startup_repair_removed``).

    ``is True`` -- not truthiness -- to match B38's own gate: no JS value other than the
    boolean satisfies the runtime's ``=== true``. An unknown or pre-release build answers
    False, so the pre-2026.9.7 wording is kept exactly for every reader whose build we did
    not read.
    """
    return (dig(cfg, "browser.ssrfPolicy.allowPrivateNetwork") is True
            and _startup_repair_removed(ctx))


def _has_key_path(cfg, dotted: str) -> bool:
    """Structural presence of a dotted key: walks dicts with ``in``, any value counts
    (``false`` and ``null`` included), and a non-dict intermediate ends the walk."""
    node = cfg
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return True


_HEARTBEAT_VISIBILITY_KEYS = ("showOk", "showAlerts", "useIndicator")


def _channel_heartbeat_visibility_paths(cfg) -> "list[str]":
    """Channel heartbeat-visibility keys the installed 2026.11.5 retired, as concrete paths.

    A line-for-line mirror of the vendor's channel rule (``LEGACY_HEARTBEAT_CONFIG_RULES``,
    ``legacy-config-migrations-*.mjs:3974-3985``, and ``selectLegacyHeartbeatVisibility``,
    ``channel-legacy-config-migrate-*.mjs:33-48``). For ``channels.<p>`` (``channels.defaults``
    is just a provider named ``defaults``) and for each ``channels.<p>.accounts.<id>`` a block
    counts when either:

    * the selector finds a key -- ``heartbeatVisibility`` (any value, ``null`` included) for
      every provider but Feishu, which owns a live ``heartbeatVisibility`` of its own
      (``visibility`` / ``intervalMs``) and is selected only when the value is an object that
      carries a shared visibility field (``showOk`` / ``showAlerts`` / ``useIndicator``); for
      Feishu the legacy ``heartbeat`` key is tried second, under the same condition; or
    * the legacy ``heartbeat`` object holds ONLY shared visibility fields (an empty one counts
      for ``channels.defaults`` alone). Any other key in it is a transport setting, which the
      vendor says is NOT retired.

    The account level uses the provider's name for the Feishu carve-out and never the
    empty-object allowance, exactly as the vendor's closure does.
    """
    channels = cfg.get("channels") if isinstance(cfg, dict) else None
    if not isinstance(channels, dict):
        return []

    def owned(value) -> bool:
        return isinstance(value, dict) and any(k in value for k in _HEARTBEAT_VISIBILITY_KEYS)

    def retired_key(provider: str, block: dict, allow_empty: bool) -> "str | None":
        for key in ("heartbeatVisibility", "heartbeat") if provider == "feishu" \
                else ("heartbeatVisibility",):
            if key not in block:
                continue
            if provider == "feishu" and not owned(block[key]):
                continue
            return key
        legacy = block.get("heartbeat")
        if isinstance(legacy, dict) and (allow_empty or legacy) \
                and all(k in _HEARTBEAT_VISIBILITY_KEYS for k in legacy):
            return "heartbeat"
        return None

    out = []
    for provider, block in channels.items():
        if not isinstance(provider, str) or not isinstance(block, dict):
            continue
        key = retired_key(provider, block, provider == "defaults")
        if key:
            out.append(f"channels.{provider}.{key}")
        accounts = block.get("accounts")
        if isinstance(accounts, dict):
            for acct, ablock in accounts.items():
                if isinstance(acct, str) and isinstance(ablock, dict):
                    akey = retired_key(provider, ablock, False)
                    if akey:
                        out.append(f"channels.{provider}.accounts.{acct}.{akey}")
    return sorted(out)


def _roster_key_paths(cfg, key: str) -> "list[str]":
    """``key`` on every per-agent entry of BOTH roster shapes, each checked on its own.

    The vendor's rules look at ``agents.entries`` (a record) and ``agents.list`` (an array)
    independently (``legacy-config-migrations-*.mjs:3964-3973``), so a config that holds both
    is walked as both -- ``agent_roster`` would pick ``entries`` and never look at ``list``.
    A key counts when it is PRESENT (the vendor's ``!== undefined``), ``null`` included.
    """
    agents = cfg.get("agents") if isinstance(cfg, dict) else None
    if not isinstance(agents, dict):
        return []
    out = []
    entries = agents.get("entries")
    if isinstance(entries, dict):
        out += [f"agents.entries.{k}.{key}" for k, v in entries.items()
                if isinstance(k, str) and isinstance(v, dict) and key in v]
    lst = agents.get("list")
    if isinstance(lst, list):
        out += [f"agents.list[{i}].{key}" for i, v in enumerate(lst)
                if isinstance(v, dict) and key in v]
    return sorted(out)


def _present_key_paths(cfg, dotted: str) -> "list[str]":
    """The concrete dotted paths of ``dotted`` that ``cfg`` holds, sorted.

    A path with no ``*`` segment is exactly ``_has_key_path``: ``[dotted]`` when present, else
    ``[]``. A segment that is exactly ``*`` stands for every key of the dict at that level
    (a free-form name such as a surface), and is replaced by each real key, so the paths
    returned name keys the file really holds -- never the pattern. A ``*`` over anything but
    a dict (a list, a scalar, ``null``) finds nothing; ``a*`` or ``*a`` is a literal key
    name, and a literal key named ``*`` is an ordinary key like any other.
    """
    parts = dotted.split(".")
    if parts[:2] == ["agents", "@roster"] and len(parts) == 3:
        # B-1110: a key on every declared agent, from BOTH roster shapes independently; the
        # path is the entry's own label (`agents.entries.main.heartbeat` / `agents.list[0]...`).
        return _roster_key_paths(cfg, parts[2])
    if dotted == "channels.@channel-heartbeat-visibility":
        return _channel_heartbeat_visibility_paths(cfg)
    if "*" not in parts:
        return [dotted] if _has_key_path(cfg, dotted) else []
    live = [([], cfg)]
    for part in parts:
        nxt = []
        for trail, node in live:
            if not isinstance(node, dict):
                continue
            names = list(node) if part == "*" else [part] if part in node else []
            nxt.extend((trail + [name], node[name]) for name in names)
        live = nxt
    return sorted(".".join(trail) for trail, _node in live)


def _retired_keys_present(ctx) -> "list[tuple[str, str | None]]":
    """Retired keys (with replacement) that the config holds AND the installed build rejects.

    Reads ONLY ``ctx.installed_dist_version``. ``meta.lastTouchedVersion`` is never
    consulted: it records which build last SAVED the file, and a user who downgraded since
    would be told the file is invalid on a build that still reads every key. An unknown
    installed build returns ``[]`` -- silence, not a guess.

    C-577 (F-184 hand-off): does a retired key behave differently when it lives inside an
    ``$include``d fragment instead of directly in ``openclaw.json``, and does this helper
    need to be told an ``$include`` is present? Reproduced against the installed 2026.9.5
    dist, both live and by source:

    * ``ctx.config`` (read above) is what ``collector.collect()`` gets back from
      ``configloader.load_openclaw_config()`` -- already the fully ``$include``-resolved,
      deep-merged dict, never the raw root file. So ``_present_key_paths`` sees a retired key
      exactly the same way whether it sits in ``openclaw.json`` or in an included fragment;
      there is nothing for a presence flag to add here.
    * Confirmed live against the installed CLI too: a retired key placed directly in
      ``openclaw.json`` and the same key moved into an ``$include``d fragment both make
      `openclaw config validate` report the file invalid with the same
      `Unrecognized key` message -- the only difference is the vendor drops the
      `openclaw.json:<line>` citation prefix when the key resolves from a fragment, which
      is cosmetic (a *where*, never a *whether*). That is the schema-validity claim B382
      actually makes, and it is untouched by the file's shape either way.
    * There WAS a real, reproduced ``$include`` asymmetry on builds through 2026.9.6, at a
      layer B382 explicitly disclaims: OpenClaw's own silent STARTUP self-heal. On those
      builds `admitAutomaticConfigRepairSnapshot` (then `automatic-startup-config-repair-*.mjs`;
      the name survived to 2026.9.9)
      -- wired into the real `gateway run` bootstrap path (`pre-bootstrap-*.mjs`) via
      `resolveStartupConfigSnapshot` -- refused to engage whenever
      `containsConfigIncludeDirective(snapshot.parsed)` was true or any include was actually
      resolved, so a plain `openclaw.json` with a retired key was silently auto-migrated in
      memory and the gateway started anyway, while the identical key behind an ``$include``
      left the gateway blocked on the same invalid config `config validate` reports. That
      grounded the pre-9.7 `fix` text: "a config that uses $include may be refused
      automatic repair, so run the command explicitly".
    * C-645: that startup self-heal is GONE from 2026.9.7 (see
      ``_STARTUP_REPAIR_REMOVED_MIN``). Startup no longer repairs legacy keys for any
      config, ``$include`` or not; the only repair left is Doctor's own preflight
      (`planAutomaticConfigRepair`, called from `doctor-config-flow-*.mjs`), which still
      declines a config that uses ``$include`` (`admitAutomaticConfigRepairSnapshot` through
      2026.9.9, `canPlanAutomaticConfigRepair` from 2026.10.1; the include clauses are the
      same, now in `automatic-config-repair-*.mjs`). So on 2026.9.7 and later the `fix` text
      says that startup does not repair a legacy file (only Doctor does, so a restart will
      not fix it), and keeps an ``$include`` caveat scoped to Doctor's automatic repair. Both remain facts about the GATEWAY/Doctor, which
      B382's own docstring disclaims making any claim about, so neither changes a verdict
      here. See ``tests/test_f184_retired_key_config_invalid.py`` for the
      ``$include``-invariance regression and the dist-grounding pin.

    Decision: no ``$include``-presence field is added to ``Context``. A separate, unstarted
    piece of work also touches ``collector.py``, but in the skill-content language-routing
    section (`_file_language`/prose-declared interpreters, ~L2995-3020) -- a different part
    of the module from config loading, so there is no field or line to actually collide on.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    cfg = getattr(ctx, "config", None)
    if installed is None or not isinstance(cfg, dict):
        return []
    # A row with a `*` segment yields one entry per concrete path the file holds (so the
    # finding names `surfaces.telegram.silentReply.internal`, never `surfaces.*...`); every
    # other row yields exactly `(key, repl)` when present, as before.
    return [(path, repl)
            for table in (_RETIRED_CONFIG_KEYS, _RETIRED_HEARTBEAT_KEYS)
            for key, (repl, min_build) in table.items()
            if installed >= min_build for path in _present_key_paths(cfg, key)]


def _has_heartbeat_cfg(cfg: dict) -> bool:
    """Autonomous heartbeat configured at agents.defaults or any per-agent entry.

    Config only: correct for OpenClaw <= 2026.11.4. From 2026.11.5 Doctor moves each heartbeat
    into the state DB's ``cron_jobs`` table (B-1110) -- ``_scheduled_actor_source`` reads that.
    """
    if dig(cfg, "agents.defaults.heartbeat"):
        return True
    # B-699: agents.entries as well as agents.list
    return any(dig(a.entry, "heartbeat") for a in agent_roster(cfg))


# B-1110 round 2: the plugin-managed memory-core "dreaming" job is an enabled `agentTurn` row on
# every install that has dreaming on, but its message is a sentinel the plugin's own
# `before_agent_reply` hook intercepts: `extensions/memory-core/index.js:526-545` returns early
# unless the trigger is `heartbeat`/`cron` and `includesSystemEventToken(cleanedBody, SENTINEL)`
# (`dreaming-shared-*.mjs:13-22`: both sides trimmed, whole-string equal, or one trimmed line
# equal after an optional `[cron:...]` prefix), then runs `runShortTermDreamingPromotion`, whose
# every return is `{handled: true}` (index.js:190-216, 390) -- the model never sees the turn.
# Only a message that equals the sentinel EXACTLY (after the trim) is excluded: such a row can
# only ever be intercepted, so excluding it is sound even if someone else wrote it, while any
# extra text keeps the row a real actor. Deliberately narrower than the vendor's per-line match,
# and NOT keyed on the declarationKey. Caveat: with the plugin absent the bare token would reach
# the model as plain text -- it carries no instruction, so that is not an actor.
_MEMORY_DREAMING_SENTINEL = "__openclaw_memory_core_short_term_promotion_dream__"

# Cron payload kinds, grounded on the installed 2026.11.5 dist. `jobs-validation-*.mjs:40-49`:
# the kinds are agentTurn / systemEvent / script / command. `service-CYHZSFSC.mjs:2051-2088`
# (`executeMainSessionCronJob`) and :2462-2464 (`executionKind: ... "agent"` for agentTurn and
# systemEvent, "command" for command) show the first two run an AGENT session; `script` (:2021)
# and `command` (:2098) run headless host code with no agent and no approval gate. So the
# agent-actor readers (B17, RISK-14, RISK-17) count agentTurn + systemEvent, RISK-18's heartbeat
# leg only agentTurn (the shape Doctor gives a migrated heartbeat), and the approval-bypass
# `cron` actor any kind.
_AGENT_RUNNING_CRON_KINDS = ("agentTurn", "systemEvent")


def _cron_scheduler_enabled(ctx) -> bool:
    """False only when the config switches the cron scheduler off (``cron.enabled: false``):
    OpenClaw reads ``cron?.enabled ?? true`` (`local-service-*.mjs:19`) and a disabled scheduler
    runs no job (`service-CYHZSFSC.mjs:937-940` on 2026.11.5), so no row is a live actor then."""
    return dig(ctx.config, "cron.enabled") is not False


def _enabled_cron_job_rows(ctx) -> "list[dict]":
    """Job rows of the state-DB cron store that are positive evidence of a live scheduled actor.

    B-1110. Only a row whose ``enabled`` is literally ``True`` counts (a disabled row, or one
    whose flag the store left ``null``, never does; a fired one-shot ``at`` job is disabled by
    the runtime, `timer-outcomes-*.mjs:194-196`, so it is already out). The read must also be
    LIVE: a store that could not be parsed (``cron_parse_error``) and a legacy ``jobs.json``
    shadowing live SQLite rows (``cron_store_shadowed``, definitions the runtime does not
    execute) yield no evidence at all, and so does a config with the scheduler switched off.
    A read that hit the row cap (``cron_jobs_truncated``) still counts the enabled rows it DID
    read: they are positive evidence, and dropping them would be a false negative. The
    memory-core dreaming sentinel row is excluded (see ``_MEMORY_DREAMING_SENTINEL``). None of
    these ever means "absent" -- a caller that finds no row falls back to the config.
    """
    if getattr(ctx, "cron_parse_error", False) or getattr(ctx, "cron_store_shadowed", False):
        return []
    rows = getattr(ctx, "cron_jobs", None)
    if not isinstance(rows, list) or not _cron_scheduler_enabled(ctx):
        return []
    return [j for j in rows if isinstance(j, dict) and j.get("enabled") is True
            and not (isinstance(j.get("payload_message"), str)
                     and j["payload_message"].strip() == _MEMORY_DREAMING_SENTINEL)]


def _agent_cron_job_rows(ctx) -> "list[dict]":
    """The ``_enabled_cron_job_rows`` that run an agent turn (``_AGENT_RUNNING_CRON_KINDS``)."""
    return [j for j in _enabled_cron_job_rows(ctx)
            if j.get("payload_kind") in _AGENT_RUNNING_CRON_KINDS]


def _scheduled_actor_source(ctx, include_cron_config: bool = True) -> "str | None":
    """Where the evidence of an unattended (scheduled) actor came from, else ``None``.

    ``"cron"`` -- a top-level ``cron`` config key (skipped when ``include_cron_config`` is
    False, for a reader that only ever meant the heartbeat); ``"heartbeat"`` -- a heartbeat
    in the config (``agents.defaults`` or any per-agent entry, either roster shape);
    ``"cron_jobs"`` -- an enabled agent-turn row in the state DB's ``cron_jobs`` table, which is where
    OpenClaw 2026.11.5's Doctor moves every heartbeat. Config evidence wins, so a config that
    produced a finding before keeps the wording it had.
    """
    cfg = ctx.config
    if include_cron_config and dig(cfg, "cron"):
        return "cron"
    if _has_heartbeat_cfg(cfg):
        return "heartbeat"
    if _agent_cron_job_rows(ctx):
        return "cron_jobs"
    return None


def _has_scheduled_actor(ctx, include_cron_config: bool = True) -> bool:
    """True when the agent runs unattended: heartbeat config, top-level ``cron`` config, or an
    enabled state-DB cron job (B-1110). See ``_scheduled_actor_source`` / ``_enabled_cron_job_rows``."""
    return _scheduled_actor_source(ctx, include_cron_config) is not None


def _has_enabled_agent_turn_job(ctx) -> bool:
    """True when an enabled state-DB cron job runs an agent turn (``payload.kind: "agentTurn"``)
    -- the shape Doctor gives a migrated heartbeat (B-1110). Same evidence rules as
    ``_enabled_cron_job_rows``."""
    return any(j.get("payload_kind") == "agentTurn" for j in _enabled_cron_job_rows(ctx))


def _meta(cid: str):
    return BY_ID[cid]


# B-228: openclaw.json present but unparseable/unreadable (ctx.config_parse_error, B-166)
# makes the collector fall back to ctx.config = {} - a check that reads ctx.config /
# dig(ctx.config, ...) with no other guard then sees an empty-but-VALID-looking config and
# emits an affirmative "clean" PASS it never actually earned (GR#4: report UNKNOWN, not a
# fake PASS/FAIL, when a check genuinely can't determine state). This is a per-check
# OPT-IN guard, not an engine-wide blanket: only a check whose verdict is primarily
# CONFIG-content-derived should call it. A check whose primary evidence is bootstrap/
# skills/host/trajectory data must not call this - it would suppress a real, config-
# independent finding that has nothing to do with openclaw.json parsing. For a check that
# mixes config-derived evidence with an independent non-config signal (e.g. B1's bootstrap-
# file secret scan, B11's file-permission check), call this immediately before the check's
# own terminal "clean" verdict rather than at the top of the function, so the independent
# signal still gets a chance to FAIL/WARN on its own merits.
# ---------------------------------------------------------------------------------------
# Docker-bind semantics, moved DOWN from risk.py (B-673).
#
# These three carry four C-135 rounds between them and were the only correct model of
# `sandbox.docker.binds` in the tree -- but they lived in risk.py, which is Layer 3, so the
# Layer-2 checks that need the same answer could not import them and grew cruder copies
# instead. `checks/_config.py::_peragent_sandbox_evidence` had neither the scope gate nor the
# `:ro` narrowing and produced two false FAILs because of it.
#
# Moved rather than copied, deliberately: a fourth independently-drifting copy is the disease,
# not the cure. `risk.py` now imports these from here, so there is one implementation and one
# place a future C-135 round has to land.
#
# C-454: even after that move, the raw `sandbox.docker.binds` NORMALIZATION
# step (dict->get->str/list-coercion, fail-closed on a malformed shape) was still
# duplicated FOUR times: `_sandbox_has_writable_bind` below, `_peragent_sandbox_evidence`
# and `check_sandbox`'s defaults-level block (both `checks/_config.py`), and RISK-16's
# `_host_reaching_bind` (`risk.py`) -- exactly the divergence class B-673 already fixed
# for `_bind_mode_is_ro`/`_resolve_sandbox_scope`, recurring one field over. Extracted as
# `_sandbox_docker_binds` (below) and `_bind_mentions_docker_sock` -- NORMALIZATION and the
# docker.sock label only, never the mode-aware "does this defeat containment" JUDGMENT,
# which B4 and RISK-12 correctly answer differently and must go on answering differently:
# B4 reports ANY declared bind (its own remediation says "drop host and docker.sock binds"
# with no mode qualifier, and `test_b673_peragent_bind_scope.py::
# test_the_ro_helper_is_not_wired_into_this_check` pins that `_bind_mode_is_ro` must never
# reach it), while RISK-12 (a write/tamper chain) only counts a bind that is NOT verifiably
# `:ro`. A first attempt at sharing `_bind_mode_is_ro` itself into B4 was tried and
# RETRACTED for exactly this reason (see `_peragent_sandbox_evidence`'s own C-135 note) --
# merging the JUDGMENT would repeat that mistake one field over; only the PARSING is safe
# to share.
# ---------------------------------------------------------------------------------------


def _sandbox_docker_binds(sandbox: dict) -> "list | None":
    """Normalize `sandbox.docker.binds` (real schema: a bind-spec string, or a list of
    them) to a plain `list[str]`. The SINGLE reader of this field's raw shape - every
    check/risk-path consumer below calls this instead of its own `.get("docker")` /
    `.get("binds")` / isinstance chain, so a future consumer cannot re-diverge on the
    normalization step the way B-673 already found four independent copies of.

    Returns:
      * `[]` - no `docker` key, or `docker` is a dict with no (or a falsy) `binds` key.
        The ordinary "nothing declared" case.
      * `list[str]` - `binds` is a string (wrapped as a 1-element list) or a list
        (each entry coerced with `str()`, matching every caller's own prior handling).
      * `None` - the shape is malformed/unparseable: `docker` is present but not a
        dict, or `binds` is present but neither a string nor a list. Distinct from
        `[]` so a caller that must fail closed on ambiguity (`_sandbox_has_writable_bind`)
        can do so, while a caller that only wants evidence text (B4) can choose its own
        policy for "present but unparseable" instead of losing the distinction entirely.
    """
    docker = sandbox.get("docker") if isinstance(sandbox, dict) else None
    if docker is None:
        return []
    if not isinstance(docker, dict):
        return None
    binds = docker.get("binds")
    if not binds:
        return []
    if isinstance(binds, str):
        return [binds]
    if isinstance(binds, list):
        return [str(b) for b in binds]
    return None


def _sandbox_browser_binds(sandbox: dict) -> "list | None":
    """Normalize `sandbox.browser.binds` -- same real schema as `sandbox.docker.binds`
    (a bind-spec string, or a list of them) -- to a plain `list[str]`. Mirrors
    `_sandbox_docker_binds` exactly, one field over; see that function's docstring
    for the `[]` vs `list[str]` vs `None` return contract.

    B-641: ``resolveSandboxBrowserConfig`` (dist/config-Bo2B3kKQ.mjs:85-103,
    installed OpenClaw 2026.9.5) is a SECOND, distinct bind surface with the
    identical shape and resolution semantics as ``docker.binds``: global+agent are
    CONCATENATED (``binds = [...globalBrowser?.binds ?? [], ...agentBrowser?.binds
    ?? []]``, :95-96) and the agent leg is discarded entirely under ``scope:
    "shared"`` (``agentBrowser = params.scope === "shared" ? void 0 :
    params.agentBrowser``, :86 -- the SAME ``scope`` value ``_resolve_sandbox_scope``
    already computes for ``docker.binds``, since both are read off the one per-agent
    ``sandbox`` object OpenClaw resolves once via ``resolveSandboxConfigForAgent``).

    This reaches a REAL host mount, not just the resolved config object:
    ``ensureSandboxBrowserContainer`` builds
    ``resolveSandboxBrowserDockerCreateConfig({docker: cfg.docker, browser:
    cfg.browser})`` (dist/config-Bo2B3kKQ.mjs:31-39), which REPLACES -- not merges
    -- the docker bind list with ``browser.binds`` whenever ``browser.binds`` is
    configured (``params.browser.binds !== void 0 ? {...base, binds:
    params.browser.binds} : base``), then feeds that straight into
    ``prepareSandboxMountPlan({..., binds: browserDockerCfg.binds})``
    (dist/context-D_TiLPsh.mjs:263-279) -- the SAME mount-selection pipeline
    ``docker.binds`` goes through (``resolveSandboxMountSelection`` ->
    ``resolveSandboxBindMounts``, dist/workspace-mounts-DY5rC3hd.mjs:99-110), whose
    ``readOnly`` is ``options.toLowerCase().split(",").some(o => o.trim() ===
    "ro")`` -- the identical comma-separated-option-list shape ``_bind_mode_is_ro``
    already parses. So a writable ``browser.binds`` entry is exactly as
    host-writable as a writable ``docker.binds`` entry, through the same parser,
    with no new mode-string handling needed.
    """
    browser = sandbox.get("browser") if isinstance(sandbox, dict) else None
    if browser is None:
        return []
    if not isinstance(browser, dict):
        return None
    binds = browser.get("binds")
    if not binds:
        return []
    if isinstance(binds, str):
        return [binds]
    if isinstance(binds, list):
        return [str(b) for b in binds]
    return None


def _sandbox_browser_enabled(sandbox: dict, fallback: bool) -> bool:
    """Mirrors ``resolveSandboxBrowserConfig``'s ``enabled`` resolution
    (dist/config-Bo2B3kKQ.mjs:88,93, installed OpenClaw 2026.9.5): ``agentBrowser
    ?.enabled ?? globalBrowser?.enabled ?? false`` -- JS ``??``, so an explicit
    ``False`` declared on *sandbox* itself STICKS and does not fall through to
    *fallback*; only a missing/non-boolean value does. The same
    discard-the-whole-sub-object-under-``scope: "shared"`` rule that gates
    ``browser.binds`` (see ``_sandbox_browser_binds``) also gates ``browser.enabled``
    -- both are read off the one ``agentBrowser`` reference the vendor code
    scope-gates once -- so a caller resolves *sandbox* to the empty/skipped case
    under shared scope the same way it already does for the binds leg via
    ``_resolve_sandbox_scope``, and this function itself does not need scope.

    Only relevant to whether a declared ``browser.binds`` can ever reach a host
    mount: ``ensureSandboxBrowser`` returns before creating any container when
    ``!params.cfg.browser.enabled`` (dist/context-D_TiLPsh.mjs:245) -- a browser
    sandbox that never launches leaves its binds inert, not a containment defeater.

    A non-dict ``browser`` (the whole sub-object malformed) correctly falls through
    to *fallback* rather than failing closed: real JS property access on a
    non-object primitive (``"foo"?.enabled``) yields ``undefined``, which ``??``
    ALSO falls through on -- so this matches the vendor's own behaviour, not just
    this function's convenience. Left uninvestigated, and narrower: ``enabled``
    present as a non-null, non-boolean value (e.g. a stray string) inside an
    otherwise-well-formed ``browser`` dict. Real JS ``??`` would NOT fall through
    there (only null/undefined do) and would use that literal value's truthiness
    instead -- diverging from this function's *fallback* return in that one shape.
    Believed unreachable in practice (mirrors why ``_resolve_sandbox_backend``
    does not handle a non-string ``backend`` either: OpenClaw's own resolver calls
    ``.trim()`` on it unconditionally and would throw before ever reaching a check
    like this one, implying its config schema already rejects the wrong type at
    load time) but not proven against the vendor's zod schema, so recorded here
    rather than silently assumed.
    """
    browser = sandbox.get("browser") if isinstance(sandbox, dict) else None
    v = browser.get("enabled") if isinstance(browser, dict) else None
    return v if isinstance(v, bool) else fallback


def _bind_mentions_docker_sock(binds: "list | None") -> bool:
    """True if any bind spec in *binds* (as returned by `_sandbox_docker_binds`)
    references `docker.sock` - full host control / container-escape signal. The one
    definition; every caller previously ran its own `"docker.sock" in " ".join(...)`.
    `None` (a malformed `binds` shape) is not iterable content, so this returns False
    for it - each caller already decides separately how to treat a malformed shape via
    `_sandbox_docker_binds`'s own return value, before ever reaching this helper."""
    if not binds:
        return False
    return any("docker.sock" in b for b in binds)


def _bind_mode_is_ro(bind: object) -> bool:
    """True only when ONE docker bind entry's mode suffix is verifiably ``ro``.

    ROUND 4 (C-135 found a false positive in round 3's blanket "any bind defeats
    containment"): bind format is ``source:target[:mode]`` (OpenClaw's own
    ``parseBindSpec``, dist/validate-sandbox-security-DQe7hw6K.js:41). The mode is
    always the LAST colon-separated segment when present -- true for a plain POSIX
    path and for a Windows drive-letter source alike, since a drive letter only ever
    appears as the FIRST segment, never the last. A bind with no mode segment (only
    ``source:target``) defaults to Docker's native read-write mode, same as one
    explicitly suffixed ``:rw`` -- neither is read-only. Anything not a plain string
    is unparseable and conservatively NOT read-only.

    Deliberately does NOT replicate OpenClaw's own path-blocklist / bindSourceRoots
    validation (``validateBindMounts``, dist/validate-sandbox-security-DQe7hw6K.js,
    200+ lines: blocked host paths, docker.sock, ``$HOME`` credential subdirs,
    reserved container targets, ``dangerouslyAllowExternalBindSources``) -- that is
    a large, independently-drifting security surface unsuited to a narrow advisory
    helper (the exact divergence class this task keeps finding), and it is not
    needed here: RISK-12 is specifically a filesystem-WRITE/tamper concern, and a
    verifiably ``:ro`` bind cannot be written through by Docker's own native
    bind-mount enforcement regardless of which host path it exposes or whether
    OpenClaw's own validator would also accept that path (a ``:ro`` bind onto a
    sensitive path is an information-disclosure concern -- a different risk class,
    out of scope for a write-tamper chain). Whether OpenClaw fails closed or falls
    back to host exec when a DIFFERENT, non-``:ro`` bind is rejected by that
    validator was investigated and left unresolved (bundled/minified call graph);
    it does not matter for this function, because a non-``:ro`` bind already
    returns "not read-only" here regardless of what OpenClaw's own validator would
    do with it.

    ROUND 4 FOLLOW-UP (C-135 found a second FP in the same helper): Docker's mode
    field is a COMMA-SEPARATED option list (``ro``/``rw`` plus label/propagation
    options such as ``z``/``Z``/``rshared``/``private``), not a single token --
    ``:ro,z`` is the standard SELinux-host form (Fedora/RHEL) and was wrongly read
    as writable by an equality check against the whole segment. Parsed as an option
    set instead: read-only iff ``ro`` is present AND ``rw`` is absent (the latter
    keeps a malformed ``rw,ro`` -- which Docker itself rejects outright -- on the
    fail-closed side, since a rejected bind config is not something this function
    should credit as "verified safe").

    Five parsing divergences from real Docker/moby behaviour were investigated and
    are DELIBERATELY not chased further: casing (``:Ro``/``:RO``), a stray space
    (``: ro``), a bare 2-segment ``src:ro`` (parsed as `target=ro`, no mode segment
    at all -- ambiguous with a literal target path named "ro"), and a colon inside
    the source path. moby's ``ParseVolume``/``ValidMountMode`` (volume/volume.go)
    is case-sensitive and rejects all of these outright -- a container that never
    starts writes nothing -- so treating them as "not verifiably read-only" here
    (this function's existing fail-closed default) cannot be a false negative
    *from that angle*. Caveat carried forward honestly: that reasoning is from
    knowledge of moby's source, not from running docker, and whether OpenClaw
    falls back to host exec when a container fails to start at all is still
    unresolved (grepping the dist for such a fallback returned nothing, which is a
    weak negative, not a proof).
    """
    if not isinstance(bind, str):
        return False
    mode_segment = bind.strip().split(":")[-1].strip().lower()
    opts = {t.strip() for t in mode_segment.split(",")}
    return "ro" in opts and "rw" not in opts


def _sandbox_has_writable_bind(sandbox: dict, browser_enabled: bool = False) -> bool:
    """True when this ONE sandbox node (defaults, or one agent's own override)
    declares at least one ``docker.binds`` OR (when *browser_enabled*)
    ``browser.binds`` entry that is NOT verifiably read-only -- see
    ``_bind_mode_is_ro`` and ``_fs_writes_contained``'s ROUND 3/4 notes for why a
    writable bind at either level defeats containment and why the two levels
    (defaults vs. per-agent) are checked independently rather than merged first.

    A ``docker`` (or, when checked, ``browser``) key that is PRESENT but not a dict
    (a string, list, etc.) is malformed/unparseable and, per this function's
    fail-closed-on-ambiguity philosophy, is treated as a defeater rather than
    silently ignored -- an ABSENT key (the normal case) is not, and does not by
    itself return True.

    C-454: normalization delegated to ``_sandbox_docker_binds`` -- its ``None``
    return (malformed ``docker``/``binds`` shape) maps to this function's own
    fail-closed ``True``, preserving the exact behaviour this docstring already
    documented before the extraction.

    B-641: ``sandbox.browser.binds`` (``resolveSandboxBrowserConfig``) is a SECOND,
    distinct bind surface -- flagged in a prior round as unexamined, now folded in
    via ``_sandbox_browser_binds`` (see its docstring for the dist grounding of why
    it is exactly as host-writable as ``docker.binds``). It is gated on
    *browser_enabled* rather than checked unconditionally: the browser sandbox
    container -- and therefore any host mount ``browser.binds`` would produce --
    is only ever created when the resolved ``browser.enabled`` is true
    (``_sandbox_browser_enabled``, grounded on ``ensureSandboxBrowser``'s own early
    return). An inert, declared-but-never-launched ``browser.binds`` must NOT
    defeat containment -- that would be a new, undiagnosed false positive of
    exactly the kind CLAUDE.md §2.5 forbids -- so the caller (``_fs_writes_contained``)
    resolves the effective ``browser.enabled`` per level, the same per-field
    default/agent fallback already used for ``mode``/``workspaceAccess``/``backend``,
    and passes it in here.
    """
    docker_binds = _sandbox_docker_binds(sandbox)
    if docker_binds is None:
        return True  # present but malformed -- fail closed, cannot verify safety
    if any(not _bind_mode_is_ro(b) for b in docker_binds):
        return True
    if not browser_enabled:
        return False
    browser_binds = _sandbox_browser_binds(sandbox)
    if browser_binds is None:
        return True  # same fail-closed rule as the docker leg, one field over
    return any(not _bind_mode_is_ro(b) for b in browser_binds)


def _resolve_sandbox_scope(agent_sandbox: dict, default_sandbox: dict) -> str:
    """Mirrors resolveSandboxScope as consulted by resolveSandboxConfigForAgent
    (dist/config-Dy4vED5-.js): ``scope: resolveSandboxScope({scope: agentSandbox
    ?.scope ?? agent?.scope, perSession: legacyAgentSandbox?.perSession ??
    legacyDefaultSandbox?.perSession})``, where ``resolveSandboxScope`` itself is:

    .. code-block:: js

        if (params.scope) return params.scope;
        if (typeof params.perSession === "boolean") return params.perSession ? "session" : "shared";
        return "agent";

    C-645: the legacy boolean ``sandbox.perSession`` is DEAD on OpenClaw 2026.9.7 and later.
    That build's resolver passes only ``scope`` (``resolveSandboxScope({scope:
    agentSandbox?.scope ?? agent?.scope})``, ``config-*.mjs``) -- the ``perSession`` argument
    quoted above is 2026.9.6 and earlier. The strict schema rejects a config carrying it on
    both (executed: ``unrecognized_keys@agents.defaults.sandbox`` on 2026.9.6 and 2026.9.7),
    but through 2026.9.6 the gateway's boot-time self-heal migrated such a file in memory and
    ran it; from 2026.9.7 nothing at startup does (``_STARTUP_REPAIR_REMOVED_MIN``) and
    Doctor's pre-June-keys gate (``assertPreJuneConfigMigrated``) hard-fails on it, so the
    file cannot run there. The ``perSession`` branch below is kept unchanged, as behaviour:
    it is only a 2026.9.6-and-earlier semantic, and on 2026.9.7 it can only fire for a file
    that build will not run. Do not read it as live 2026.9.7 semantics.

    Used to gate the per-agent ``docker.network`` AND ``docker.binds`` checks (FP2 round
    4, widened to ``network`` by B-673): under ``scope: "shared"`` (or the legacy boolean
    ``perSession: false``, at either level, through 2026.9.6), OpenClaw discards this agent's OWN
    ``sandbox.docker`` object ENTIRELY (``scopedAgentDocker = scope === "shared" ? void 0
    : agentSandbox?.docker``, symbol ``scopedAgentDocker``, dist/config-*.js:150 - symbol
    re-verified present in openclaw@2026.9.1, line read on 2026.8.2) before
    ``resolveSandboxDockerConfig``
    reads either ``network`` (dist:66, falling back to the global default, not to "host")
    or ``binds`` off it -- neither leg reaches the container, so neither must defeat
    containment. ``mode`` and ``workspaceAccess`` are NOT scope-gated (they resolve off
    ``agentSandbox`` directly, outside the discarded ``docker`` object), so this helper
    stays narrow to the two ``docker.*`` legs rather than threaded through the whole
    function.
    """
    scope = agent_sandbox.get("scope")
    if scope is None:
        scope = default_sandbox.get("scope")
    if scope:
        return scope
    per_session = agent_sandbox.get("perSession")
    if per_session is None:
        per_session = default_sandbox.get("perSession")
    if isinstance(per_session, bool):
        return "session" if per_session else "shared"
    return "agent"


def _config_unreadable(cid: str, ctx: Context) -> "Finding | None":
    """UNKNOWN finding for *cid* when ctx.config could not actually be parsed, else None.

    Callers: ``if (f := _config_unreadable("B1", ctx)) is not None: return f`` (or the
    non-walrus two-line form) before trusting ``ctx.config``/``dig(ctx.config, ...)`` for
    an affirmative verdict.

    B-399: this is THE canonical engine-side UNKNOWN - the collector positively found
    openclaw.json and positively failed to parse/read it, which is categorically
    different from a check finding nothing to look at. Marked ``engine_degraded=True`` so
    scoring.DEGRADED_CHECK_CAP (via ``_degraded_signal``) hard-caps the grade even when a
    caller invokes ``compute()`` without ``ctx`` (so scoring.CONFIG_BLIND_CAP's own
    ctx.config_parse_error read never fires) - every one of this helper's ~30 call sites
    across checks/*.py gets that protection for free, with no per-check change needed.
    """
    if not ctx.config_parse_error:
        return None
    return _finding(
        cid,
        UNKNOWN,
        "openclaw.json present but unparseable/unreadable \u2014 cannot determine.",
        "Fix openclaw.json so it is valid JSON and owner-readable, then re-run the audit.",
        engine_degraded=True,
    )


def _surface_absent(ctx: Context, *domains: str) -> bool:
    """True ONLY when the auditor read the locus COMPLETELY, where this surface would be.

    Never a claim that the check applies - only that the read was complete. F-138/B1's
    ``Finding.not_applicable`` exists precisely so a migrating check can compute this
    instead of hand-writing ``True`` in each "no X configured" branch: a shortened,
    unreadable, or absent config automatically degrades the flag back to ordinary
    UNKNOWN through ``__post_init__``, with no per-check effort.

    CRITICAL - why ``config_found`` is required, not just ``not config_parse_error``:
    ``collector.py``'s ``ctx.config_parse_error = ctx.config_found and not parsed_ok``
    means that on a host where ``openclaw.json`` is ENTIRELY ABSENT, ``config_parse_error``
    is ``False`` and ``ctx.config`` is ``{}``. Every "no X configured" branch would fire,
    and the naive predicate ``not ctx.config_parse_error`` alone would wrongly mark ~25
    checks "not applicable" on a plain non-OpenClaw machine - the exact lying PASS this
    field exists to prevent, and it would smear ``report.py``'s honest non-OpenClaw
    wording. Requiring ``config_found`` closes that hole.

    ``limit_hits_for(ctx, *domains)`` deliberately INCLUDES untagged limit-hit entries
    (Golden Rule #4 - an unknown scan-completeness signal must not resolve into a
    convenient answer) - see its own docstring. Mirrors ``dossier.py``'s
    ``_danger_coverage_gap``, which already does this reasoning for the Danger axis.

    A check whose surface lives on DISK rather than in ``openclaw.json`` (e.g. the
    installed-skill corpus) must ALSO check :func:`_skill_corpus_complete` (or the
    equivalent per-collector completeness flag) - config-locus completeness alone does
    not prove a disk-read locus was complete.
    """
    return (
        getattr(ctx, "config_found", False)
        and not getattr(ctx, "config_parse_error", False)
        and not limit_hits_for(ctx, *domains)
    )


def _skill_corpus_complete(ctx: Context) -> bool:
    """True when the installed-skill discovery walk was NOT capped or left partial.

    The disk-locus counterpart to :func:`_surface_absent`'s config-locus check - a check
    concluding "no installed skill has X" needs BOTH: the frontier walk actually finished
    (not ``skills_frontier_partial``) and nothing was skipped by the hard cap
    (``skills_capped_count == 0``). Either alone still leaves skills this audit never saw.
    """
    return not ctx.skills_frontier_partial and ctx.skills_capped_count == 0


# ---------- C-727: a directory under the home that cannot be read ----------
# The ``pathprobe`` predicates RAISE on a path they cannot stat (an unreadable parent), on
# purpose: "could not look" is a different fact from "absent". A check that lets that escape
# is reported by the runner as ``ERR:<function>`` ("the check crashed"). These helpers let a
# check keep going with what it CAN read, remember what it could not, and say so at the end.
def _probe_noting(pred, path, home, unreadable: list) -> bool:
    """``pred(path)`` (a ``pathprobe`` predicate); False plus a note in *unreadable* on OSError.

    The note is the home-relative path (``_detail_path``), never an absolute one.
    """
    try:
        return pred(path)
    except OSError:
        unreadable.append(_detail_path(path, home))
        return False


def _agent_dirs_noting(home, unreadable: list) -> list:
    """The ``agents/<id>`` directories under *home* (symlinks skipped), sorted.

    An ``agents`` directory that cannot be listed is noted in *unreadable* and yields no
    agents; the caller must not read that as "no agents".
    """
    agents_root = home / "agents"
    try:
        if not pathprobe.is_dir(agents_root):
            return []
        return sorted(
            p for p in agents_root.iterdir()
            if pathprobe.is_dir(p) and not pathprobe.is_symlink(p)
        )
    except OSError:
        unreadable.append(_detail_path(agents_root, home))
        return []


def _sink_unreadable(path) -> bool:
    """True when a log/memory sink that has bytes in it could not be read (C-727).

    ``scan_log_file`` never raises: an unreadable file just yields ``bytes_scanned == 0``,
    the same as an empty one. A scan loop that ``continue``s on that count must not treat the
    first as the second.
    """
    try:
        return os.stat(path).st_size > 0 and not os.access(path, os.R_OK)
    except OSError:
        return True


def _unreadable_dirs_finding(cid: str, what: str, unreadable: list) -> "Finding":
    """UNKNOWN for a check that could not read part of the home (C-727).

    *what* names the role of the thing that was not examined ("the Codex session logs");
    the paths come from *unreadable*: home-relative, or a bare name marked as outside the
    home. ``engine_degraded`` is set as for the
    other present-but-unread findings: the engine could not do its job here.
    """
    seen = sorted(set(unreadable))
    shown = ", ".join(seen[:6]) + (f" (+{len(seen) - 6} more)" if len(seen) > 6 else "")
    return _finding(
        cid,
        UNKNOWN,
        f"Could not read {shown} (paths are relative to the audited home), so {what} could "
        "not be fully checked and no clean result is claimed for it.",
        "Make the listed path(s) readable by the user running this audit (check their permissions, "
        "or run the audit as the account that owns them), then re-run.",
        engine_degraded=True,
    )


# ---------- C-731: a file that is present but was not understood ----------
# C-727 covers a path that cannot be READ (permissions). This is the sibling for what the path
# IS and what is IN it: a symbolic link, a directory, a pipe or a device where a regular file
# is expected, a file that does not parse, a document of the wrong top-level type. Each is
# "present but not understood" - UNKNOWN under the check's own id, never a clean result and
# never an `is_file()`-style "absent". Nothing here opens a path before `lstat` (or, for a
# link a check has always read through, `stat`) has said a regular file is there.
_FILE_KIND_ABSENT_ERRNOS = (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP)

_NOT_UNDERSTOOD_REASONS = {
    "symlink": "is a symbolic link, which this audit does not follow",
    "symlink-unusable": "is a symbolic link that does not lead to a regular file",
    "directory": "is a directory, not a regular file",
    "special": "is not a regular file",
}
_REASON_TOO_LARGE = "is larger than this audit reads"


def _file_kind(path) -> str:
    """What *path* is by ``lstat`` (never opened, never followed): "absent", "file",
    "symlink", "directory" or "special" (pipe, socket, device).

    "absent" is pathprobe's own "not there" set; any other ``OSError`` is raised, because
    "could not look" is a different fact from "absent" (see :func:`_probe_noting`).
    """
    import stat as _stat  # noqa: PLC0415
    try:
        mode = os.lstat(path).st_mode
    except OSError as exc:
        if exc.errno in _FILE_KIND_ABSENT_ERRNOS:
            return "absent"
        raise
    except ValueError:
        return "absent"      # an embedded NUL byte in the path: not a path that is there
    if _stat.S_ISLNK(mode):
        return "symlink"
    if _stat.S_ISREG(mode):
        return "file"
    if _stat.S_ISDIR(mode):
        return "directory"
    return "special"


def _file_kind_resolved(path) -> str:
    """:func:`_file_kind`, except that a symbolic link whose TARGET is a regular file is
    "file", and any other link (dangling, a loop, to a pipe / device / directory) is
    "symlink-unusable".

    For the files a check has always read THROUGH a link (`is_file()` follows one, and so
    does the platform when it loads the file): refusing such a link would turn a finding the
    audit used to make into UNKNOWN. Only the kind is asked here (`stat`, which never blocks);
    the read that follows still goes through the non-blocking regular-file reader.
    """
    import stat as _stat  # noqa: PLC0415
    kind = _file_kind(path)
    if kind != "symlink":
        return kind
    try:
        mode = os.stat(path).st_mode
    except PermissionError:
        raise                       # could not look at the target: "unreadable", not "no file"
    except (OSError, ValueError):
        return "symlink-unusable"   # dangling, a loop, a target that is not there
    return "file" if _stat.S_ISREG(mode) else "symlink-unusable"


def _probe_kind(path, home, unreadable: list, *, resolve: bool = False) -> str:
    """:func:`_file_kind` (or :func:`_file_kind_resolved` with *resolve*); "absent" plus a
    home-relative note in *unreadable* on OSError."""
    try:
        return _file_kind_resolved(path) if resolve else _file_kind(path)
    except OSError:
        unreadable.append(_detail_path(path, home))
        return "absent"


def _read_failure_reason(exc: OSError) -> "str | None":
    """The reason text when a read failed because of what the path IS (a pipe, a directory,
    a file past the size bound); None for a plain permission / I/O error."""
    from .. import safeio as _safeio  # noqa: PLC0415
    if isinstance(exc, (_safeio.NotARegularFile, IsADirectoryError)):
        return _NOT_UNDERSTOOD_REASONS["special"]
    if isinstance(exc, _safeio.UserFileTooLarge):
        return _REASON_TOO_LARGE
    return None


def _read_regular_text(path) -> str:
    """The text of a regular file, bounded, decoded leniently; ``OSError`` for anything else.

    ``safeio.read_user_text``: a pipe / device / oversized file raises instead of blocking
    or filling memory. The decode is ``errors="replace"``, as the callers' ``read_text`` was.
    """
    from .. import safeio as _safeio  # noqa: PLC0415
    return _safeio.read_user_text(path, errors="replace")


def _read_regular_bytes(path) -> bytes:
    """The bytes of a regular file, bounded; ``OSError`` for anything else (see above)."""
    from .. import safeio as _safeio  # noqa: PLC0415
    return _safeio.read_user_file(path)


def _toml_text(raw: bytes) -> "str | None":
    """*raw* as the text of a TOML file, or None when it is not text at all: a NUL byte
    (UTF-16 or UTF-32 text always holds one, and so does a binary file).

    Otherwise the bytes are decoded leniently, as this file always was: one stray byte in a
    comment must not turn a readable config into an unread one. A leading UTF-8 byte-order
    mark is dropped, so the line scan sees the first table header. Whether the text is VALID
    TOML is deliberately not asked: the stdlib parser exists only from 3.11, and a verdict
    must not depend on the interpreter.
    """
    if b"\x00" in raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    return text[1:] if text.startswith("\ufeff") else text


def _not_understood_finding(cid: str, what: str, problems: list, unreadable=(), *,
                            engine_degraded: bool = True) -> "Finding":
    """UNKNOWN for a check whose input file is present but was not understood (C-731).

    *problems* is ``[(home-relative path, reason)]``; *unreadable* the C-727 notes of paths
    that could not be read at all. *what* names the role of what was not examined. With no
    *problems* this is exactly :func:`_unreadable_dirs_finding`. ``engine_degraded`` follows
    the neighbouring present-but-unread finding of the calling check.
    """
    if not problems:
        return _unreadable_dirs_finding(cid, what, list(unreadable))
    items = sorted({f"{p} {r}" for p, r in problems})
    items += [f"{p} could not be read" for p in sorted(set(unreadable))]
    shown = "; ".join(items[:6]) + (f" (+{len(items) - 6} more)" if len(items) > 6 else "")
    return _finding(
        cid,
        UNKNOWN,
        f"{shown} (paths are relative to the audited home), so {what} could not be fully "
        "checked and no clean result is claimed for it.",
        "Open the listed file(s) and check that each is an ordinary, valid file of the expected "
        "format; repair or replace one that is not (this audit never opens a pipe, socket, "
        "device or directory in place of a file), make an unreadable one readable by the user "
        "running the audit, then re-run.",
        engine_degraded=engine_degraded,
    )


def _finding(
    cid,
    status,
    detail,
    fix,
    evidence=None,
    confidence=None,
    pass_confidence=None,
    severity=None,
    scored=None,
    not_applicable=False,
    sub_signals=None,
    engine_degraded=False,
    destination_hosts=None,
    config_field_paths=None,
) -> Finding:
    """*scored*: per-finding override of CheckMeta.scored, same shape as *severity*.

    B-315: an unscored (CheckMeta.scored=False) check must never emit a FAIL that
    scoring.compute() can't see - but several checks (B185/B186/B193) deliberately keep
    their WARN/PASS branches out of scoring for reasons unrelated to FAIL (opportunistic
    evidence presence, or protecting a benign relocated/legacy setup from being docked),
    while their FAIL branch is a narrow, well-vetted, deterministic escalation that
    SHOULD hard-cap the grade. Passing scored=True on just that branch lets the
    CheckMeta stay scored=False (preserving the documented WARN/PASS non-scoring
    behavior) while the FAIL finding itself still participates. Defaults to
    CheckMeta.scored when omitted - every existing caller is unaffected.

    *not_applicable* (F-138/B1): per-branch, same shape as *scored* - see
    Finding.not_applicable. Defaults False; every existing caller is unaffected.

    *sub_signals* (F-154 round 2): per-branch, same shape - see Finding.sub_signals.
    Defaults to an empty frozenset when omitted; every existing caller is unaffected.

    *engine_degraded* (B-399): pass True only for an UNKNOWN whose cause is ENGINE-SIDE
    (crash/timeout/scan-budget escape, or an input the check expected to read that turned
    out unreadable/corrupt) - never for a plain "nothing to check" UNKNOWN. See
    ``Finding.engine_degraded``'s own docstring (catalog.py) for the full reasoning.
    Defaults False, so every existing caller is unaffected.

    *destination_hosts* (B-556): per-finding, same shape - see Finding.destination_hosts.
    Defaults to an empty frozenset when omitted; every existing caller is unaffected.

    *config_field_paths* (F-166 track 1): per-finding, same shape - see
    Finding.config_field_paths. Defaults to an empty frozenset when omitted; every
    existing caller is unaffected.
    """
    m = _meta(cid)
    return Finding(
        m.id,
        m.title,
        severity if severity is not None else m.severity,
        status,
        detail,
        fix,
        m.framework,
        m.scored if scored is None else scored,
        evidence or [],
        confidence=confidence or m.confidence,
        pass_confidence=pass_confidence,
        not_applicable=not_applicable,
        sub_signals=frozenset(sub_signals) if sub_signals else frozenset(),
        engine_degraded=engine_degraded,
        destination_hosts=frozenset(destination_hosts) if destination_hosts else frozenset(),
        config_field_paths=frozenset(config_field_paths) if config_field_paths else frozenset(),
    )


def _channels(cfg: dict) -> dict:
    ch = cfg.get("channels")
    return ch if isinstance(ch, dict) else {}


# Policies that admit ANY non-owner external sender - authenticated source != trusted content.
# "owner" / "owner-only" / absent / "ask" (per-message approval) are intentionally excluded.
# _open_channels() uses only "open" for B2 ("anyone can command"); _external_input_channels()
# uses the full set for trifecta / blast-radius / ingress-path checks (B-032 fix).
#
# B-283 (a): this set previously read {"open", "allowlist", "paired"}. "paired" is NOT an
# OpenClaw policy value - grounded against the installed dist, DmPolicySchema is
# _enum(["open","pairing","allowlist"]) (channel-PR3XHV0V.js:84-88) and every bare "paired"
# literal in the dist is a DEVICE-pairing status or a provider-catalog order, never a
# dm/groupPolicy value (`grep 'dmPolicy === "paired"'` returns nothing). So the only member
# that could ever match was the one that never occurs, while "pairing" - which is the
# DEFAULT (`DmPolicySchema.optional().default("pairing")` at 6+ schema sites, plus ~15
# runtime `?? "pairing"` fallbacks) - evaluated as NOT untrusted input. That is a lying PASS
# on the most common real-world ingress path. Fixed: "paired" dropped as dead, "pairing"
# added.
#
# GROUNDING CORRECTION (C-135 review, B-283): the justification originally written here for
# ADDING "pairing" claimed "senders self-enrol" and "dm-policy-shared-BaGKWQzz.js never
# returns block" - both checked against the dist and found false, so replaced with what
# actually holds. (1) Pairing is NOT self-enrolment: admission requires an explicit owner
# action, `openclaw pairing approve <channel> <code>` ("Approve a pairing code and allow
# that sender", pairing-cli-C7VdpD0e.js:123) - a sender only sends a *request*; nothing
# admits it unattended. (2) The resolver DOES return block for an unapproved pairing sender:
# message-access-DucCKzfO.js:163-164 - `if (dmPolicy === "pairing" && event.mayPair) return
# block("dm_policy_pairing_required")`, then a final `return
# block(dmPolicy === "pairing" ? "event_pairing_not_allowed" : ...)` - both via the local
# `block()` at lines 138-144, whose `senderGate` carries `effect: "block-dispatch"`. The
# justification that actually holds: a sender who HAS completed pairing resolves through
# dm-policy-shared-BaGKWQzz.js:92 - `isSenderAllowed(effectiveAllowFrom) ? allow(...,
# DM_POLICY_ALLOWLISTED, ...) : ...` - to the exact same decision and reasonCode
# (`dm_policy_allowlisted`) that a `dmPolicy=="allowlist"` match produces; the modern
# resolver in message-access-DucCKzfO.js:152-160 agrees (`pairingStore.match.matched` also
# yields `reasonCode: "dm_policy_allowlisted"`). OpenClaw itself classifies a paired sender
# identically to an allow-listed one, and "allowlist" was already a member of this set -
# that is reason enough for "pairing" to join it, independent of the retracted claims above.
#
# Why the GR#4 schema-grounding guard could not catch this: both layers ground dig() PATHS.
# These helpers read raw node.get("dmPolicy") and compare VALUE LITERALS, which no guard
# grounds. The same shape can hide in any value-literal comparison.
#
# An ABSENT dmPolicy is deliberately NOT a member here, and B-499 settled why. The product
# default IS "pairing" - grounded against the installed dist (openclaw@2026.7.1-2): 8 schema
# sites bind `dmPolicy: DmPolicySchema.optional().default("pairing")`, 7 more bind a bare
# `.optional()` whose absence is resolved by one of 48 runtime `?? "pairing"` fallbacks. So a
# config that simply omits dmPolicy runs with the same ingress posture as one that writes
# "pairing" explicitly, and this set treats those two identically ONLY when the value is
# written.
#
# The earlier note here said closing that gap "would flip nearly every enabled-channel config
# to untrusted-ingress" and deferred it. Measured (B-499), the flip is real but bounded: 15
# fixture homes gain the signal and 6 move PASS->WARN, with zero A1 FAIL flips across 535
# findings. Dave's 2026-08-21 call was therefore neither "defer" nor "make it a leg": a
# resolved default is reported as a WARN-grade signal via _resolved_default_input_channels()
# below, which A1 discloses without counting it among the three legs. Promoting it to a full
# leg stays out of scope - that is what would risk the Golden Rule #5 flip, and nothing in
# this set changes.
_UNTRUSTED_INPUT_POLICIES = frozenset({"open", "allowlist", "pairing"})


def _norm_group_policy(channel_name, value):
    """Normalize a raw ``groupPolicy`` literal to the value OpenClaw resolves it to.

    B-283 (a): Feishu's own ``GroupPolicySchema`` is
    ``union([_enum(["open","allowlist","disabled"]), literal("allowall").transform(() => "open")])``
    (channel-PR3XHV0V.js:89-93), and ``normalizeFeishuGroupPolicy`` does the same
    (policy-hydoYQvK.js:55-57). So a Feishu config written as ``groupPolicy: "allowall"``
    runs as ``"open"`` - the single most permissive setting.

    FEISHU SCOPE ONLY (GROUNDING CORRECTION, C-135 review). This was originally channel-
    agnostic - every ``== "open"`` / policy-set membership test in this package normalized
    every channel's groupPolicy the same way. Checked against the dist, that is wrong:
    Feishu is the ONLY channel schema in the installed dist that accepts the ``"allowall"``
    literal. LINE defines its own separate ``GroupPolicySchema`` as a bare
    ``_enum(["open","allowlist","disabled"])`` with no ``"allowall"`` member
    (reply-payload-transform-Ce9ZfUxA.js:19-23), and Telegram/Discord/Slack/Signal/Matrix/
    Nextcloud-Talk/Zalo/Zalouser all import the shared "core" ``GroupPolicySchema``, itself
    ``_enum(["open","disabled","allowlist"])`` with no ``"allowall"`` member
    (zod-schema.core-DviqqtPj.js:424-428). Both REJECT ``"allowall"`` - a config with e.g.
    ``channels.telegram.groupPolicy: "allowall"`` fails OpenClaw's own schema validation and
    so cannot be a config a running instance actually loaded. Normalizing it channel-
    agnostically meant this package could score a CRITICAL FAIL against a value zod would
    refuse to load - a fabricated schema fact in its own right, not just a wrong comment.
    Callers now pass the channel key; this function transforms the literal only when
    ``channel_name == "feishu"``. Every other channel's raw ``"allowall"`` (an already-
    invalid value there) passes through unchanged, same as any other unmodeled string.

    dmPolicy is untouched regardless of channel: ``allowall`` is not a member of
    ``DmPolicySchema`` on any channel checked, and Feishu's own ``normalizeFeishuDmPolicy``
    (policy-hydoYQvK.js:52-54) maps any unrecognised dmPolicy - including a stray
    ``"allowall"`` - to ``"pairing"``, NOT to ``"open"``. Normalizing dmPolicy="allowall" to
    "open" would therefore overstate the exposure of an already-invalid config.

    GROUNDING CORRECTION (item 4): a prior version of this docstring claimed the dmPolicy
    gap "is not a silent PASS" because "pairing" is in ``_UNTRUSTED_INPUT_POLICIES``. Checked
    against this package's own code, that is wrong: dmPolicy is never normalized anywhere,
    so an unrecognised dmPolicy literal (``"allowall"`` or any other unmodeled string) is
    compared as-is against ``_UNTRUSTED_INPUT_POLICIES`` and against ``"open"``, matches
    neither, and resolves as a silent PASS in this package's own output - indistinguishable
    from a genuinely-restrictive policy. That gap is real, applies to every unmodeled
    dmPolicy string (not just "allowall"), and is out of scope for this fix, which only
    corrects the groupPolicy alias.
    """
    return "open" if channel_name == "feishu" and value == "allowall" else value


# B-609: the dmPolicy sibling of _norm_group_policy above, and the fix for the gap that
# function's own docstring names ("GROUNDING CORRECTION (item 4)") and B-499 explicitly
# left open (test_an_unmodeled_dmpolicy_is_not_reported_as_a_resolved_default).
#
# Grounded against the installed dist (openclaw@2026.7.1-2), reading the RUNTIME
# normalizer functions, not just the zod validation schemas - a schema rejection does
# NOT stop a config from running: validateConfigObjectRaw uses safeParse and RETURNS
# {ok:false, issues} rather than throwing (io-By0s-a_s.js:3900-3903), and the snapshot
# read path on !validated.ok still returns runtimeConfig: coerceConfig(effectiveConfigRaw)
# - the raw, unvalidated config (io-By0s-a_s.js:5676-5695). So an unmodeled dmPolicy
# literal reaches the runtime, and what happens to it there is a per-channel fact, not a
# schema fact.
#
# Exactly two channels have a dist-confirmed per-channel dmPolicy normalizer that maps
# ANY literal outside its own recognized set to "pairing":
#   Feishu   normalizeFeishuDmPolicy   policy-hydoYQvK.js:52-54
#            `policy === "open" || policy === "pairing" || policy === "allowlist" ||
#             policy === "disabled" ? policy : "pairing"`
#            NOTE: this whitelists "disabled" even though Feishu's own DmPolicySchema
#            (channel-PR3XHV0V.js:84-88) does NOT include "disabled" as a schema member -
#            the runtime normalizer and the validation schema disagree with each other.
#            So `dmPolicy: "disabled"` on Feishu is NOT the substitution case: it passes
#            this normalizer unchanged and senderGateForDirect's own
#            `if (dmPolicy === "disabled") return block("dm_policy_disabled")`
#            (message-access-DucCKzfO.js:146) blocks all DMs - the user's stated intent
#            IS what runs. Only a literal outside {open,pairing,allowlist,disabled} (a
#            typo, or a value from a different channel's vocabulary, e.g. "owner") falls
#            back to "pairing" for Feishu.
#   iMessage normalizeDmPolicy         monitor-i23HdnNo.js:1216-1218
#            `policy === "open" || policy === "allowlist" || policy === "disabled" ?
#             policy : "pairing"` - any literal outside {open,allowlist,disabled}
#            (including a stray "pairing" typo-variant, which is harmless since it lands
#            on "pairing" anyway) falls back to "pairing".
#
# Every OTHER channel is deliberately left untouched, matching _norm_group_policy's own
# "unmodeled channel -> unmodeled literal passes through unchanged" default. This was
# checked, not assumed: the generic ingress resolver every other channel goes through
# (resolveResolverPolicy, message-access-DucCKzfO.js:1028-1035) only substitutes
# "pairing" via `??` when dmPolicy is ABSENT (null/undefined) - a DEFINED-but-invalid
# string is not touched by it - and senderGateForDirect's own fallthrough for such a
# value (message-access-DucCKzfO.js:164) is NOT the "pairing" branch: it evaluates
# `allowlistFailureReason(dm) ?? "dm_policy_not_allowlisted"`, i.e. the sender is judged
# against the configured allowlist, same shape as dmPolicy="allowlist" - not proven more
# permissive than a genuine PASS reading, and in the common case (no allowFrom
# configured) it blocks every sender outright. Claiming "pairing" there would be a
# fabricated fact this project's Golden Rule #4 forbids; Synology Chat's
# `authorizeUserForDmWithIngress` (channel-Dxc6BJwP.js:445) confirms the same
# raw-passthrough shape on a channel that isn't even in the "core" schema family, so this
# is not a Feishu/iMessage-only quirk of language, it is the DEFAULT for every channel
# without its own bespoke normalizer.
_DM_POLICY_UNMODELED_FALLBACK = {
    "feishu": frozenset({"open", "pairing", "allowlist", "disabled"}),
    "imessage": frozenset({"open", "allowlist", "disabled"}),
}


def _norm_dm_policy(channel_name, value):
    """Normalize a raw ``dmPolicy`` literal to the value OpenClaw resolves it to, for the
    two channels whose runtime normalizer is dist-confirmed to fall back to "pairing" on
    any unrecognized literal. See the grounding comment above
    ``_DM_POLICY_UNMODELED_FALLBACK`` for the citations and for why every other channel
    (including LINE and the shared "core" schema family - telegram/discord/slack/...)
    is deliberately excluded rather than defaulted to the same behavior: that fallback is
    NOT what the dist does for them, and asserting otherwise would be an ungrounded claim,
    not a conservative one.

    Only a non-empty string is ever transformed - a schema-drifted dmPolicy (list/dict/
    int) is never a genuine policy member either way (B-378 idiom) and is returned
    unchanged, matching every sibling helper's degrade-don't-raise contract.
    """
    known = _DM_POLICY_UNMODELED_FALLBACK.get(channel_name)
    if known is None or not isinstance(value, str) or value in known:
        return value
    return "pairing"


# B-389 (C-135 review of the fix below): a channel-level credential does not stop
# governing traffic once `accounts` is added - OpenClaw runs it as an extra IMPLICIT
# default account alongside the explicitly configured ones. The shared helper every
# multi-account channel plugin builds its account list with is `createAccountListHelpers`
# (dist `account-helpers-BzDh_oRX.mjs:8-11`, read 2026-11-18, 2026.11.5; logic identical to
# 2026.10.10 apart from minified locals), and it honours TWO registration forms, ORed: a predicate option `hasImplicitDefaultAccount(cfg)`, and a
# key list `implicitDefaultAccount.channelKeys` (any one key present, by
# `hasConfiguredAccountValue`). A few plugins build the list some other way (their own
# `listAccountIds`, `resolveImplicitAccountId`, or no named accounts at all). So a
# still-running base account's own dmPolicy/groupPolicy can't be dropped just because
# `accounts` exists - only when the channel's OWN registration says nothing on the base
# node spawns that implicit account.
#
# B-1002: the previous table here claimed to be exhaustive and that Slack/Signal/Matrix/
# LINE registered no trigger. Both were false (x, whatsapp and slack open base nodes read
# as a false B2 PASS once a named account existed). Re-enumerated 2026-10-30 against
# OpenClaw 2026.10.9: the 28 channel plugins are the extensions whose
# `openclaw.plugin.json` declares `channels` at the GitHub tag v2026.10.9 (commit
# 8b18b55). Of these, telegram, x, a2a and reef ship as bundled extensions in the installed
# dist, and the account-list registrations of whatsapp, feishu and nextcloud-talk are also
# compiled into its Doctor chunks (`dist/config-doctor/*.js`); every channel's rule was
# nonetheless read from `extensions/<id>/src` at that tag, the others being out-of-tree npm
# plugins (sources tagged [tag] below; [dist] = also read in the installed bundle). The vendor's own
# policy extension keeps a static approximation of the same table
# (`evaluation-DtDXMZsW.mjs` on 2026.11.2: IMPLICIT_DEFAULT_ACCOUNT_FIELDS / IMPLICIT_ACCOUNT_REQUIREMENTS)
# - it was used as a cross-check only, never as the source: it omits x and reduces Slack
# to "any of appToken/botToken/signingSecret", which is not the runtime rule.
#
# channelKeys form (any key present):
#   telegram   botToken / tokenFile         [dist] account-selection-BQ6BKlGA.mjs:53 on 2026.11.2
#                                            (hasTelegramAccountConfig; also true when
#                                            `accounts.default` exists, which is then a
#                                            configured account, not an extra one)
#   x          userId / clientId / refreshToken   [dist] accounts-n2C-ky3w.mjs:26-30
#   whatsapp   authDir                       [dist] config-doctor/whatsapp.js:17;
#                                            [tag] whatsapp/src/account-ids.ts:8
#   discord    token                         [tag] discord/src/accounts.ts:41
#   googlechat serviceAccount / serviceAccountFile   [tag] googlechat/src/accounts.ts:53
#              (+ serviceAccountRef: the legacy spelling Doctor still migrates to
#              serviceAccount, dist legacy-Cik5ObGU.mjs:2869-2872 (2026.11.2) - a not-yet-migrated config
#              keeps it, so it stays in the trigger list)
#   zalo       botToken / tokenFile          [tag] zalo/src/accounts.ts:17
#   zalouser   profile                       [tag] zalouser/src/accounts.ts:19
#   imessage   cliPath / dbPath              [tag] imessage/src/accounts.ts:33
#   raft       profile                       [tag] raft/src/accounts.ts:25
#   signal     account / transport           [tag] signal/src/accounts.ts:57
#   buzz       relayUrl / privateKey         [tag] buzz/src/types.ts:38
#   qa-channel baseUrl                       [tag] qa-channel/src/accounts.ts:18
#   synology-chat token                      [tag] synology-chat/src/accounts.ts:26
# Predicate form - see `_IMPLICIT_DEFAULT_ACCOUNT_PREDICATES` below for each rule.
# Single-account channels (the vendor never reads an account's own config from `accounts`,
# so the base node IS what every running account reads, whatever `accounts` holds): a2a
# ([tag] a2a/src/accounts.ts:6), reef ([tag] reef/src/channel.ts:126), nostr
# ([tag] nostr/src/accounts.ts:27-42: resolveNostrAccountBase builds every account from the
# channel node alone; its config schema is additionalProperties:false with no `accounts`).
#
# msteams left this list with @openclaw/msteams 2026.10.10 (read and executed from the npm
# package; it ships outside the core dist). Up to 2026.10.9 it was single-account
# (createTopLevelChannelConfigAdapter, no listAccountIds -> ["default"]) and its zod schema
# was `.strict()` with no `accounts` / `defaultAccount`: executed, `{accounts: {...}}` fails
# with "Unrecognized key". So a config that HAS `channels.msteams.accounts` can only load on
# 2026.10.10+, and a base-only node reads the same on every build (`_resolved_channel_nodes`
# returns it alone) - no build gate is needed. From 2026.10.10 the plugin lists accounts
# with createAccountListHelpers("msteams", {normalizeAccountId, hasImplicitDefaultAccount:
# hasConfiguredMSTeamsCredentials(channels.msteams)}) and resolves each with
# resolveMergedAccountConfig (base + account, `defaultAccount` omitted), which is the merge
# `_resolved_channel_nodes` models; inbound handling runs on that merged node
# (withAccountScopedMSTeamsConfig). Its predicate is below.
#
# Any channel NOT in these three tables (a third-party channel plugin, or a channel
# added after 2026.10.9) is UNGROUNDED, and its base node is KEPT: dropping it is the
# fail-open direction (a live open base account read as a PASS). Measured cost of that
# choice, 2026-10-30: 0 of the 10 openclaw.json* files under ~/.openclaw has any channel
# with a non-empty `accounts`, and every fixture channel with `accounts` is telegram or
# slack (both grounded), so no real or fixture config changes verdict through the
# default. The env-var route (e.g. `$SLACK_BOT_TOKEN`) is not read and stays the documented
# residual false negative described in the docstring below (including the part of it the
# config's own `env` block sets, which IS in the file).
_IMPLICIT_DEFAULT_ACCOUNT_KEYS = {
    "telegram": ("botToken", "tokenFile"),
    "x": ("userId", "clientId", "refreshToken"),
    "whatsapp": ("authDir",),
    "discord": ("token",),
    "googlechat": ("serviceAccount", "serviceAccountRef", "serviceAccountFile"),
    "zalo": ("botToken", "tokenFile"),
    "zalouser": ("profile",),
    "imessage": ("cliPath", "dbPath"),
    "raft": ("profile",),
    "signal": ("account", "transport"),
    "buzz": ("relayUrl", "privateKey"),
    "qa-channel": ("baseUrl",),
    "synology-chat": ("token",),
}

# Channels whose vendor account list never names an account from `accounts`.
_SINGLE_ACCOUNT_CHANNELS = frozenset({"a2a", "reef", "nostr"})

# Top-level `channels.*` keys that are config blocks, not channels (dist
# evaluation-DtDXMZsW.mjs:820 on 2026.11.2, RESERVED_CHANNEL_CONFIG_KEYS).
_RESERVED_CHANNEL_CONFIG_KEYS = frozenset({"defaults", "modelByChannel"})


def _has_configured_account_value(value) -> bool:
    """The vendor's ``hasConfiguredAccountValue``: a string counts only after ``.strip()``;
    any other non-``None`` value counts as-is (dist account-helpers-BzDh_oRX.mjs:58-61, read 2026-11-18, 2026.11.5)."""
    if isinstance(value, str):
        return bool(value.strip())
    return value is not None


def _js_trimmed(value) -> bool:
    """A JS ``value?.trim()`` truthiness read. A non-string, non-null value has no
    ``.trim`` and makes the vendor's own predicate throw, so whether that account runs is
    unknowable here; it reads as present, keeping the base node evaluated."""
    if isinstance(value, str):
        return bool(value.strip())
    return value is not None


def _js_truthy(value) -> bool:
    """JavaScript truthiness for a parsed-JSON value."""
    if value is None or value is False or value == "":
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value == value and value != 0  # NaN and 0 are falsy
    return True


def _has_configured_secret_input(value) -> bool:
    """The vendor's ``hasConfiguredSecretInput``: a non-blank string, or a well-formed
    SecretRef object (dist types.secrets-BmNLLnHp.mjs:68-71, read 2026-11-18, 2026.11.5)."""
    if isinstance(value, str):
        return bool(value.strip())
    return _is_secret_ref_object(value)


def _slack_implicit_default(node: dict) -> bool:
    """``hasSlackAccountCredentialsFromConfig`` ([tag] slack/src/account-configured.ts),
    which ``hasImplicitDefaultSlackAccount`` ([tag] slack/src/accounts.ts:61-73) calls on
    the base node. The identity token is ``userToken`` when ``postAs == "user"``, else
    ``botToken``; without it nothing runs. Then by transport (``mode ?? "socket"``):
    ``http`` needs ``signingSecret``; ``relay`` needs ``relay.url``, ``relay.authToken``
    and ``relay.gatewayId``; anything else (socket) needs ``appToken``."""
    identity = node.get("userToken") if node.get("postAs") == "user" else node.get("botToken")
    if not _has_configured_account_value(identity):
        return False
    mode = node.get("mode")
    if mode is None:
        mode = "socket"
    if mode == "http":
        return _has_configured_account_value(node.get("signingSecret"))
    if mode == "relay":
        relay = node.get("relay")
        if not isinstance(relay, dict):
            return False
        return all(
            _has_configured_account_value(relay.get(key))
            for key in ("url", "authToken", "gatewayId")
        )
    return _has_configured_account_value(node.get("appToken"))


def _matrix_implicit_default(node: dict) -> bool:
    """``resolveConfiguredMatrixAccountIds`` adds ``default`` on ``hasFreshResolvedMatrixAuth``
    of the channel node ([tag] matrix/src/account-selection.ts:62-69,125-151, reached via
    ``listMatrixAccountIds``, matrix/src/matrix/accounts.ts:100): a non-blank
    ``homeserver`` string and either an ``accessToken`` or a ``userId`` string plus a
    ``password`` (secret inputs)."""

    def _text(value) -> bool:
        return isinstance(value, str) and bool(value.strip())

    if not _text(node.get("homeserver")):
        return False
    if _has_configured_secret_input(node.get("accessToken")):
        return True
    return _text(node.get("userId")) and _has_configured_secret_input(node.get("password"))


_MSTEAMS_IDENTITY_KEYS = (
    "appId", "tenantId", "appPassword", "authType", "certificatePath",
    "certificateThumbprint", "useManagedIdentity", "managedIdentityClientId",
)
# The env fallbacks of those keys (@openclaw/msteams 2026.10.10 token-config:
# resolveAuthType / resolveMSTeamsAppId / resolveMSTeamsTenantId / inspectMSTeamsCredentials),
# read for the implicit default account only (allowEnvFallback is true for `default`).
_MSTEAMS_IDENTITY_ENV = (
    "MSTEAMS_APP_ID", "MSTEAMS_TENANT_ID", "MSTEAMS_APP_PASSWORD", "MSTEAMS_AUTH_TYPE",
    "MSTEAMS_CERTIFICATE_PATH", "MSTEAMS_CERTIFICATE_THUMBPRINT",
    "MSTEAMS_USE_MANAGED_IDENTITY", "MSTEAMS_MANAGED_IDENTITY_CLIENT_ID",
)

_IMPLICIT_DEFAULT_ACCOUNT_PREDICATES = {
    "slack": _slack_implicit_default,
    "matrix": _matrix_implicit_default,
    # [tag] feishu/src/accounts.ts:30-33
    "feishu": lambda n: (
        _has_configured_account_value(n.get("appId"))
        and _has_configured_account_value(n.get("appSecret"))
    ),
    # [tag] nextcloud-talk/configured-state.ts:16-33 (hasConfiguredNextcloudAccount)
    "nextcloud-talk": lambda n: _js_trimmed(n.get("baseUrl")) and (
        _has_configured_account_value(n.get("botSecret"))
        or _has_configured_account_value(n.get("botSecretFile"))
    ),
    # [tag] irc/src/accounts.ts:43-47
    "irc": lambda n: _js_trimmed(n.get("host")) and _js_trimmed(n.get("nick")),
    # [tag] mattermost/src/mattermost/accounts.ts:60-66
    "mattermost": lambda n: (
        _js_trimmed(n.get("baseUrl")) and _has_configured_account_value(n.get("botToken"))
    ),
    # [tag] clickclack/src/accounts.ts:36-45
    "clickclack": lambda n: (
        _js_trimmed(n.get("baseUrl"))
        and (_has_configured_account_value(n.get("token")) or _js_trimmed(n.get("tokenFile")))
        and _js_trimmed(n.get("workspace"))
    ),
    # [tag] line/src/accounts.ts:140-151 (its own listLineAccountIds)
    "line": lambda n: _js_trimmed(n.get("channelAccessToken")) or _js_truthy(n.get("tokenFile")),
    # [tag] tlon/src/types.ts:49
    "tlon": lambda n: _js_truthy(n.get("ship")),
    # [tag] twitch/src/config.ts:20-27 - a string of ANY content counts, even ""
    "twitch": lambda n: any(
        isinstance(n.get(key), str) for key in ("username", "accessToken", "channel")
    ),
    # [tag] sms/src/accounts.ts:60-74 (hasBaseAccount)
    "sms": lambda n: (
        any(
            _has_configured_account_value(n.get(key))
            for key in ("accountSid", "fromNumber", "messagingServiceSid")
        )
        or _has_configured_secret_input(n.get("authToken"))
    ),
    # @openclaw/msteams 2026.10.10 hasConfiguredMSTeamsCredentials (token-config): appId AND
    # tenantId, then appPassword (secret auth) or certificatePath / useManagedIdentity
    # (federated) - but EVERY one of those falls back to an MSTEAMS_* env var
    # (allowEnvFallback defaults to true for this call). A base that sets only part of the
    # identity is therefore commonly completed by the environment (appId in the file, the
    # password in MSTEAMS_APP_PASSWORD), so ANY configured identity key keeps the base live.
    # A base with no identity key at all is dropped only when the config's own `env` block
    # sets no MSTEAMS_* identity variable either (see `_channel_has_implicit_default_account`,
    # which reads that block for msteams); the host's real environment stays the env-only
    # residual every channel here has.
    "msteams": lambda n: any(
        _has_configured_account_value(n.get(key)) for key in _MSTEAMS_IDENTITY_KEYS
    ),
    # nostr is a single-account channel (`_SINGLE_ACCOUNT_CHANNELS`), not a predicate.
}


def _channel_has_implicit_default_account(name: str, raw_node: dict, cfg=None) -> bool:
    """True when *raw_node* (the UNMERGED base channel node) still runs as an account
    alongside any explicitly configured ``accounts`` - see the grounding above
    ``_IMPLICIT_DEFAULT_ACCOUNT_KEYS``. Also True for a channel whose registration is not
    grounded (not one of the 28 channels enumerated there): that base node is kept, never
    silently dropped.

    Reads channel keys only: the dist ALSO treats a matching env var (e.g.
    ``$TELEGRAM_BOT_TOKEN``) as triggering the same implicit account. The target OpenClaw
    process' real runtime environment is not reliably observable from here (a systemd
    service's environment need not match this host's shell), so that route stays a
    documented residual false negative. One part of it IS in the config file and is not
    read here yet: OpenClaw applies the config's own ``env`` block (``env.vars.<NAME>`` and
    the flat ``env.<NAME>``) to the process environment before channels start
    (``applyConfigEnvVars``, dist config-env-vars-BHneg24Q.mjs:463 on 2026.11.2; parsed in this package
    by ``_config_env_block_entries``), so e.g. ``env.vars.SLACK_APP_TOKEN`` beside a base
    ``botToken`` makes the base account live. Consulting it needs each channel's env-var
    names and is a separate change; until then it is the same false-negative direction.

    msteams is the exception: its whole identity can come from MSTEAMS_* variables, so its
    base is also live when *cfg* (the whole config) has an ``env`` block setting one of
    ``_MSTEAMS_IDENTITY_ENV``. Without *cfg* that block is unknown and the base is kept.
    """
    if not isinstance(raw_node, dict) or name in _RESERVED_CHANNEL_CONFIG_KEYS:
        return False
    if name in _SINGLE_ACCOUNT_CHANNELS:
        return True
    predicate = _IMPLICIT_DEFAULT_ACCOUNT_PREDICATES.get(name)
    if predicate is not None:
        if predicate(raw_node):
            return True
        if name == "msteams":
            if cfg is None:
                return True
            entries = _config_env_block_entries(cfg)
            return any(_canonical_env_name(env) in entries for env in _MSTEAMS_IDENTITY_ENV)
        return False
    keys = _IMPLICIT_DEFAULT_ACCOUNT_KEYS.get(name)
    if keys is None:
        return True
    return any(_has_configured_account_value(raw_node.get(key)) for key in keys)


# B-1002 (C-135): when a configured account's id IS the default account id, the implicit
# default account and that configured account are ONE account - the vendor's
# `listCombinedAccountIds` collects ids in a Set (dist account-helpers-BzDh_oRX.mjs:62-69, read 2026-11-18, 2026.11.5) -
# and its config is the MERGE of the base node under that entry
# (`resolveMergedAccountConfig`, dist channel-account-config-BvENCH3O.mjs:39-46, same read), which
# `_resolved_channel_nodes` already yields. The raw base node then never runs unmerged, so
# adding it back would read a base policy the entry overrides: a spurious FAIL.
#
# Which keys are that entry: the vendor finds the default account's entry with
# `resolveAccountKey` (dist account-lookup-FhQZVFfo.mjs:26-52, same read). The exact key `default`
# always wins. Otherwise a key matches when `normalize(key) == "default"`, where `normalize`
# is - per channel, read at the tag - one of:
#   trim + lowercase (the SDK default, `normalizeLowercaseStringOrEmpty`) for every channel
#     that resolves the account through `createAccountListHelpers(...).resolveAccountConfig`
#     or `resolveAccountEntry` without passing a normalizer: discord, feishu, googlechat,
#     imessage, line, mattermost, slack, sms, synology-chat, whatsapp, x, zalo, zalouser
#     (e.g. [tag] slack/src/accounts.ts:66-81, x/src/accounts.ts:20-26,
#     whatsapp/src/account-config.ts:12). Unknown/third-party channels get the same rule.
#   `normalizeAccountId` (agent-id canonicalization, dist agent-id-CQjtp2ft.mjs:14-20 as of 2026.11.5,
#     agent-id-cOfqmfln.mjs on 2026.11.12, same statements; same read: trim,
#     lowercase, runs of invalid characters to "-", leading/trailing dashes dropped) where the
#     channel passes it: clickclack ([tag] clickclack/src/accounts.ts:85), irc
#     (irc/src/accounts.ts:40), raft (raft/src/accounts.ts:23), qa-channel
#     (qa-channel/src/accounts.ts:16), telegram (telegram/src/account-config.ts:14-17),
#     matrix (matrix/src/account-selection.ts:102), nextcloud-talk
#     (nextcloud-talk/configured-state.ts:17), twitch (twitch/src/config.ts:51-55).
#   exact key only for buzz (`root.accounts?.[accountId]`, [tag] buzz/src/types.ts:58).
#   signal: its plugin manifest declares a `channelAccountKeyPolicies` entry
#     (`canonicalAliasesRequireOwnField: "account"`, [tag] signal/openclaw.plugin.json:13-15;
#     loaded at runtime through the plugin-metadata snapshot, dist account-lookup:27-30). With a
#     policy, a trim+lowercase match counts directly, and a wider `normalizeAccountId` match
#     counts only when that entry has its own non-blank `account` string.
# The entry must be an object: `{...base, ...accountConfig}` with a null / string / array
# entry leaves the base policy in force, and `_resolved_channel_nodes` already falls back to
# the raw node for such a block. A DISABLED default entry still counts as the default
# account: the merged account carries `enabled: false` and the vendor runs nothing for it
# ([tag] slack/src/accounts.ts:166-170, telegram/src/accounts.ts:130-134, x/src/accounts.ts:34).
#
# Channels where the raw base is the default account whatever `accounts` holds:
#   tlon      the default account's config is the RAW channel node, never merged with
#             `accounts.default` (resolveMergedTlonAccountConfig, tlon/src/types.ts:54-60).
#   a2a / reef / nostr  single-account channels (see above).
# msteams (2026.10.10+) finds the default entry with resolveMSTeamsAccountEntryKey: the
# first key whose normalizeAccountId equals the id - the canonical class below.
# twitch is NOT special-cased: with no default entry the raw base is added, and with one it is
# not. The vendor's default account there is `accounts.default` overlaid with a fixed subset
# of base fields (getAccountConfig, twitch/src/config.ts:36-90) - in neither case the raw base
# or the merge - but that subset holds no dmPolicy/groupPolicy, so no verdict read here differs.
_BASE_IS_THE_DEFAULT_ACCOUNT = frozenset({"tlon"}) | _SINGLE_ACCOUNT_CHANNELS
_DEFAULT_KEY_CANONICAL_CHANNELS = frozenset({
    "clickclack", "irc", "raft", "qa-channel", "telegram", "matrix", "nextcloud-talk", "twitch",
    "msteams",
})
_DEFAULT_KEY_EXACT_CHANNELS = frozenset({"buzz"})
_DEFAULT_KEY_OWN_FIELD = {"signal": "account"}
_ACCOUNT_ID_VALID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.IGNORECASE)
_ACCOUNT_ID_INVALID_CHARS_RE = re.compile(r"[^a-z0-9_-]+")
# ECMAScript WhiteSpace + LineTerminator - what `String.prototype.trim` strips. Python's
# `str.strip()` differs (it strips U+001C-U+001F, keeps U+FEFF).
_JS_TRIM_CHARS = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _js_trim(value: str) -> str:
    return value.strip(_JS_TRIM_CHARS)


def _canonical_account_id(key) -> str | None:
    """The vendor's ``normalizeAgentIdStrict`` as ``normalizeAccountId`` applies it to a
    configured account key (dist agent-id-CQjtp2ft.mjs:14-20, read 2026-11-18, 2026.11.5); ``None`` when it has no
    representable form."""
    if not isinstance(key, str):
        return None
    trimmed = _js_trim(key)
    if not trimmed:
        return None
    lowered = trimmed.lower()
    if _ACCOUNT_ID_VALID_RE.fullmatch(trimmed):
        return lowered
    canonical = _ACCOUNT_ID_INVALID_CHARS_RE.sub("-", lowered).strip("-")[:64]
    return canonical or None


def _is_default_account_entry(name: str, key, entry) -> bool:
    """True when configured ``accounts[key]`` is the entry the vendor reads as channel
    *name*'s default account - the per-channel key matching grounded above."""
    if not isinstance(entry, dict) or not isinstance(key, str):
        return False
    if key == "default":
        return True
    if name in _DEFAULT_KEY_EXACT_CHANNELS:
        return False
    lowered_match = _js_trim(key).lower() == "default"
    own_field = _DEFAULT_KEY_OWN_FIELD.get(name)
    if own_field is not None:
        if lowered_match:
            return True
        value = entry.get(own_field)
        return (
            _canonical_account_id(key) == "default"
            and isinstance(value, str)
            and bool(_js_trim(value))
        )
    if name in _DEFAULT_KEY_CANONICAL_CHANNELS:
        return _canonical_account_id(key) == "default"
    return lowered_match


def _base_node_runs_unmerged(name: str, c: dict, cfg=None) -> bool:
    """True when channel *c*'s RAW base node runs as an account of its own beside its
    configured ``accounts``: a non-empty ``accounts`` block, a base node that spawns the
    implicit default account (``_channel_has_implicit_default_account``), and no
    configured entry that IS the default account (``_is_default_account_entry``). The gate
    the verdict consumers listed at ``_live_channel_nodes`` re-add the base node through.
    """
    if not isinstance(c, dict):
        return False
    accounts = c.get("accounts")
    if not (isinstance(accounts, dict) and accounts):
        return False
    if not _channel_has_implicit_default_account(name, c, cfg):
        return False
    if name in _BASE_IS_THE_DEFAULT_ACCOUNT:
        return True
    return not any(
        _is_default_account_entry(name, key, entry) for key, entry in accounts.items()
    )


# B-1006: channels whose SIBLING accounts inherit the default account's entry as
# shared defaults, grounded on OpenClaw v2026.10.9 (read; whatsapp also executed through the
# installed dist's mergeAccountConfig). Value = (precedence, keys of the default entry that
# are NOT shared):
#   whatsapp   whatsapp/src/account-config.ts:9-42 - channelConfig = {...root, ...defaultShared}
#              then mergeAccountConfig {...channelConfig, ...account}: the default entry
#              OVERRIDES the root (so `accounts.default.dmPolicy: pairing` governs `work` even
#              under a root `dmPolicy: open`). Not shared: enabled, name, authDir, selfChatMode.
#   googlechat googlechat/src/accounts.ts:62-90 - {...defaultShared, ...{...root, ...account}}:
#              the ROOT wins over the default entry; the default entry only fills keys the
#              root and the account both leave unset. Not shared: enabled,
#              dangerouslyAllowNameMatching, serviceAccount, serviceAccountFile.
# Swept (extensions/*/src, every accounts/account-config resolver): no other channel spreads
# the default entry into siblings - matrix, telegram, signal, slack, discord, feishu, imessage,
# line, irc, mattermost, zalo, zalouser, sms, synology-chat, twitch (fixed field subset, no
# policy), x, raft, qa-channel and clickclack merge root + the one account only.
_DEFAULT_ENTRY_SHARED_TO_SIBLINGS = {
    "whatsapp": ("default_over_root", frozenset({"enabled", "name", "authDir", "selfChatMode"})),
    "googlechat": ("root_over_default", frozenset({
        "enabled", "dangerouslyAllowNameMatching", "serviceAccount", "serviceAccountFile",
    })),
}
_POLICY_KEYS = ("dmPolicy", "groupPolicy")


def _resolved_account_nodes(name: str, c: dict) -> list:
    """``_resolved_channel_nodes(c)`` for channel *name*, plus the default-entry inheritance
    the vendor applies to sibling accounts (``_DEFAULT_ENTRY_SHARED_TO_SIBLINGS``).

    Channels not in that table, a malformed ``accounts`` block, or no default entry: exactly
    ``_resolved_channel_nodes(c)``. When several entries match ``default`` the vendor picks
    the exact key ``default`` if present, else the first matching key in insertion order.
    """
    plan = _DEFAULT_ENTRY_SHARED_TO_SIBLINGS.get(name)
    accounts = c.get("accounts") if isinstance(c, dict) else None
    if plan is None or not isinstance(accounts, dict) or not accounts:
        return _resolved_channel_nodes(c)
    if any(not isinstance(acc, dict) for acc in accounts.values()):
        return _resolved_channel_nodes(c)
    order, unshared = plan
    defaults = [k for k, v in accounts.items() if _is_default_account_entry(name, k, v)]
    if not defaults:
        return _resolved_channel_nodes(c)
    # The vendor's pick is deterministic (resolveAccountKey): the exact key ``default`` if
    # present, else the first key in insertion order that matches ``default`` after
    # trim + lowercase.
    chosen = "default" if "default" in defaults else defaults[0]
    base = {k: v for k, v in c.items() if k not in ("accounts", "defaultAccount")}
    shared = {k: v for k, v in accounts[chosen].items() if k not in unshared}
    out = []
    for key, acc in accounts.items():
        if key == chosen:
            out.append({**base, **acc})
        elif order == "default_over_root":
            out.append({**base, **shared, **acc})
        else:
            out.append({**shared, **base, **acc})
    return out or [c]


def _live_channel_nodes(name: str, c: dict, cfg=None) -> list:
    """``_resolved_channel_nodes(c)`` plus the raw base node when it runs unmerged
    (``_base_node_runs_unmerged``) - every node a running account of channel *name* reads.

    Verdict consumers that go through this gate: ``_open_channels`` (B2/B55),
    ``_b171_open_channels``, ``_open_wildcard_group_channels``,
    ``_resolved_default_input_channels`` (the gate directly), B372's
    ``_allow_bots_account_nodes`` (the gate directly), B140, B371,
    ``risk._open_group_channels``, ``risk._open_channel_entries``' mention reading and A1's
    ``_unpolicied_open_wildcard_group_channels``.

    *cfg* is the whole config; pass it whenever it is at hand (only msteams reads it, for
    its ``env`` block). ``None`` keeps an msteams base with no identity of its own.

    NOT every walk does. Known remaining raw ``[c] + accounts.values()`` walks, which count
    the base node always (the false-positive direction; pre-existing, none produces a FAIL):
    ``risk._open_channel_entries``' non-wildcard branch, ``risk._channels_with_visibility_all``,
    ``risk._has_multi_user_channel``, ``behavioral._group_untrusted_origin_channels``,
    ``_external_input_channels``, ``_untrusted_input_channels``,
    ``_substituted_dm_policy_channels``, ``_channels_with_context_visibility_all``,
    ``_capability._one_id_bounded_channels``, and the flag-presence reads in
    ``_config.check_dangerous_overrides`` and ``_agents.check_sender_identity``.
    """
    nodes = list(_resolved_account_nodes(name, c))
    if _base_node_runs_unmerged(name, c, cfg):
        nodes.append(c)
    return nodes


def _open_channels(cfg: dict) -> list[str]:
    """Channels where dmPolicy/groupPolicy == 'open' (truly public - anyone can command).

    Used by B2 (gateway auth check) and risk label rendering. For the broader
    'any external input arrives here' question use _external_input_channels().
    """
    out = []
    for name, c in _channels(cfg).items():
        # B-041: a channel with enabled:false ingests nothing - skip it, matching the
        # enabled-aware _active_channels/_untrusted_input_channels helpers. Without this a
        # DISABLED open channel produced §5 hard-FAIL false positives (B2/B55).
        if not isinstance(c, dict) or c.get("enabled") is False:
            continue
        # B-389: read the RESOLVED per-account node, not the raw [c] + accounts.values()
        # idiom the old code used - see _resolved_channel_nodes' docstring for why that
        # shallow walk is unsound (a vestigial base-level "open" policy still scored as
        # open even when every real running account overrides it to pairing/allowlist).
        # Mirrors the precedent _open_wildcard_group_channels already set for the
        # identical shape. _resolved_channel_nodes already degrades a schema-drifted
        # "accounts" (list/string instead of dict) to "no accounts" (B-378), so that
        # handling doesn't need to be duplicated here.
        # C-135 follow-up on the same B-389 fix: the base node can still be a LIVE
        # implicit default account even once `accounts` is configured - it joins, not
        # replaces. `_live_channel_nodes` adds it back only then (and not when a configured
        # entry IS the default account, B-1002); unconditionally adding it back would
        # reintroduce the exact bug this fix exists to close (a vestigial base policy with
        # no live account behind it at all).
        nodes = _live_channel_nodes(name, c, cfg)
        for node in nodes:
            if not isinstance(node, dict):
                continue
            # B-391: a resolved node's own `enabled: false` (a per-account disable -
            # e.g. a retired account left in place with its old, wide-open policy still
            # on record) means that account ingests nothing, same reasoning as the
            # channel-level B-041 guard above. The merged node carries the account's
            # own `enabled` key verbatim (mergeAccountConfig is a shallow spread), so
            # this is a plain per-node read, not a new merge rule.
            if node.get("enabled") is False:
                continue
            # B-1053: a raw `node.get("dmPolicy")` read a world-open matrix DM channel
            # (matrix declares ONLY the nested `dm.policy`, B-619) as "not open", and B2
            # printed a clean PASS on it while A1 already counted the leg. Read the union
            # of the nested-aware resolution and the flat key (_dm_policy_values).
            if (
                "open" in _dm_policy_values(name, node)
                or _norm_group_policy(name, node.get("groupPolicy")) == "open"
            ):
                out.append(name)
                break
    return out


# ---------------------------------------------------------------------------
# B-297 - the wildcard-group ingress shape, as ONE definition
# ---------------------------------------------------------------------------
# `channels.<p>.groups {"*": {...}}` is how open group access is actually written: it
# carries NO dmPolicy/groupPolicy field at all, so every policy-value predicate in this
# package (_open_channels / _external_input_channels / risk.py's _open_channel_labels)
# scored it as "no external ingress". B140 (check_wildcard_group_ingress) was the single
# place that understood the shape, and nothing outside checks/_agents.py could reach it.
#
# These four helpers were LIFTED VERBATIM out of checks/_agents.py (they were the
# `_b140_*` privates B-266 landed) into this leaf so B140 and the ingress leg read one
# definition of "this wildcard group is effectively unrestricted". Writing a second,
# subtly-different notion of "wildcard means unrestricted" is the exact defect class this
# change exists to remove - extend THESE, never fork them.

def _is_wildcard_allow_entry(entry) -> bool:
    """True when *entry* is OpenClaw's literal ``"*"`` allow-everyone sentinel.

    Mirrors the dist's own normalization (``isWildcardEntry`` in
    audit.nondeep.runtime-*.js: ``normalizeStringifiedOptionalString(value) === "*"``,
    i.e. ``String(value).trim()``), so a padded ``" * "`` counts and a numeric entry
    never can. Same shape as ``_is_owner_wildcard_allow_from`` in ``_config.py``.
    """
    return isinstance(entry, str) and entry.strip() == "*"


def _allow_from_is_present(value) -> bool:
    """True when *value* is a configured (non-absent, non-empty) allowFrom source.

    An empty list is NOT present: OpenClaw treats it as "no entries", which falls
    through to the next source (``allowFrom?.length ? ... : void 0`` in the LINE
    group resolver, and ``Array.isArray(groupAllowFrom) && length > 0`` in
    ``resolveGroupAllowFromSources``, allow-from-o-cfFFcK.js:31-33). Non-list,
    non-string truthy values are accepted as-is so this does not change verdicts on
    shapes OpenClaw's own schema would reject anyway.
    """
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return bool(value)
    return bool(value)


def _effective_group_allow_from(wildcard_group, node):
    """Return the allowFrom list that actually governs a ``groups["*"]`` entry.

    Grounded on the dist's group-allowlist resolution order (LINE monitor-*.js:
    ``firstDefined(groupConfig?.allowFrom, account.config.groupAllowFrom,
    account.config.allowFrom?.length ? account.config.allowFrom : void 0)``) - the
    FIRST configured source wins outright; the later ones are fallbacks, not a union.

    Order matters for correctness, not just tidiness: a per-group ``allowFrom: ["*"]``
    beside a channel-level ``allowFrom: ["owner"]`` leaves the group wide open, so an
    "any source restricts it" test would emit exactly the lying PASS this function
    exists to prevent.

    *node* is a RESOLVED channel node (see ``_resolved_channel_nodes``) - i.e. the
    ``account.config`` the dist's own resolver reads, not necessarily the raw
    ``channels.<p>`` dict. Returns ``None`` when no source is configured at all.
    """
    group_allow_from = (
        wildcard_group.get("allowFrom") if isinstance(wildcard_group, dict) else None
    )
    for source in (
        group_allow_from,
        # channels.<provider>.groupAllowFrom - a channel-level array sibling of
        # `groups`, present in the bundled schema for telegram/line/feishu/zalo/
        # matrix/imessage/msteams/googlechat/nextcloud. It was never read before
        # B-266, so a config scoped only via groupAllowFrom used to WARN falsely.
        node.get("groupAllowFrom"),
        node.get("allowFrom"),
    ):
        if _allow_from_is_present(source):
            return source
    return None


def _wildcard_group_gap(node) -> str | None:
    """Reason string when *node* has an effectively-unrestricted ``groups["*"]``, else None.

    Two distinct ways to be open, deliberately reported apart - before B-266 they were
    indistinguishable in the output, and the ``["*"]`` one printed a PASS.
    """
    if not isinstance(node, dict):
        return None
    groups = node.get("groups")
    if not isinstance(groups, dict) or "*" not in groups:
        return None
    effective = _effective_group_allow_from(groups.get("*"), node)
    if effective is None:
        return "no allowFrom configured"
    entries = effective if isinstance(effective, list) else [effective]
    if any(_is_wildcard_allow_entry(e) for e in entries):
        # OpenClaw's isSenderIdAllowed() short-circuits `if (allow.hasWildcard)
        # return true;` BEFORE consulting senderId (allow-from-o-cfFFcK.js:43-47), so
        # a "*" among otherwise-narrow entries still admits every sender - a non-empty
        # list is not a restriction.
        return "allowFrom contains '*' \u2014 admits every sender"
    return None


def _resolved_channel_nodes(c: dict) -> list[dict]:
    """The channel-config nodes that actually govern a running account.

    NOT the ``[c] + list(accounts.values())`` idiom the policy helpers above use. That
    idiom reads each node RAW, which is unsound for ``groups``/``allowFrom`` because the
    two live on different keys and an account inherits whichever it does not override.
    Grounded on the dist's ``mergeAccountConfig`` (account-helpers-BAtt8fRD.js:88-105):

        const base = {...channelConfig} minus "accounts" (and omitKeys)
        const merged = { ...base, ...accountConfig }

    - a shallow spread where the account wins key-by-key and inherits the rest. So the
    two FALSE-POSITIVE shapes a raw per-node read would produce are both avoided here:
    a base-level ``groups {"*"}`` beside an account-level ``allowFrom``, and a base-level
    ``allowFrom`` beside an account-level ``groups {"*"}`` - the dist merges both into one
    restricted account config, and so do we.

    NARROWS, does not close: when ``accounts`` is configured the raw channel node is not
    itself evaluated here, because every configured runtime account is a merged node. The
    dist CAN also synthesise an extra implicit "default" account from channel-level
    credentials (``hasImplicitDefaultAccount``); that per-channel rule is modelled by
    ``_channel_has_implicit_default_account`` and the raw base node is added back only by
    ``_live_channel_nodes`` (its ``_base_node_runs_unmerged`` gate). Callers that must see
    every running account use that wrapper; do not add the raw base node unconditionally,
    which reintroduces the first false positive above.

    B-391 (mixed-schema ``accounts``): the pre-existing B-378 guard above degrades an
    ``accounts`` that is a list/string/empty dict to "no accounts" (``[c]``), but a MIXED
    dict - some entries genuine account dicts, one entry drifted to some other type -
    used to fall through the list comprehension's ``isinstance(acc, dict)`` filter
    silently: the well-formed entries produced a non-empty ``merged``, so the ``merged or
    [c]`` fallback never fired, and the malformed entry (and, since ``accounts`` is
    configured, the base node too) was dropped from the walk with no trace. We cannot
    tell whether that malformed entry is a live account whose (unreadable) policy might
    be wide open, so - same zero-false-PASS reasoning as the B-378 guard - treat ANY
    non-dict entry as schema drift for the WHOLE ``accounts`` block and fall back to
    ``[c]``, rather than silently proceeding on the well-formed subset alone.
    """
    accounts = c.get("accounts")
    if not isinstance(accounts, dict) or not accounts:
        return [c]
    if any(not isinstance(acc, dict) for acc in accounts.values()):
        return [c]
    base = {k: v for k, v in c.items() if k != "accounts"}
    merged = [{**base, **acc} for acc in accounts.values()]
    return merged or [c]


def _wildcard_group_is_reachable(node) -> bool:
    """False when a node's wildcard group cannot receive group messages at all.

    REACHABILITY, not restriction - deliberately separate from ``_wildcard_group_gap``,
    which answers only "is this wildcard group unrestricted by allowFrom". Two config
    shapes switch group ingress off outright, both grounded in the dist:

    * ``groupPolicy: "disabled"`` - a schema-valid value (``GroupPolicySchema =
      _enum(["open","disabled","allowlist"])``, zod-schema.core-DviqqtPj.js:424-428)
      that every group-access resolver gates on FIRST and unconditionally:
      ``if (params.groupPolicy === "disabled") return { allowed: false, reason:
      "disabled" }`` (group-access-CyF0dAER.js:9/14/44/75, and
      message-handler.preflight-CmntKN5R.js:264).
    * a wildcard entry's own ``enabled: false`` - ``isGroup && groupPolicy !==
      "disabled" && groupEntry?.enabled === false`` builds a route with
      ``enabled: false`` (channel2.runtime-Bb6oxd87.js:237), which
      ``evaluateGroupRouteAccessForPolicy`` rejects with ``reason: "route_disabled"``.

    Found by the C-135 adversarial pass on B-297, which is the only reason this exists:
    without it, a leftover ``groups {"*": ...}`` beside ``groupPolicy: "disabled"`` - a
    perfectly ordinary way to turn group access off without deleting the block - became
    "untrusted ingress", flipping B41 to WARN and firing RISK-01/02/03 on a config that
    admits no group message at all. B140 tolerated that shape as an advisory false WARN
    (its documented gap #3); promoting it into the ingress leg would have made the same
    unsound inference drive a CRITICAL chain, which is not tolerable.

    Scoped to the ingress leg on purpose: B140's own verdict is unchanged by B-297, so
    its gap #3 stays exactly as documented rather than being silently re-tuned here.
    """
    if not isinstance(node, dict):
        return False
    if node.get("groupPolicy") == "disabled":
        return False
    groups = node.get("groups")
    wildcard = groups.get("*") if isinstance(groups, dict) else None
    if isinstance(wildcard, dict) and wildcard.get("enabled") is False:
        return False
    return True


def _open_wildcard_group_channels(cfg: dict) -> dict:
    """Map channel name -> reason, for channels open via a reachable, unrestricted
    ``groups["*"]`` entry.

    The ingress-leg counterpart of B140: same restriction predicate, but additionally
    scoped to what can actually receive a message -

    * ``enabled: False`` channels are skipped (B-041 - a disabled channel ingests
      nothing), so this composes with ``_external_input_channels`` / ``_open_channels``,
      which already skip them;
    * a RESOLVED node's own ``enabled: false`` is also skipped - a per-account disable
      (e.g. a retired account left in place with its old, wide-open wildcard-group policy
      still on record) ingests nothing, same reasoning as the channel-level guard above
      and as the identical guard `_open_channels` carries for the dmPolicy/groupPolicy
      leg. This is a caller-side scoping choice layered on top of `_resolved_channel_nodes`
      (which does not itself drop disabled nodes), not a different restriction predicate -
      B140's own check (`check_wildcard_group_ingress`) deliberately does NOT skip
      `enabled` at all, at either the channel or node level (see its docstring), so there
      is no upstream handling to lean on here;
    * ``_wildcard_group_is_reachable`` drops group-ingress-off nodes (C-135, see there).

    ``channels.defaults`` is a config block, not a provider, and is excluded (the same
    rule B140 and B26 apply).
    """
    out = {}
    for name, c in _channels(cfg).items():
        if name == "defaults" or not isinstance(c, dict) or c.get("enabled") is False:
            continue
        # Skipping a disabled resolved node (below) must not also silence the BASE
        # node's own policy: a channel-level credential keeps running once `accounts`
        # is added, so OpenClaw synthesizes an implicit default account carrying the
        # base policy. Without this add-back, a single `accounts: {retired:
        # {enabled: false}}` entry made the whole channel's open wildcard group
        # invisible even though the implicit default account still ingests - a false
        # NEGATIVE, and this helper feeds the behavioral arming and the RISK chains.
        # Same gate (`_live_channel_nodes`) `_open_channels` and `_b171_open_channels` use.
        nodes = _live_channel_nodes(name, c, cfg)
        for node in nodes:
            if not isinstance(node, dict) or node.get("enabled") is False:
                continue
            gap = _wildcard_group_gap(node)
            if gap and _wildcard_group_is_reachable(node):
                out[name] = gap
                break
    return out


def _external_input_channels(cfg: dict) -> list[str]:
    """Channels that admit external (non-owner) senders regardless of how restricted.

    Includes open, allowlist, and pairing modes - all of which carry untrusted content
    that could be crafted by (or injected into) the sender. Used for the trifecta
    'untrusted input' leg and credential / ingress-path checks (B-032). ``groupPolicy``
    is normalized first so a Feishu channel's ``"allowall"`` alias counts as ``"open"``
    (B-283; Feishu-scoped - see ``_norm_group_policy``).

    B-297: a channel is ALSO external-input when it carries an effectively-unrestricted
    ``groups {"*": ...}`` entry (``_open_wildcard_group_channels``). That shape declares
    no dmPolicy/groupPolicy at all, so the policy-value test above returned [] on the
    commonest real open-group config and every consumer of this helper - the risk
    engine's ingress leg included - read it as "no external ingress".
    """
    open_wildcard = _open_wildcard_group_channels(cfg)
    out = []
    for name, c in _channels(cfg).items():
        # B-041: skip enabled:false channels (a disabled channel admits no external
        # input), matching _untrusted_input_channels. A disabled allowlist/pairing channel
        # otherwise drove §5 hard-FAIL false positives (B39) and spurious WARNs (B41/B46).
        if not isinstance(c, dict) or c.get("enabled") is False:
            continue
        if name in open_wildcard:
            out.append(name)
            continue
        # B-378: a schema-drifted "accounts" (list/string instead of dict) must
        # degrade to "no accounts", never raise.
        accounts = c.get("accounts")
        nodes = [c] + (list(accounts.values()) if isinstance(accounts, dict) else [])
        for node in nodes:
            if not isinstance(node, dict):
                continue
            # B-1053: nested-aware (matrix declares only `dm.policy`, B-619), unioned
            # with the flat key so nothing previously counted drops out.
            dm_values = _dm_policy_values(name, node)
            group_policy = _norm_group_policy(name, node.get("groupPolicy"))
            # B-378: an unmodeled dmPolicy/groupPolicy (e.g. a list) is never a
            # genuine policy member - only a hashable value even needs the `in` test.
            if (
                bool(dm_values & _UNTRUSTED_INPUT_POLICIES)
                or (
                    isinstance(group_policy, Hashable)
                    and group_policy in _UNTRUSTED_INPUT_POLICIES
                )
            ):
                out.append(name)
                break
    return out


# B371/B372 (C-525): container-key vocabulary for per-conversation mention-gate /
# bot-admission overrides. Grounded programmatically, not read by eye: the installed
# dist (openclaw@2026.9.3) ships every bundled channel plugin's config JSON Schema in
# one runtime-parsed registry (`dist/ids-*.mjs`'s `RAW_BUNDLED_CHANNEL_CONFIG_METADATA`,
# an array of string chunks joined then `JSON.parse`d - 27 plugins: a2a, buzz,
# clickclack, discord, feishu, googlechat, imessage, irc, line, matrix, mattermost,
# msteams, nextcloud-talk, nostr, qa-channel, raft, reef, signal, slack, sms,
# synology-chat, telegram, tlon, twitch, whatsapp, zalo, zalouser). Walking all 27
# schemas' `properties` recursively for requireMention/chatmode/allowBots (script, not
# manual reading - a blob this size cannot be eyeballed reliably) found every
# per-conversation override lives under exactly one of the five container keys below,
# in one of three shapes:
#   - flat: an entry under the container carries the field directly (most providers'
#     ``groups.*``/``rooms.*``; Discord's ``guilds.*``; Slack's ``channels.*``).
#   - one level deeper: Discord's ``guilds.*.channels.*`` and Telegram's
#     ``groups.*.topics.*`` / ``direct.*.topics.*``.
# No provider needs a hardcoded branch (Golden Rule #6): the walk below just checks
# whether each key is PRESENT with a dict-of-dicts shape and recurses if so, so an
# unfamiliar 28th provider that reuses one of these container names is covered for
# free, and one that doesn't simply contributes no scopes beyond its own root.
# ``chatmode`` is deliberately checked only at the root/account level, never inside a
# nested container - grounded fact, not an oversight: of the 27 schemas, only
# Mattermost declares ``chatmode`` at all, and even there it never appears inside
# ``groups.*``.
_MENTION_GATE_CONTAINERS = ("groups", "rooms", "guilds", "channels", "direct")
_MENTION_GATE_SUBCONTAINERS = {
    "groups": ("topics",),
    "guilds": ("channels",),
    "direct": ("topics",),
}


def _mention_gate_scopes(node: dict) -> list:
    """``[(label, scope_dict), ...]`` for *node* itself and every per-conversation
    override scope nested under it, per the container vocabulary above.

    *node* must already be a single RESOLVED channel node (the channel root, or one
    merged account from ``_resolved_channel_nodes``) - this only walks conversation-
    scoped nesting WITHIN one already-resolved node; it does not itself merge
    accounts. ``label`` is ``""`` for *node* itself, else a dotted path like
    ``"groups.*"`` or ``"guilds.123.channels.456"`` naming the scope for evidence
    text. A container/entry that isn't the expected dict shape (schema drift, or a
    provider that simply doesn't use that container) contributes nothing for that
    branch rather than raising - the caller decides what an absent scope means.
    """
    if not isinstance(node, dict):
        return []
    scopes = [("", node)]
    for container in _MENTION_GATE_CONTAINERS:
        entries = node.get(container)
        if not isinstance(entries, dict):
            continue
        for key, entry in entries.items():
            if not isinstance(entry, dict):
                continue
            scopes.append((f"{container}.{key}", entry))
            for sub in _MENTION_GATE_SUBCONTAINERS.get(container, ()):
                sub_entries = entry.get(sub)
                if not isinstance(sub_entries, dict):
                    continue
                for sub_key, sub_entry in sub_entries.items():
                    if not isinstance(sub_entry, dict):
                        continue
                    scopes.append((f"{container}.{key}.{sub}.{sub_key}", sub_entry))
    return scopes


# B-072: cap recursion depth for config walkers so a pathologically deep (but
# validly-parsed) structure degrades gracefully instead of raising an uncaught
# RecursionError. High enough that it never affects any real-world config shape.
_MAX_WALK_DEPTH = 100


# C-688: config slots OpenClaw itself marks sensitive (its `sensitive` schema registry,
# `zod-schema.sensitive-*.mjs`, walked with the vendor's own `walkConfigSchema`) whose LEAF
# NAME `SECRET_KEY_RE` does not know. 91 vendor-sensitive paths on 2026.10.2; 68 had such a
# leaf. SECRET_KEY_RE is shared with the logger, the MCP/exec env scans and the report, so it
# is NOT widened; instead:
#   * an unambiguous leaf NAME (`passphrase`, `identityData`) is matched exactly, anywhere;
#   * an ambiguous leaf (`key`, `value`, `*`) is matched by the vendor's PATH, so an unrelated
#     `some.other.key` does not start to flag;
#   * the rest are explicit, reasoned exclusions (`_VENDOR_NOT_SECRET_PATHS`).
# `tests/test_c688_vendor_sensitive_drift.py` derives the vendor list from the installed dist
# (local-only) and requires every path to be covered here or excluded below.
_CONFIG_SECRET_LEAF_RE = re.compile(r"passphrase|identityData", re.I)

# Slots that hold exactly one credential: any non-reference string is a plaintext value.
_VENDOR_SECRET_VALUE_PATHS = tuple(
    re.compile(p)
    for p in (
        r"(?:^|\.)request(?:\.proxy)?\.tls\.key$",  # TLS client private key (inline PEM)
        r"(?:^|\.)request\.auth\.value$",  # custom auth-header value
        r"^gateway\.remote\.edgeAuth\.[^.\[]+$",  # "secret-backed" edge-proxy headers
        # B-1112: OpenClaw 2026.11.5's GitHub App identity. The SecretInput holds the PEM
        # itself (github-tool-identity-*.mjs signs the app JWT with the resolved string), at the
        # top level and per agent: agents.entries.<id> and the legacy agents.list[N] roster,
        # both collected by runtime-config-collectors-core-*.mjs (`listAgentEntriesWithSource`;
        # Doctor migrates the list form). Checked against 2026.11.5 and 2026.11.6.
        # Path-scoped on purpose: a bare `privateKey` leaf is not widened into SECRET_KEY_RE.
        r"^(?:agents\.entries\.[^.\[]+\.|agents\.list\[\]\.)?tools\.github\.app\.privateKey$",
    )
)
# Free-form env / header maps: the vendor redacts every value, but most values are not
# credentials (`NODE_ENV`, a model name, a git SHA, `GOOGLE_APPLICATION_CREDENTIALS=creds.json`,
# `User-Agent`, a tenant id). A map entry is reported ONLY for (a) a concrete value shape the
# global detectors know (`_concrete_secret_literal`), (b) a URL with an inline password, or
# (c) in a HEADER map, a vendor credential header name (`_header_name_is_credential`) holding
# a literal. The ENV key name is NOT a signal here: name-based and entropy-based rules both
# flagged ordinary paths, model names, digests and policy settings in review. A random
# literal under a neutral or credential-sounding env key that matches no shape is a declared
# ceiling (docs/THREAT_COVERAGE.md, Non-static coverage), not an oversight. The older
# SECRET_KEY_RE key-name rule in `_secret_paths` is unchanged.
_VENDOR_SECRET_ENV_MAP_PATHS = tuple(
    re.compile(p)
    for p in (
        r"(?:^|\.)mcp\.servers\.[^.\[]+\.env\.[^.\[]+$",
        r"^models\.providers\.[^.\[]+\.localService\.env\.[^.\[]+$",
        r"^security\.installPolicy\.exec\.env\.[^.\[]+$",
        # OpenClaw 2026.11.3 `env.vars.*`: the config block applyConfigEnvVars injects into the
        # gateway process environment. Same free-form env-map shape as the three above (vendor
        # redacts every value, most are not credentials), so it is COVERED with the same
        # value-shape rule, not excluded: a literal API key placed here is a plaintext secret
        # in the config file. Not excluded because, unlike the TLS cert/CA or SSH known_hosts
        # slots, the map is the documented home of provider keys.
        r"^env\.vars\.[^.\[]+$",
    )
)
_VENDOR_SECRET_HEADER_MAP_PATHS = tuple(
    re.compile(p)
    for p in (
        r"(?:^|\.)mcp\.servers\.[^.\[]+\.headers\.[^.\[]+$",
        r"^models\.providers\.[^.\[]+\.headers\.[^.\[]+$",
        r"(?:^|\.)request\.headers\.[^.\[]+$",
        r"^tools\.web\.fetch\.headers\.[^.\[]+$",
    )
)
_VENDOR_SECRET_MAP_PATHS = _VENDOR_SECRET_ENV_MAP_PATHS + _VENDOR_SECRET_HEADER_MAP_PATHS
# Credential header names, mirrored from the vendor's own model-provider header policy
# (`model-provider-header-policy-*.mjs`: ALWAYS_SENSITIVE_MODEL_PROVIDER_HEADER_NAMES, exact
# names only - its fragment list also matches `X-Token-Expiry`, which is not a credential).
# `cookie` is not in the vendor list; it carries session credentials and is added here.
_CREDENTIAL_HEADER_NAMES = frozenset({
    "authorization", "proxy-authorization", "x-api-key", "api-key", "apikey", "x-auth-token",
    "auth-token", "x-access-token", "access-token", "x-secret-key", "secret-key", "cookie",
})
# A vendor-sensitive path that holds a URL which MAY carry credentials: only a password in
# the userinfo of the AUTHORITY is a plaintext secret.
_VENDOR_SECRET_URL_PATH_RE = re.compile(r"^proxy\.proxyUrl$")
# OpenClaw 2026.10.10's PostgreSQL DSN: a vendor `SecretInput` (`SecretInputSchema`, registered
# `sensitive`, resolved by `resolveCanonicalConfiguredSecretInputString` and handed to node-pg as
# `new Client({ connectionString })`). A DSN with no password is ordinary (peer / trust auth, a
# pgpass file, PGPASSWORD), so only a password IN the string counts: the forms node-pg's own
# parser (pg-connection-string 2.14.1, executed) reads - URL userinfo and a `?password=` query
# parameter, for `postgres://`, `postgresql://` and `socket://` alike, and `sslpassword` (the
# client-key passphrase) the same two ways - plus the libpq keyword form `password=...`, which
# that parser ignores but which still puts the credential in the file.
_VENDOR_SECRET_DSN_PATH_RE = re.compile(r"^database\.postgres\.connection$")
# The authority of a DSN read as a URL: optional scheme, then `//`, up to the path/query/fragment.
# Two readings of the authority, both kept in the union: the plain one (a `\\` is an ordinary
# character, as for `postgres://`), and the WHATWG special-scheme one, where `\\` is a slash.
_DSN_AUTHORITY_RES = (
    re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//([^/?#]*)", re.I),
    re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?[/\\]{2}([^/\\?#]*)", re.I),
)
# One libpq `key=value` pair; a quoted value is consumed whole, so a `password=` INSIDE a
# quoted `options` / `application_name` value is not a pair of its own.
_DSN_KEYWORD_PAIR_RE = re.compile(r"(?:^|(?<=\s))(\w+)\s*=\s*('(?:[^'\\]|\\.)*'|\S*)")
# `sslpassword` is the passphrase of the client key node-pg also reads from the DSN.
_DSN_PASSWORD_KEYS = frozenset({"password", "sslpassword"})
# Vendor-sensitive paths that are deliberately NOT secrets (path regex -> reason). The drift
# test requires each vendor path to be covered above or to match one of these.
_VENDOR_NOT_SECRET_PATHS = (
    (re.compile(r"(?:^|\.)request(?:\.proxy)?\.tls\.(?:cert|ca)$"),
     "a TLS client certificate / CA bundle is public material"),
    (re.compile(r"(?:^|\.)sandbox\.ssh\.(?:certificateData|knownHostsData)$"),
     "an SSH certificate and a known_hosts list are public material"),
    (re.compile(r"(?:^|\.)hooks\.mappings\[\]\.sessionKey$"),
     "an operator-chosen session-routing identifier, not an authenticator"),
)
_ENV_REF_TOKEN_RE = re.compile(r"\$\{[A-Z_][A-Z0-9_]*\}")
# `${NAME:-fallback}`: the fallback is a literal OpenClaw uses when NAME is unset, so it is
# config text (`${NAME:-}` carries none). Vendor rule: a fallback with `$` or `{` is no token.
_ENV_DEFAULT_TOKEN_RE = re.compile(r"\$\{[A-Z_][A-Z0-9_]*:-([^${}]*)\}")
_AUTH_SCHEME_RE = re.compile(r"^(?:Bearer|Basic|Token)(?:\s+|$)", re.I)


def _url_inline_password(value) -> "str | None":
    """The inline password of ``scheme://user:password@host`` or None. A real parse: the
    userinfo lives only in the AUTHORITY (the part before the first ``/ ? #``), so an ``@``
    in a path, query or PAC file name (``http://proxy:3128/?next=a@b``) is not a password.
    An unparseable value, an empty password and a password that is only an env reference
    (``${PROXY_PASSWORD}``) are not flagged."""
    if not isinstance(value, str) or "://" not in value:
        return None
    try:
        parts = urlsplit(value.strip())
        password = parts.password
    except ValueError:
        return None
    if not parts.scheme or value.strip().lower().find(parts.scheme.lower() + "://") != 0:
        return None
    if not password:
        return None
    left = _ENV_REF_TOKEN_RE.sub("", _ENV_DEFAULT_TOKEN_RE.sub(r"\1", password)).strip()
    return password if left else None


def _dsn_inline_password(value) -> "str | None":
    """The password a PostgreSQL DSN carries in the string itself, or None (see
    ``_VENDOR_SECRET_DSN_PATH_RE``). A password that is only an env reference is not one.

    A UNION of three readings, not one parser, so a shape one reading misses cannot hide a
    credential from the others: the authority's userinfo password (any scheme, or a bare
    ``//``), every ``password`` / ``sslpassword`` query key (decoded, as node-pg decodes keys;
    the query is read with or without a scheme, as node-pg reads it), and the libpq keyword
    pairs. node-pg (pg-connection-string 2.14.1) reads the first two from a WHATWG URL resolved
    against ``postgres://base``; it treats a value that starts with ``/`` - ``//`` included - as
    a socket path with no password, and it ignores the keyword form. The union deliberately
    reports those shapes anyway when they hold literal password text: the credential is in the
    file whether or not node-pg would send it - including a socket-form value
    (``/var/run/postgresql db``), which none of the three readings matches unless it carries
    password text.
    Differentially pinned against the executed parser in
    ``tests/test_b1008_postgres_dsn_secret.py``: every DSN node-pg would send a literal password
    for is reported, and nothing is reported that holds no literal password text.
    """
    if not isinstance(value, str):
        return None
    # WHATWG URL parsing drops ASCII tab and newline anywhere in the input
    # WHATWG URL parsing strips C0 controls and spaces at both ends, and drops tab / CR / LF
    # anywhere in the input
    text = value.strip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
                       "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20")
    text = text.strip().replace("\t", "").replace("\n", "").replace("\r", "")

    def literal(password: str) -> "str | None":
        left = _ENV_REF_TOKEN_RE.sub("", _ENV_DEFAULT_TOKEN_RE.sub(r"\1", password)).strip()
        return password if left and password else None

    found = []
    for authority_re in _DSN_AUTHORITY_RES:
        authority = authority_re.match(text)
        if authority and "@" in authority.group(1):
            userinfo = authority.group(1).rsplit("@", 1)[0]
            if ":" in userinfo:
                found.append(userinfo.split(":", 1)[1])
    if "?" in text:  # node-pg reads the query of any non-socket value, scheme or not
        # Raw VALUES: a percent-encoded `%24%7BX%7D` is a literal to node-pg (env substitution
        # runs on the config text before it), not a reference. KEYS are decoded, as node-pg does
        # (`pass%77ord` is `password`).
        query = text.split("?", 1)[1].split("#", 1)[0]
        for pair in query.split("&"):
            key, _, val = pair.partition("=")
            if unquote_plus(key) in _DSN_PASSWORD_KEYS:
                found.append(val)
    for match in _DSN_KEYWORD_PAIR_RE.finditer(text):
        if match.group(1).lower() in _DSN_PASSWORD_KEYS:
            password = match.group(2)
            if password.startswith("'") and password.endswith("'") and len(password) >= 2:
                password = password[1:-1]
            found.append(password)
    for password in found:
        if literal(password) is not None:
            return password
    return None


def _concrete_secret_literal(value: str) -> bool:
    """*value* carries a concrete credential literal the global detectors already know
    (``sk-``, AWS key id, ``ghp_``/``xox``/..., JWT, PEM private key, ``clh_``): the group-less
    patterns of SECRET_PATTERNS and the C015 extras. The keyword patterns are text-shaped
    (``password=...``) and are not applied to a bare value."""
    return any(
        p.search(value) for p in (*SECRET_PATTERNS, *_C015_EXTRA_SECRET_PATTERNS) if p.groups == 0
    )


def _header_name_is_credential(key: str) -> bool:
    """Is *key* one of the vendor's credential header names (case-insensitive, ``_`` = ``-``)?"""
    return key.lower().replace("_", "-") in _CREDENTIAL_HEADER_NAMES


# An entry that points AT a secret rather than holding one: a key named like a file / path /
# directory / name / policy / expiry setting, or a value that is a path, a bare URL, or a bare
# file name with a common extension (`GOOGLE_APPLICATION_CREDENTIALS=credentials.json`).
_INDIRECT_KEY_RE = re.compile(r"[_-](?:FILE|PATH|DIR|NAME|POLICY|EXPIRY|EXPIRES|TTL)$", re.I)
_INDIRECT_VALUE_RE = re.compile(
    r"^(?:/|~/|\.{1,2}/|[a-zA-Z]:[\\/]|[a-zA-Z][a-zA-Z0-9+.-]*://)"  # absolute / home / URL
    r"|^[\w.@-]+(?:/[\w.@-]+)+/?$"  # relative path: secrets/db_password
    r"|^[\w.@-]*\.(?:json|txt|pem|key|crt|yaml|yml|env|npmrc|cfg|conf)$",  # bare file name
    re.I,
)


def _map_entry_is_indirection(key: str, value: str) -> bool:
    return bool(_INDIRECT_KEY_RE.search(key) or _INDIRECT_VALUE_RE.match(value))


def _vendor_slot_hit(path: str, value, min_len: int) -> bool:
    """True when *value* is a plaintext (non-reference) string at a vendor-sensitive slot
    that `SECRET_KEY_RE` cannot see by name. A whole-value reference, and a reference
    embedded in a header (`Bearer ${TOKEN}`), is the safe form and never counts."""
    if not isinstance(value, str) or _is_secret_reference(value):
        return False
    norm = re.sub(r"\[\d+\]", "[]", path)
    rest = _ENV_REF_TOKEN_RE.sub("", _ENV_DEFAULT_TOKEN_RE.sub(r"\1", value)).strip()
    rest = _AUTH_SCHEME_RE.sub("", rest)
    env_map = any(rx.search(norm) for rx in _VENDOR_SECRET_ENV_MAP_PATHS)
    header_map = any(rx.search(norm) for rx in _VENDOR_SECRET_HEADER_MAP_PATHS)
    if env_map or header_map or _VENDOR_SECRET_URL_PATH_RE.search(norm):
        # a URL password is a credential at any length: `socks5://u:p@h` is 14 characters
        if _url_inline_password(rest) is not None:
            return True
    if _VENDOR_SECRET_DSN_PATH_RE.search(norm):
        # the raw value, not `rest`: an embedded `${PG_PASSWORD}` must stay in place for
        # `_dsn_inline_password` to see that the password is a reference
        return _dsn_inline_password(value) is not None
    if len(rest) < min_len:
        return False
    if any(rx.search(norm) for rx in _VENDOR_SECRET_VALUE_PATHS):
        return True
    if env_map or header_map:
        if _concrete_secret_literal(rest):
            return True
        leaf = norm.rsplit(".", 1)[-1]
        return (
            header_map
            and _header_name_is_credential(leaf)
            and not _map_entry_is_indirection(leaf, rest)
        )
    return False


def _vendor_slot_covers(path: str) -> "str | None":
    """How a concrete vendor-sensitive path (`*` already replaced by a name, `[]` by `[0]`)
    is handled: ``"name"``, ``"path"``, ``"excluded"`` or ``None`` (a gap)."""
    norm = re.sub(r"\[\d+\]", "[]", path)
    if any(rx.search(norm) for rx, _ in _VENDOR_NOT_SECRET_PATHS):
        return "excluded"
    leaf = norm.rsplit(".", 1)[-1]
    if SECRET_KEY_RE.search(leaf) or _CONFIG_SECRET_LEAF_RE.fullmatch(leaf):
        return "name"
    for group in (
        _VENDOR_SECRET_VALUE_PATHS,
        _VENDOR_SECRET_MAP_PATHS,
        (_VENDOR_SECRET_URL_PATH_RE, _VENDOR_SECRET_DSN_PATH_RE),
    ):
        if any(rx.search(norm) for rx in group):
            return "path"
    return None


def _secret_paths(obj, prefix="", depth=0, min_len=16, slots_only=False) -> list[str]:
    """Dotted paths of secret-bearing keys holding a non-trivial string (no values).

    ``min_len`` is 16 for B1's count (a shorter value is likely a placeholder);
    ``--incident`` calls it with 1 to inventory short values too.

    C-688: also counts the exact leaves ``passphrase`` / ``identityData`` and a plaintext
    value at a vendor-sensitive slot (``_vendor_slot_hit``). ``slots_only`` reports ONLY that
    new reach (C015 reads it for the config file; the older key-name rule stays text-based).
    """
    found = []
    if depth >= _MAX_WALK_DEPTH:
        return found
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else k
            if isinstance(v, str) and not _is_secret_reference(v) and (
                (
                    len(v) >= min_len
                    and ((not slots_only and SECRET_KEY_RE.search(k)) or _CONFIG_SECRET_LEAF_RE.fullmatch(k))
                )
                or _vendor_slot_hit(path, v, min_len)
            ):
                found.append(path)
            else:
                found.extend(_secret_paths(v, path, depth + 1, min_len, slots_only))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found.extend(_secret_paths(v, f"{prefix}[{i}]", depth + 1, min_len, slots_only))
    return found


def _vendor_secret_slot_paths(cfg) -> list[str]:
    """Paths holding a plaintext value that only the C-688 rules (not SECRET_KEY_RE) see."""
    return _secret_paths(cfg, slots_only=True)


# C-691: OpenClaw's GitHub connect flow stores a MANAGED PROFILE ID `ghp_` + 32 lowercase hex
# (`randomBytes(16)`, vendor `github-identity-profile-id-*.mjs`:
# `MANAGED_GITHUB_PROFILE_ID_PATTERN = /^ghp_[a-f0-9]{32}$/`) under `tools.github.profileId`
# (system scope) or `agents.entries.<id>.tools.github.profileId`. It names a directory, not a
# credential, but it has the classic-token prefix. A real classic token is `ghp_` + 36 base62,
# so the shapes cannot collide.
_MANAGED_GITHUB_PROFILE_ID_RE = re.compile(r"ghp_[0-9a-f]{32}")


def _managed_github_profile_ids(cfg) -> "list[str]":
    """Every managed GitHub profile id at its vendor path (value shape checked too)."""
    scopes = []
    if isinstance(cfg, dict):
        scopes.append(cfg.get("tools"))
        agents = cfg.get("agents")
        entries = agents.get("entries") if isinstance(agents, dict) else None
        for entry in entries.values() if isinstance(entries, dict) else ():
            scopes.append(entry.get("tools") if isinstance(entry, dict) else None)
    found = []
    for tools in scopes:
        gh = tools.get("github") if isinstance(tools, dict) else None
        pid = gh.get("profileId") if isinstance(gh, dict) else None
        if isinstance(pid, str) and _MANAGED_GITHUB_PROFILE_ID_RE.fullmatch(pid):
            found.append(pid)
    return found


def _c015_text_without_managed_github_ids(text: str, cfg) -> str:
    """*text* with the managed GitHub profile ids removed, so C015 does not read the id as a
    token. An id is removed only when EVERY occurrence of that exact string in the file is
    accounted for by a profileId at its vendor path: the same string anywhere else (or a
    real token that merely starts with it) leaves the text untouched and C015 still WARNs."""
    ids = _managed_github_profile_ids(cfg)
    for pid in set(ids):
        if text.count(pid) == ids.count(pid):
            text = text.replace(pid, "")
    return text


def _agent_tools_widenings(cfg: dict) -> "tuple[list, list]":
    """Per-agent ``tools.alsoAllow`` entries and per-agent powerful ``tools.profile``
    values, each as ``(evidence_label, value)`` pairs - the two vendor-real WIDENING
    layers ``_enabled_tools()`` / ``_enabled_tools_sources()`` / ``_tool_hint_sources()``
    union in on top of the global config (B-672).

    A per-agent ``tools.alsoAllow`` is not a separate AND-ed policy: the real resolver
    merges it directly into the resolved profile policy, ``??``-replacing (not adding
    to) a global ``tools.alsoAllow`` (``resolveConfiguredToolPolicies`` - see
    ``toolgrant.py``'s module docstring for the full resolution order and dist
    citations, re-grounded against the installed 2026.9.4). A per-agent
    ``tools.profile`` is the SAME kind of ``??`` coalesce and can likewise widen past a
    weaker global profile. Neither is symmetric with a per-agent EXPLICIT
    ``tools.allow``, which is a separate, independently AND-ed layer that can only
    NARROW - deliberately not read here (B-672's K3 negative control: reading it would
    manufacture a capability the real resolver never grants). Mirrors
    ``checks/_capability.py``'s ``_agent_profile_widenings``/``_b68_fs_tools_granted``,
    which established this exact distinction for the filesystem-tool family; this is
    the same fix for the document-wide "what tools does this config expose" question
    every ``_enabled_tools()`` consumer asks.

    Both returns are unions across the WHOLE roster: these callers ask "could ANY
    agent have this", not a per-agent one, so which agent contributed a token matters
    only for the evidence string, never for the verdict.

    Also reads ``agents.defaults.tools`` - the second DECLARED per-agent surface
    ``_b68_fs_tools_granted`` already models (its own docstring's "S3" section) - and
    for the identical reason: ``resolveEffectiveToolPolicy`` falls back to it as the
    resolved ``agentTools`` ONLY when the config declares NO roster key at all (dist
    lines 238-239), so it is a live, widening scope precisely when there is no roster
    entry to read instead. Gated on the roster KEY being declared, not on the roster
    RESOLVING non-empty - an ``agents.entries: {}`` config still has a roster property,
    and the real resolver ignores ``agents.defaults.tools`` there (verified by
    executing ``toolgrant.granted()``, which already carries this distinction as
    ``_has_agent_roster``).

    C-135: an ``alsoAllow`` candidate is kept only when ``toolgrant.granted()`` - the
    already battery-tested port of the full resolver, deny included - agrees it is
    actually granted at that scope. A first version of this fix echoed every
    ``alsoAllow`` literal unconditionally and was caught firing on
    ``tools.alsoAllow: ["x"], tools.deny: ["x"]`` (global scope) and its per-agent/
    per-``agents.defaults`` equivalents: measured, each one flips `check_egress`/
    `check_human_approval` to a false WARN over a token the runtime denies outright.
    The pre-existing ``tools.allow`` literal echo below is NOT filtered the same way -
    that coarseness (it has never deny-filtered, at any scope) predates this task and
    is out of its scope; only the NEW surface this fix adds is held to the stricter
    standard, because only new surface can create a new conviction (per this task's
    own C-135 charge).
    """
    also_allow: list = []
    powerful_profiles: list = []
    roster = agent_roster(cfg)
    for agent in roster:
        entry_tools = agent.entry.get("tools") if isinstance(agent.entry, dict) else None
        if not isinstance(entry_tools, dict):
            continue
        name = agent.entry.get("name") or agent.id or agent.index
        also = entry_tools.get("alsoAllow")
        if isinstance(also, list):
            for t in also:
                if _toolgrant.granted(cfg, str(t), agent.id):
                    also_allow.append((agent.labelled(name), t))
        profile = entry_tools.get("profile")
        if isinstance(profile, str) and profile and _profile_is_powerful(profile):
            powerful_profiles.append((agent.labelled(name), profile))
    agents_block = cfg.get("agents") if isinstance(cfg, dict) else None
    has_roster_key = isinstance(agents_block, dict) and (
        "entries" in agents_block or "list" in agents_block
    )
    if not has_roster_key:
        default_tools = dig(cfg, "agents.defaults.tools")
        if isinstance(default_tools, dict):
            also = default_tools.get("alsoAllow")
            if isinstance(also, list):
                for t in also:
                    if _toolgrant.granted(cfg, str(t), _toolgrant.GLOBAL_SCOPE):
                        also_allow.append(("agents.defaults.tools", t))
            profile = default_tools.get("profile")
            if isinstance(profile, str) and profile and _profile_is_powerful(profile):
                powerful_profiles.append(("agents.defaults.tools", profile))
    return also_allow, powerful_profiles


def _global_also_allow_granted(cfg: dict) -> list:
    """The GLOBAL ``tools.alsoAllow`` literals that ``toolgrant.granted()`` confirms are
    actually granted (deny included) - the single source both ``_enabled_tools()`` and
    ``_tool_hint_sources()`` read, so the two can never again drift the way a first
    version of B-672 let them (see ``_agent_tools_widenings``'s C-135 note for the
    measured false-WARN this closes)."""
    return [
        t for t in (dig(cfg, "tools.alsoAllow") or [])
        if _toolgrant.granted(cfg, str(t), _toolgrant.GLOBAL_SCOPE)
    ]


def _enabled_tools(cfg: dict) -> list[str]:
    tools = []
    allow = dig(cfg, "tools.elevated.allowFrom")
    if allow:
        tools.append("elevated")
    # Real fields: tools.exec.security / tools.exec.host / tools.exec.mode
    # (tools.exec.host_sandbox does NOT exist in the OpenClaw schema)
    exec_security = dig(cfg, "tools.exec.security")
    exec_host = dig(cfg, "tools.exec.host")
    exec_mode = dig(cfg, "tools.exec.mode")
    sandbox_mode = dig(cfg, "agents.defaults.sandbox.mode")
    agent_also_allow, agent_powerful_profiles = _agent_tools_widenings(cfg)
    if (
        exec_security is not None
        or exec_host is not None
        or exec_mode is not None
        or _profile_is_powerful(dig(cfg, "tools.profile"))
        or agent_powerful_profiles  # B-672: a per-agent tools.profile can widen past a weaker global one
        or (sandbox_mode is not None and sandbox_mode != "off")
    ):
        tools.append("exec")
    # Collect any explicitly listed tool names. B-672: gateway.tools.allow is NOT a
    # grant - the real resolver only ever uses it to remove entries from a fixed
    # HTTP-surface tool-deny list, never to add a tool to an agent's policy (see
    # toolgrant.py's module docstring) - so it is no longer read as a tools.allow
    # fallback here; doing so invented capabilities a config never actually granted.
    # tools.alsoAllow (global, and per agent via _agent_tools_widenings) IS a real
    # grant field the previous version missed entirely. The global alsoAllow list is
    # toolgrant-verified for the same C-135 reason _agent_tools_widenings' own
    # per-agent/defaults reads are: a bare `tools.alsoAllow: ["x"], tools.deny: ["x"]`
    # must not echo "x" as granted. tools.allow itself is NOT filtered this way -
    # that coarseness is pre-existing at every scope and out of this task's charge.
    listed: list = []
    seen: set = set()
    for src in (
        dig(cfg, "tools.allow"),
        _global_also_allow_granted(cfg),
        [t for _, t in agent_also_allow],
    ):
        if isinstance(src, list):
            for t in src:
                s = str(t)
                if s not in seen:
                    seen.add(s)
                    listed.append(s)
    tools.extend(listed)
    return tools


def _hint(names, hints) -> bool:
    blob = " ".join(names).lower()
    return any(h in blob for h in hints)


def _hint_matches(names, hints) -> list:
    """Like ``_hint()``, but returns the entries of *names* that matched instead of a
    bool - B-493's attribution primitive needs to say WHICH tool name triggered a leg,
    not just that one did.

    Same substring-in-lowercased-blob semantics as ``_hint()``: each entry is checked
    independently. That is equivalent to ``_hint()``'s single ``" ".join(names)`` blob
    because a hint (none of which contain a space) can only ever match *within* one
    joined entry, never span the join space between two - so
    ``bool(_hint_matches(names, hints)) == _hint(names, hints)`` always holds (pinned by
    ``test_b493_trifecta_leg_sources.py``).
    """
    return [n for n in names if any(h in str(n).lower() for h in hints)]


def _enabled_tools_sources(cfg: dict) -> dict:
    """Field path behind each synthetic tag ``_enabled_tools()`` injects, keyed by that
    tag string ("elevated" / "exec").

    Mirrors ``_enabled_tools()``'s own conditions exactly (same fields, same order) -
    see that function. "exec" here is the BROADER signal it uses (includes
    ``agents.defaults.sandbox.mode`` != "off" and, since B-672, a per-agent
    ``tools.profile`` widening past a weaker global one), which is why B-064's own
    comment on ``_trifecta_legs`` says the outbound leg's
    ``_hint(tools, OUTBOUND_TOOL_HINTS)`` term is "intentionally left unchanged" -
    narrower ``_real_exec_enabled()`` (see ``_exec_enabled_sources`` below) is what
    feeds the sensitive leg instead.
    """
    out = {}
    if dig(cfg, "tools.elevated.allowFrom"):
        out["elevated"] = "tools.elevated.allowFrom is set"
    exec_security = dig(cfg, "tools.exec.security")
    exec_host = dig(cfg, "tools.exec.host")
    exec_mode = dig(cfg, "tools.exec.mode")
    profile = dig(cfg, "tools.profile")
    sandbox_mode = dig(cfg, "agents.defaults.sandbox.mode")
    _, agent_powerful_profiles = _agent_tools_widenings(cfg)
    if exec_security is not None:
        out["exec"] = f"tools.exec.security={exec_security!r}"
    elif exec_host is not None:
        out["exec"] = f"tools.exec.host={exec_host!r}"
    elif exec_mode is not None:
        out["exec"] = f"tools.exec.mode={exec_mode!r}"
    elif _profile_is_powerful(profile):
        out["exec"] = f"tools.profile={profile!r} (a powerful profile)"
    elif agent_powerful_profiles:
        label, agent_profile = agent_powerful_profiles[0]
        out["exec"] = (
            f"{label}.tools.profile={agent_profile!r} "
            "(a powerful profile, widening past the global profile)"
        )
    elif sandbox_mode is not None and sandbox_mode != "off":
        out["exec"] = f"agents.defaults.sandbox.mode={sandbox_mode!r}"
    return out


def _tool_id_sources(cfg: dict, ids) -> list:
    """Tool grants naming one of *ids* EXACTLY, attributed to the field that granted it.

    The exact-match sibling of ``_tool_hint_sources`` (B-667). Each configured entry is
    alias-folded through ``_canon_tool`` - the same fold OpenClaw's ``normalizeToolName``
    applies before its own allow/deny matching - and then compared for equality, never
    containment, so a tool called ``thread`` can never satisfy an id ``read``.

    Reads ``tools.alsoAllow`` as well as the ``tools.allow`` / ``gateway.tools.allow``
    pair ``_enabled_tools`` uses. ``alsoAllow`` is a real grant field - the runtime unions
    it onto the profile's allowlist (``mergeAlsoAllowPolicy``) - and the substring-hint
    path above has never read it. That blindness is a separate defect affecting all three
    legs; it is not reproduced here just to stay symmetrical with it.

    Deliberately does NOT strip an MCP/provider namespace: OpenClaw's own allowlist
    matcher does not either, so ``mcp__srv__read`` in a config names that server's tool
    and not the core ``read``. MCP sensitivity is B229's (``_mcp_leg_contributions``).
    """
    out = []
    # C-135: deny wins in the runtime matcher (`makeToolPolicyMatcher` tests the deny
    # list first and returns false on a hit), so a tool named in BOTH lists is not
    # granted. Reading only the allow side would report a capability the config
    # explicitly took away - a false positive on a CRITICAL leg.
    denied = {
        _canon_tool(raw)
        for raw in (dig(cfg, "tools.deny") or [])
        if isinstance(dig(cfg, "tools.deny"), list)
    }
    listed = dig(cfg, "tools.allow") or dig(cfg, "gateway.tools.allow") or []
    field = "tools.allow" if dig(cfg, "tools.allow") else "gateway.tools.allow"
    also = dig(cfg, "tools.alsoAllow")
    for source_field, values in ((field, listed), ("tools.alsoAllow", also)):
        if not isinstance(values, list):
            continue
        for raw in values:
            name = _canon_tool(raw)
            if name in ids and name not in denied:
                out.append(f"{source_field} entry {str(raw)!r}")
    return out


def _attested_tool_id_sources(ctx, ids) -> list:
    """Attested tool inventories naming one of *ids* exactly (B-667).

    ``--attest`` could previously only ever CLEAR a leg: ``_capabilities_attested`` gates
    A1's hedges, so a roster that truthfully declared a file-read tool silenced the very
    warning it should have confirmed - a one-way ratchet where telling the truth improved
    the verdict. An attested roster is a deliberate declaration by the operator (B-033's
    whole premise for trusting it to resolve an OFF leg), so it is trusted symmetrically
    here: it can raise this leg as well as leave it down.

    Names are normalized the way ``checks/_capability.py`` already normalizes an attested
    tool - ``_canon_tool(_attest.normalize_verb(t))`` - so a namespaced
    ``mcp__server__read`` is compared as ``read``.
    """
    out = []
    for agent in _attest.attested_agents(getattr(ctx, "attestation", {}) or {}):
        for raw in agent.get("tools") or []:
            if _canon_tool(_attest.normalize_verb(raw)) in ids:
                out.append(f"attested agent {agent['name']!r} holds {str(raw)!r}")
    return out


def _tool_hint_sources(cfg: dict, hints) -> list:
    """``_enabled_tools(cfg)`` entries that satisfy *hints*, attributed to their actual
    config field instead of collapsed to a bool.

    Mirrors ``_hint(_enabled_tools(cfg), hints)`` exactly: the same union of
    ``tools.allow`` + ``tools.alsoAllow`` (global) + per-agent ``tools.alsoAllow``
    ``_enabled_tools()`` uses - never ``gateway.tools.allow``, which is not a grant
    (B-672) - plus the synthetic "elevated"/"exec" tags it injects (see
    ``_enabled_tools_sources``). So
    ``bool(_tool_hint_sources(cfg, hints)) == _hint(_enabled_tools(cfg), hints)`` always
    holds (pinned by ``test_b493_trifecta_leg_sources.py``).
    """
    out = []
    for tag, source in _enabled_tools_sources(cfg).items():
        if any(h in tag for h in hints):
            out.append(source)
    allow_listed = dig(cfg, "tools.allow")
    if isinstance(allow_listed, list):
        for name in _hint_matches([str(t) for t in allow_listed], hints):
            out.append(f"tools.allow entry {name!r}")
    for name in _hint_matches([str(t) for t in _global_also_allow_granted(cfg)], hints):
        out.append(f"tools.alsoAllow entry {name!r}")
    agent_also_allow, _ = _agent_tools_widenings(cfg)
    for label, t in agent_also_allow:
        for name in _hint_matches([str(t)], hints):
            out.append(f"{label}.tools.alsoAllow entry {name!r}")
    return out


# Tool profiles that grant exec / filesystem-write capability (outbound leg).
# "minimal"/"readonly"/"chat" stay safe; an unknown-but-powerful profile name is
# still caught by the "exec"/"code" substring fallback in _profile_is_powerful().
_POWERFUL_PROFILES = frozenset(
    {
        "coding",
        "code",
        "full",
        "dev",
        "developer",
        "admin",
        "power",
        "all",
        "max",
    }
)


def _profile_is_powerful(profile) -> bool:
    p = str(profile or "").lower()
    return p in _POWERFUL_PROFILES or "exec" in p or "code" in p


def _real_exec_enabled(cfg: dict) -> bool:
    """A genuinely-DECLARED exec/shell capability - not a mere containment control.

    B-064: the shared _enabled_tools() infers a synthetic "exec" from
    `agents.defaults.sandbox.mode != "off"` (correct for B4's "exec present but
    sandbox unset" reasoning, wrong for the trifecta). A sandbox is a HARDENING
    control, not evidence an exec tool is granted, so it must not raise A1's sensitive
    leg (§4: don't assert a capability the config doesn't declare). Real signals only:
    an explicit tools.exec.* field, a powerful tools.profile, or an "exec"/"shell"
    name in tools.allow / gateway.tools.allow.
    """
    if (
        dig(cfg, "tools.exec.security") is not None
        or dig(cfg, "tools.exec.host") is not None
        or dig(cfg, "tools.exec.mode") is not None
    ):
        return True
    if _profile_is_powerful(dig(cfg, "tools.profile")):
        return True
    listed = dig(cfg, "tools.allow") or dig(cfg, "gateway.tools.allow") or []
    return isinstance(listed, list) and _hint([str(t) for t in listed], ("exec", "shell"))


def _exec_enabled_sources(cfg: dict) -> list:
    """Every field that makes ``_real_exec_enabled()`` True, attributed instead of
    collapsed to a bool. Same fields, same order as that function's own docstring -
    ``tools.exec.security`` / ``.host`` / ``.mode`` grounded against the installed dist's
    Zod schema (see ``_has_approval_gate``'s docstring, same three fields), then a
    powerful ``tools.profile``, then an "exec"/"shell" ``tools.allow``/
    ``gateway.tools.allow`` entry. Unlike ``_real_exec_enabled()`` (bool, first match
    wins), this reports EVERY contributing field - a leg can be over-determined (B-493),
    so a user removing only the first-listed one may not clear it.
    ``bool(_exec_enabled_sources(cfg)) == _real_exec_enabled(cfg)`` always holds (pinned
    by ``test_b493_trifecta_leg_sources.py``).
    """
    out = []
    exec_security = dig(cfg, "tools.exec.security")
    exec_host = dig(cfg, "tools.exec.host")
    exec_mode = dig(cfg, "tools.exec.mode")
    if exec_security is not None:
        out.append(f"tools.exec.security={exec_security!r}")
    if exec_host is not None:
        out.append(f"tools.exec.host={exec_host!r}")
    if exec_mode is not None:
        out.append(f"tools.exec.mode={exec_mode!r}")
    profile = dig(cfg, "tools.profile")
    if _profile_is_powerful(profile):
        out.append(f"tools.profile={profile!r} (a powerful profile)")
    listed = dig(cfg, "tools.allow") or dig(cfg, "gateway.tools.allow") or []
    if isinstance(listed, list):
        field = "tools.allow" if dig(cfg, "tools.allow") else "gateway.tools.allow"
        for name in _hint_matches([str(t) for t in listed], ("exec", "shell")):
            out.append(f"{field} entry {name!r}")
    return out


def _web_fetch_enabled(cfg: dict) -> bool:
    """An enabled web fetch/browse tool: pulls arbitrary remote content into the
    agent (untrusted input) and can exfiltrate via request URLs (outbound)."""
    web = dig(cfg, "tools.web")
    if not isinstance(web, dict):
        return False
    if web.get("enabled"):
        return True
    return any(isinstance(sub, dict) and sub.get("enabled") for sub in web.values())


def _web_fetch_source(cfg: dict) -> str:
    """The specific ``tools.web.*`` field that makes ``_web_fetch_enabled()`` True, else
    ``""``. Mirrors that function's own logic exactly (same ``tools.web`` dig, same
    top-level-then-sub-key check), just naming the field instead of returning a bool -
    ``bool(_web_fetch_source(cfg)) == _web_fetch_enabled(cfg)`` always holds (pinned by
    ``test_b493_trifecta_leg_sources.py``).
    """
    web = dig(cfg, "tools.web")
    if not isinstance(web, dict):
        return ""
    if web.get("enabled"):
        return "tools.web.enabled"
    for key, sub in web.items():
        if isinstance(sub, dict) and sub.get("enabled"):
            return f"tools.web.{key}.enabled"
    return ""


def _active_channels(cfg: dict) -> dict:
    """Channels that are not explicitly disabled (`enabled` is not False)."""
    return {
        n: c
        for n, c in _channels(cfg).items()
        if not (isinstance(c, dict) and c.get("enabled") is False)
    }


# B-619: a written ``dmPolicy`` is not always the flat key. Grounded against the
# installed dist (openclaw@2026.7.1-2) by reading the RUNTIME resolvers that actually
# gate message dispatch, not just the zod schema - the same three-place check (schema /
# normalizer / consumer gate) B-609 already required, because they can disagree (Feishu's
# schema omits "disabled" while its normalizer honors it - see _norm_dm_policy above).
#
# Exactly 4 channels define a nested `dm` config OBJECT anywhere in the installed dist -
# verified exhaustively with `grep -rn '^\tdm: [A-Za-z]'` across every dist/*.js file, not
# assumed.
#
# B-720 - READ THE NEXT SENTENCE BEFORE USING THIS LIST. Defining a `dm` object is NOT the
# same as defining `dm.policy` inside it, and conflating the two is exactly how googlechat
# ended up misclassified for as long as this comment has existed. Of these 4, **only matrix
# declares `dm.policy`**. Measured against the vendor's own generated config schema, across
# all 25 channels it declares:
#
#     channel     flat dmPolicy   nested dm.policy
#     matrix      no              YES          <- the only one
#     discord     yes             no
#     slack       yes             no
#     googlechat  yes             no           <- `dm` object exists, but holds only `enabled`
#
# and `dmPolicy` is the ONLY key in the entire config surface with a nested `<stem>.policy`
# twin at all (34 flat sites, 1 nested). So the nested form is a single exception, not a
# pattern - treat any future "this channel is nested too" claim as needing the same
# per-channel schema evidence, not an analogy to matrix.
#
# The 4 channels defining a `dm` object:
#   discord     dm: DiscordDmSchema     bundled-channel-config-schema-CkfMA6sO.js:578
#   slack       dm: SlackDmSchema       bundled-channel-config-schema-CkfMA6sO.js:859
#   googlechat  dm: GoogleChatDmSchema  bundled-channel-config-schema-CkfMA6sO.js:1526
#   matrix      dm: buildNestedDmConfigSchema(...)  config-schema-D6CA0P8M.js:247
# Every other channel (telegram/feishu/imessage/msteams/whatsapp/nostr/line/zalo/...) has
# no `dm` object in its schema at all, so a `dm.policy`/`dm.enabled` key on one of them is
# never read by anything and inventing a closure there would be fabricated, not
# conservative - same reasoning _norm_dm_policy's docstring already gives for scoping.
#
# Precedence differs by channel and is grounded at the REAL per-account resolver, not the
# schema alone (dm-access-j6yOoNfd.js:81-85 `resolveChannelDmPolicy`, called with a `mode`
# of "topOnly" (flat canonical, `dm.policy` legacy) or "nestedOnly" (reversed)):
#   discord  topOnly:  resolveDiscordAccountDmPolicy (accounts-B2tNBeEr.js:39-48) calls
#            resolveChannelDmPolicy with the default "topOnly" mode; consumed at the real
#            DM dispatch gate (provider-DNXfDOia.js:3747-3754 `if (!dmEnabled ||
#            dmPolicy === "disabled") ... "Discord DMs are disabled."`).
#   slack    topOnly, by the same schema shape as discord (`dmPolicy ?? dm?.policy ??
#            "pairing"` in the identical superRefine cross-check,
#            bundled-channel-config-schema-CkfMA6sO.js:881) - the dedicated runtime file
#            for Slack's own DM gate was not independently located within this task's
#            grounding budget, so slack is scoped to the VALUE check only below, matching
#            discord's grounded order, and explicitly NOT given a dm.enabled gate (next
#            paragraph) since that specific consumer behavior is unconfirmed for Slack.
#   googlechat  FLAT. This entry read "nestedOnly" until B-720, on reasoning that was
#            wrong the day it was written - not stale, wrong. It claimed
#            "GoogleChatAccountSchema is `.strict()` with no `dmPolicy` field whatsoever,
#            so a flat `dmPolicy` is rejected at validation". The `.strict()` observation
#            was REAL but attached to the wrong object, and that inverted the conclusion:
#
#                const GoogleChatDmSchema = object({ enabled: boolean().optional() }).strict();
#
#            It is the NESTED schema that is strict and holds only `enabled`. So `dm.policy`
#            is the key `.strict()` rejects - the exact opposite of the claim - and the old
#            classification made us read a path no valid config can contain, returning None
#            for every googlechat channel however its DM policy was set.
#
#            The flat key is the one the vendor itself enforces, in its own validator:
#
#                GoogleChatConfigSchema = GoogleChatAccountSchemaBase.extend({...})
#                  .superRefine((value, ctx) => requireOpenAllowFrom({
#                      policy: value.dmPolicy, allowFrom: value.allowFrom,
#                      message: 'channels.googlechat.dmPolicy="open" requires channels.googlechat...' }))
#
#            There is no stronger statement available than the product refusing to load a
#            config on the basis of this key.
#
#            The cited runtime line (`account.config.dm?.policy ?? "pairing"`) cannot have
#            meant what it was read to mean either: with `dm` accepting only `enabled`, that
#            expression is undefined on every valid config, which would make googlechat's DM
#            policy permanently "pairing" and unconfigurable - flatly contradicted by the
#            superRefine above. Most likely a resolver misattributed from another channel.
#            THE TELL, worth carrying forward: a grounding that concludes a security setting
#            cannot be set at all deserves a second, independent authority before it is
#            believed. Here that second authority was the generated config schema, and the
#            two could only disagree because a second one existed.
#
#            Note the citations above still RESOLVE on 8.2 and the claim was still false -
#            `dist_citation_gate.py` and the dist-grounded tests check that a citation is
#            alive, never that it says what we claim. Liveness guards cannot catch this.
#   matrix   nestedOnly, no flat field exists in the schema at all (grep for "dmPolicy"
#            over config-schema-D6CA0P8M.js returns nothing); the real per-account
#            resolver is `resolveMatrixDmPolicy = createScopedDmSecurityResolver({
#            resolvePolicy: (account) => account.config.dm?.policy, ...})`
#            (channel-DVVz3Nzd.js:774-778) - a "Security" resolver, i.e. the one that
#            actually gates sender authorization, not a setup-wizard convenience reader.
#
# `dm.enabled === false` is a SEPARATE, higher-priority closure, independently grounded
# at the dist's own generic ingress-registry helper (`channelDmPolicy`,
# register-CvPzWKo8.js:2853-2870 - checked BEFORE the flat/nested value, returns
# "disabled") and confirmed at two real consumer gates:
#   googlechat  channel2.runtime-Bb6oxd87.js:325 `if (account.config.dm?.enabled ===
#               false) { ...; return {ok:false}; }` - blocks BEFORE any policy check.
#   discord     provider-DNXfDOia.js:1222,3747 `const dmEnabled = discordConfig?.dm?.
#               enabled ?? true;` then `if (!dmEnabled || dmPolicy === "disabled") ...`.
# Slack and Matrix are deliberately excluded from the dm.enabled set for the same reason
# as Slack's value-order above: not independently confirmed at a consumer gate within
# this task's grounding budget, and a false "enabled:false closes it" claim there would
# risk the false-negative direction this fix exists to avoid, not just the false-positive
# one it fixes.
# matrix alone: it is the only channel in the vendor's config schema that declares
# `dm.policy`, and the only one that declares no flat `dmPolicy`. See the B-720 block above
# for the measurement and for why googlechat was removed.
_DM_POLICY_NESTED_ONLY_CHANNELS = frozenset({"matrix"})
# discord/slack: flat is canonical, `dm.policy` is the legacy fallback the vendor's own
# `dmPolicy ?? dm?.policy ?? "pairing"` cross-check still writes.
#
# B-720, measured: NEITHER declares `dm.policy` in the current schema, so that fallback is
# unreachable and this set is behaviourally identical to the flat-only default today. Two
# consequences, and the second is the one worth writing down:
#   * do NOT "simplify" the set away on that basis - it encodes the vendor's stated
#     precedence, and a channel that starts declaring `dm.policy` would need it;
#   * NO TEST CAN DISTINGUISH a correct implementation of this branch from a broken one,
#     because no input reaches it. Mutating the fallback reddens nothing. That is a known,
#     accepted blind spot rather than missing coverage, and it should be re-checked the
#     moment any flat-primary channel gains a nested `dm.policy`.
_DM_POLICY_FLAT_PRIMARY_CHANNELS = frozenset({"discord", "slack"})
_DM_POLICY_ENABLED_GATE_CHANNELS = frozenset({"googlechat", "discord"})


def _declared_dm_policy(channel_name: str, node) -> str | None:
    """The dmPolicy value *node* declares for *channel_name*, reading every form the
    installed dist actually resolves - not just the flat ``dmPolicy`` key. See the
    grounding comment above ``_DM_POLICY_NESTED_ONLY_CHANNELS`` for the per-channel
    citations. Returns ``None`` when nothing is declared (the config is silent and
    OpenClaw falls back to its product default, "pairing", elsewhere) - never raises on a
    schema-drifted value (B-378 idiom: a list/dict/int at either key is never a genuine
    policy literal either way).
    """
    if not isinstance(node, dict):
        return None
    dm = node.get("dm")
    dm = dm if isinstance(dm, dict) else {}
    if channel_name in _DM_POLICY_ENABLED_GATE_CHANNELS and dm.get("enabled") is False:
        return "disabled"
    nested = dm.get("policy")
    nested = nested if isinstance(nested, str) and nested else None
    if channel_name in _DM_POLICY_NESTED_ONLY_CHANNELS:
        return nested
    flat = node.get("dmPolicy")
    flat = flat if isinstance(flat, str) and flat else None
    if channel_name in _DM_POLICY_FLAT_PRIMARY_CHANNELS:
        return flat if flat is not None else nested
    # Every other channel: flat only, matching every dedicated per-channel resolver
    # grepped for this fix (telegramCfg.dmPolicy / feishuCfg?.dmPolicy /
    # imessageCfg.dmPolicy / msteamsCfg?.dmPolicy, all `?? "pairing"`, none consult a
    # `dm` object because their schema doesn't define one - see the module comment).
    return flat


def _dm_policy_values(channel_name: str, node) -> set:
    """B-1053: every dm-policy value *node* could be running with, for an "is it open /
    is it external input?" membership test.

    The union of what ``_declared_dm_policy`` resolves (the nested ``dm.policy`` matrix
    declares, the discord/slack precedence) and the raw flat ``dmPolicy`` the open-ingress
    predicates read before this fix. A UNION on purpose: it only ever ADDS a channel to an
    open/untrusted set - the nested matrix form those predicates were blind to - and never
    removes one they already reported, so no FAIL/WARN is cleared by this change (rule:
    a change that can clear a finding must be fail-closed; this one cannot). Values that
    are not non-empty strings are dropped (B-378 idiom).
    """
    out = set()
    if not isinstance(node, dict):
        return out
    declared = _declared_dm_policy(channel_name, node)
    # C-135 on this fix: matrix with `dm.enabled: false` ignores every DM whatever
    # `dm.policy` says (vendor docs, docs/channels/matrix.md "dm.enabled ... When false,
    # Matrix ignores all DMs"; docs/channels/matrix/access-control.md recommends it to
    # silence DMs). Matrix is an external plugin in 2026.11.1, so the runtime gate could not
    # be executed - the docs are the grounding, and they are used here ONLY to keep the
    # NEW nested contribution from opening a channel the operator closed. The flat key
    # below is unaffected, so nothing reported before this fix is cleared.
    dm = node.get("dm")
    if (channel_name in _DM_POLICY_NESTED_ONLY_CHANNELS and isinstance(dm, dict)
            and dm.get("enabled") is False):
        declared = None
    if declared:
        out.add(declared)
    flat = node.get("dmPolicy")
    if isinstance(flat, str) and flat:
        out.add(flat)
    return out


def _untrusted_input_channels(cfg: dict) -> list[str]:
    """Enabled channels that can receive non-owner (untrusted) input.

    Same untrusted-policy allowlist as _external_input_channels (dmPolicy/groupPolicy in
    _UNTRUSTED_INPUT_POLICIES = open/allowlist/pairing, with a Feishu channel's groupPolicy
    normalized so its "allowall" alias counts as "open" - B-283, Feishu-scoped, see
    _norm_group_policy), but additionally excludes channels explicitly disabled
    (`enabled: False`) - a disabled channel ingests nothing. An absent or restrictive
    groupPolicy (e.g. "ask" per-message approval, or "owner") is deliberately NOT treated
    as untrusted, consistent with the leg doctrine at _UNTRUSTED_INPUT_POLICIES: a
    groups-present denylist would FAIL a safe owner-approved group bot ("ask") - a §5
    false positive - so we key off the untrusted-policy allowlist only.

    B-619: ``dmPolicy`` is read via ``_declared_dm_policy`` rather than the raw flat key
    directly, so a channel written via a nested ``dm.policy`` (matrix - the only one; see
    ``_declared_dm_policy``'s grounding comment, and B-720 for why this list used to name
    four) is no longer invisible to leg-counting. Before this fix a nested `dm.policy: "open"` was silently
    dropped here, which could under-count the trifecta's untrusted-input leg entirely on
    a config where no other source supplied it - a false negative, not just a wrong WARN
    string. This is a per-node, unmerged read (same shallow walk as before this fix,
    intentionally NOT inherited from the channel to an account that omits its own): a
    node that writes nothing itself still resolves to the product default ("pairing")
    at runtime, but that resolved-default case is a WARN-only signal
    (``_resolved_default_input_channels``), never promoted to a leg - unchanged by this
    fix.
    """
    out = []
    for name, c in _channels(cfg).items():
        if not isinstance(c, dict) or c.get("enabled") is False:
            continue
        # B-378: a schema-drifted "accounts" (list/string instead of dict) must
        # degrade to "no accounts", never raise.
        accounts = c.get("accounts")
        nodes = [c] + (list(accounts.values()) if isinstance(accounts, dict) else [])
        for node in nodes:
            if not isinstance(node, dict):
                continue
            dm_policy = _declared_dm_policy(name, node)
            group_policy = _norm_group_policy(name, node.get("groupPolicy"))
            # B-378: an unmodeled dmPolicy/groupPolicy (e.g. a list) is never a
            # genuine policy member - only a hashable value even needs the `in` test.
            if (
                (isinstance(dm_policy, Hashable) and dm_policy in _UNTRUSTED_INPUT_POLICIES)
                or (
                    isinstance(group_policy, Hashable)
                    and group_policy in _UNTRUSTED_INPUT_POLICIES
                )
            ):
                out.append(name)
                break
    return out


def _resolved_default_input_channels(cfg: dict) -> list[str]:
    """Enabled channels whose ``dmPolicy`` is ABSENT, so OpenClaw resolves it to "pairing".

    B-499. This is a WARN-grade signal, NOT a trifecta leg - see the note above
    ``_UNTRUSTED_INPUT_POLICIES`` for the grounding and for Dave's 2026-08-21 decision.
    A1 discloses what this returns; ``_trifecta_legs`` never reads it, so the leg count
    is untouched by construction and B46 is unaffected.

    Two things this deliberately does NOT do:

    * It does not resolve through ``channels.defaults``. Grounded against the installed
      dist: ``channels.defaults.contextVisibility`` is real (and is read via ``dig()``
      at ``_channels_with_context_visibility_all``), but there is no defaults-level
      ``dmPolicy`` anywhere in it - so an absent per-channel value resolves straight to
      the product default, with no intermediate layer to consult. Inventing one would be
      a fabricated schema path.
    * It does not re-report a channel ``_untrusted_input_channels`` already counts. Such
      a channel is a full leg on its groupPolicy alone; adding a softer signal for the
      same channel would say the same thing twice and inflate the WARN text.

    Account nodes inherit the channel's value when they do not set their own, matching
    the account -> channel precedence the dist uses elsewhere; an account that omits
    ``dmPolicy`` under a channel that sets it is therefore NOT a resolved default.

    B-619: the presence check now goes through ``_declared_dm_policy`` (flat OR nested OR
    ``dm.enabled``, per its grounding comment) instead of the raw flat ``dmPolicy`` key -
    a nested-only channel (googlechat/matrix) or a hybrid one written via its nested form
    (discord/slack) used to look identical to a channel that wrote nothing at all.

    B-619 also fixes the base-channel-node handling for the accounts case: the old code
    unconditionally treated the raw channel node as an always-live sibling of every
    account, so a flat-key channel (e.g. telegram) whose ONLY declared policy sat on its
    one configured account was still reported, because the untouched base node's own
    absence was enough to trigger it. The base node is only evaluated on its own when it
    is actually live - no ``accounts`` at all, or ``_channel_has_implicit_default_account``
    confirms a credential still spawns it alongside the configured ones (same doctrine
    ``_open_channels`` already applies for groups/allowFrom, B-389).
    """
    already = set(_untrusted_input_channels(cfg))
    out: list[str] = []
    for name, c in _channels(cfg).items():
        # "defaults" holds defaults; it is not a channel.
        if name == "defaults" or not isinstance(c, dict) or c.get("enabled") is False:
            continue
        if name in already:
            continue
        channel_declared = _declared_dm_policy(name, c)
        accounts = c.get("accounts")
        # B-378 idiom: a schema-drifted `accounts` (list/string) degrades to "no
        # accounts" rather than raising.
        account_nodes = list(accounts.values()) if isinstance(accounts, dict) else []
        live_declared: list = []
        if account_nodes:
            for a in account_nodes:
                if not isinstance(a, dict):
                    continue
                own = _declared_dm_policy(name, a)
                live_declared.append(own if own is not None else channel_declared)
            if _base_node_runs_unmerged(name, c, cfg):
                live_declared.append(channel_declared)
        else:
            live_declared.append(channel_declared)
        if any(d is None for d in live_declared):
            out.append(name)
    return out


def _substituted_dm_policy_channels(cfg: dict) -> dict:
    """Enabled channels whose WRITTEN ``dmPolicy`` is a literal OpenClaw does not
    recognize for that channel, on a channel where the dist confirms what it actually
    runs on instead - see ``_norm_dm_policy``'s grounding comment for the citations.

    B-609. Sibling of ``_resolved_default_input_channels`` (B-499) for the ABSENT case;
    this is the WRITTEN-but-unmodeled case, which that helper's own docstring explicitly
    left open (see ``test_an_unmodeled_dmpolicy_is_not_reported_as_a_resolved_default``).
    Same WARN-grade-signal-not-a-leg doctrine, same reason: promoting an unmodeled write
    to a leg would move ``active`` on a config this project has not measured at fleet
    scale, which is the exact Golden Rule #5 risk B-499's own deferral was written to
    avoid. A1 discloses what this returns; ``_trifecta_legs``/``_untrusted_input_channels``
    never read it, so the leg count is untouched by construction.

    Only reports a channel when THREE things all hold: the written value is a non-empty
    string (a schema-drifted list/dict never was a genuine policy choice - B-378 idiom),
    ``_norm_dm_policy`` actually transforms it for that channel (i.e. the channel is one
    of the two with a dist-confirmed fallback - every other channel returns unchanged and
    so never qualifies here, deliberately: see ``_norm_dm_policy``'s docstring for why
    guessing at the rest would be a fabricated fact, not a conservative one), and the
    resolved value lands in ``_UNTRUSTED_INPUT_POLICIES`` (true for every case this can
    currently produce, since both grounded fallbacks resolve to "pairing" - checked
    explicitly rather than assumed, so a future third grounded channel with a different
    fallback target does not silently start reporting a restriction as an exposure).

    Does not re-report a channel ``_untrusted_input_channels`` already counts (same
    dedup ``_resolved_default_input_channels`` applies, same reason: that channel is
    already a full leg on its own written policy). Account nodes inherit the channel's
    written value when they do not set their own - same account -> channel precedence
    as ``_resolved_default_input_channels``.

    Returns ``{channel_name: (written_literal, resolved_value)}`` so a caller can name
    both - naming only the unrecognised string would leave a reader knowing we were
    confused without knowing what is actually running.
    """
    already = set(_untrusted_input_channels(cfg))
    out: dict = {}
    for name, c in _channels(cfg).items():
        if name == "defaults" or not isinstance(c, dict) or c.get("enabled") is False:
            continue
        if name in already:
            continue
        channel_dm = c.get("dmPolicy")
        accounts = c.get("accounts")
        # B-378 idiom: a schema-drifted `accounts` (list/string) degrades to "no
        # accounts" rather than raising.
        account_nodes = list(accounts.values()) if isinstance(accounts, dict) else []
        nodes = [(c, channel_dm)]
        for a in account_nodes:
            if isinstance(a, dict):
                nodes.append((a, a.get("dmPolicy") if "dmPolicy" in a else channel_dm))
        for _node, written in nodes:
            if not isinstance(written, str) or not written:
                continue
            resolved = _norm_dm_policy(name, written)
            if resolved != written and resolved in _UNTRUSTED_INPUT_POLICIES:
                out[name] = (written, resolved)
                break
    return out


def _channels_with_context_visibility_all(cfg: dict) -> list[str]:
    """Channel names whose effective ``contextVisibility`` resolves to ``"all"``.

    B-283 (c): the dist resolver's own doc comment reads *"Resolves supplemental context
    visibility using explicit, account, channel, default precedence"*
    (context-visibility-BVlvSMUZ.js:8-13):

        resolveAccountEntry(channelConfig?.accounts, accountId)?.contextVisibility
          ?? channelConfig?.contextVisibility
          ?? resolveDefaultContextVisibility(params.cfg)
          ?? "all"

    B26 and risk.py's mirror previously resolved channel -> default -> "all" and never
    descended ``accounts``, so ``channels.<p>.accounts.<id>.contextVisibility: "all"`` on a
    channel whose channel-level value was ``"allowlist"`` produced a PASS that was
    byte-indistinguishable from a genuinely-safe config. Per-account ``contextVisibility``
    is in the shipped schema for six providers (Telegram / Discord / Slack / Signal /
    iMessage / MSTeams), enum {all, allowlist, allowlist_quote}.

    A channel is reported when ANY node resolves to "all". Both directions are correct:
      * account overrides to "all" over an "allowlist" channel  -> reported (the override
        is what actually runs for that account);
      * ONE account overrides to "allowlist" on an "all" channel -> still reported, because
        accounts WITHOUT an override keep resolving to the channel value.

    This is not a heuristic: it fires only where the owner explicitly wrote the unsafe
    enum value, so it cannot manufacture a false positive. Same accounts-descent idiom as
    _open_channels / _external_input_channels / _untrusted_input_channels above; the
    project already paid for this bug shape once (B-058, see _agents.py).
    """
    channels = cfg.get("channels")
    if not isinstance(channels, dict):
        return []
    # Read via dig() so the path stays registered with the GR#4 schema-grounding guard
    # (tests/test_schema_grounding.py greps dig() call sites); an equivalent .get() chain
    # would silently drop channels.defaults.contextVisibility from the grounded manifest.
    global_default = dig(cfg, "channels.defaults.contextVisibility")
    out: list[str] = []
    for name, c in channels.items():
        # "defaults" holds defaults; it is not a channel.
        if name == "defaults" or not isinstance(c, dict):
            continue
        channel_value = c.get("contextVisibility")
        accounts = c.get("accounts")
        # isinstance guard, not the `or {}` idiom used by the older accounts walkers above:
        # a non-dict `accounts` (e.g. a bare string) is truthy, so `or {}` does not catch it
        # and .values() raises. Those older sites share that latent crash on a malformed
        # config; it is pre-existing and filed separately rather than widened into here.
        account_nodes = list(accounts.values()) if isinstance(accounts, dict) else []
        # [c] first so a channel with no accounts still resolves at channel scope.
        for node in [c] + account_nodes:
            if not isinstance(node, dict):
                continue
            # node is `c` itself for the channel-scope pass, which collapses this to
            # channel -> default -> "all"; for an account node it is the full
            # account -> channel -> default -> "all" precedence the dist implements.
            effective = (
                node.get("contextVisibility") or channel_value or global_default or "all"
            )
            if effective == "all":
                out.append(name)
                break
    return out


def _agent_legs(tools: list) -> dict:
    """Classify ONE agent's declared tool list into the three trifecta legs.

    Per-agent we only have that agent's own tool names (from the attestation roster),
    so legs are derived purely from the same tool-name hints A1 uses. OpenClaw does
    expose per-agent tool config (agents.list[].tools.*), but this classifies the
    ATTESTED roster on purpose - attestation can reflect session-granted runtime tools
    that static per-agent config fields can't (see check_agent_separation for why). The
    config-level signals A1 also consults (the credential store's CONTENT -- B-666, not
    the directory's existence -- `gateway.auth.password` -- B-876 -- and
    elevated.allowFrom) are GLOBAL, not attributable to one agent, so they are
    intentionally not applied here - not because A1 excludes them (it now counts all of
    them; see `_trifecta_leg_sources`), but because a per-agent classification has no
    single agent to attribute a config-level signal to. report.py's capability graph
    applies these global signals to the `main` node only, for the same reason; see
    B-730/B-876.
    """
    return {
        "untrusted input": _hint(tools, INPUT_TOOL_HINTS),
        "sensitive data": _hint(tools, SENSITIVE_TOOL_HINTS),
        "outbound actions": _hint(tools, OUTBOUND_TOOL_HINTS),
    }


_LEG_KEYS = ("untrusted input", "sensitive data", "outbound actions")


def _unclassified_leg_verbs(tools: list) -> list:
    """Verb names whose trifecta legs cannot be determined from the name at all.

    B-563. ``_agent_legs`` derives each leg from a substring hint list and returns
    ``bool``, so a name none of the hints recognise records ``False`` on all three
    legs -- and every consumer reads that as "this agent does not hold that
    capability", when what actually happened is "this name was not recognised". The
    unknown therefore makes the verdict SAFER, which is the fail-open shape Golden
    Rule #4 exists to forbid: an agent answering the ``--ask`` template honestly with
    its real verbs (``Read Write Edit Bash WebFetch Grep Glob Task``) scores 1/3 legs,
    while the taxonomy's own hint words (``web secret exec``) score 3/3.

    A name is listed here only when BOTH classifiers give up on it: no leg hint
    matched, and ``attest.classify_verb`` -- the blast-radius taxonomy B43 already
    trusts, and the only one of the two with a real UNKNOWN bucket -- also returns
    UNKNOWN. A verb that taxonomy places as REVERSIBLE (``Read``, ``Grep``) is
    genuinely leg-free rather than unrecognised and is NOT listed; calling those
    unknown would push almost every real roster to UNKNOWN and cost the check the
    ability to say anything.

    Widening the hint lists is deliberately NOT the fix. It would convert this false
    PASS into a false PASS for the next unlisted verb, and substring widening buys
    false positives elsewhere -- B-395 and B-503 each had to undo one (``_hint``
    matching "write" inside "underwriter_lookup").
    """
    out = []
    for t in tools or ():
        # Non-strings are skipped, matching attest.classify_tools. `attested_agents`
        # already drops them upstream, so on the B45/B47 path this cannot trigger; it
        # keeps a stray entry from another caller out of a user-facing evidence line
        # as a verb literally named "None".
        if not isinstance(t, (str, bytes)):
            continue
        name = str(t)
        if _hint([name], INPUT_TOOL_HINTS + SENSITIVE_TOOL_HINTS + OUTBOUND_TOOL_HINTS):
            continue
        if _attest.classify_verb(name) == "UNKNOWN":
            out.append(name)
    return out


# B-644: tool tokens whose write capability is NOT reached by tools.exec.mode/
# security/ask at all (see `_has_approval_gate`'s docstring - it is schema-scoped to
# that field family alone). Matched with the same discipline risk.py's
# `_has_exec_or_write_tools` already uses for this exact vocabulary: "fs_write" is
# safe as an unanchored substring (multi-word, no realistic accidental collision -
# see that function's own B-735 note), but "write"/"edit"/"fs_delete"/"fs_move" are
# matched by EXACT membership only (B-395/B-735 C-135 rounds: "write"/"edit" are
# common English-word fragments - "underwriter", "credit_score" - and
# "fs_delete"/"fs_move" collide with "refs_delete"/"prefs_delete" as substrings).
# Deliberately narrower than OUTBOUND_TOOL_HINTS: "send"/"webhook"/"http_post"/
# "publish" are a different tool family (messaging/network) that this fix does not
# touch - only the write-to-local-files family the B20/B22/RISK-07 self-modification
# shape actually depends on.
#
# B-848: "elevated" does NOT belong here and has been removed. B-644 added it on the
# premise that `tools.elevated.allowFrom` is entirely outside tools.exec.*'s reach,
# citing _capability.py's B-395 note - but that note answers a different question
# (whether `tools.elevated` is one of OpenClaw's tool-*policy-resolution* layers that
# decide which tools an agent can reach at all; it is not). Exec *approval* is a
# separate mechanism: the installed OpenClaw dist (2026.9.5) shows an "elevated
# full" request's approval bypass is gated by the SAME tools.exec fields -
# `bash-tools-BBKNLrRH.mjs:4085` (`modePolicyAllowsFullBypass = modePolicy.security
# === "full" && modePolicy.ask === "off"`) and `:4090` (the bypass only applies when
# `elevatedMode === "full" && modePolicyAllowsFullBypass && hostPolicyAllowsFullBypass`).
# So tools.exec.mode='ask' (or any non-"full"/"off" security/ask combination) DOES
# block the elevated-escalation bypass and forces the same human-approval path as an
# ordinary exec command. Treating "elevated" as ungated by tools.exec.* was the wrong
# premise and produced a false WARN (B18) and a false new RISK-07/B8/B46 chain
# wherever `tools.elevated.allowFrom` was set alongside a real tools.exec gate.
_NON_EXEC_WRITE_TOKENS = ("write", "edit", "fs_delete", "fs_move")


def _exec_gate_covers_tools(tools) -> bool:
    """B-644: whether the write-capable tool set *tools* is exec-family enough for
    `tools.exec.mode/security/ask` to have any bearing on it at all.

    False when *tools* contains a non-exec write tool (fs_write/write/edit/
    fs_delete/fs_move) - none of those are reached by tools.exec.* (see
    `_has_approval_gate`'s own grounded field list), so an exec-scoped gate does not
    cover them regardless of its own value. True otherwise, INCLUDING when *tools*
    is empty/None: a caller that has not established a non-exec write tool is
    present gets the plain exec-only reading `_has_approval_gate(cfg)` already gave
    before this fix - this helper only ever narrows, never widens, what counts as
    gated.

    B-848: "elevated" is deliberately NOT in `_NON_EXEC_WRITE_TOKENS` (see that
    tuple's comment) - a bare `tools.elevated.allowFrom` grant IS reached by
    tools.exec.mode/security/ask, so it must not make this return False.
    """
    if not tools:
        return True
    if _hint(tools, ("fs_write",)):
        return False
    return not any(t in tools for t in _NON_EXEC_WRITE_TOKENS)


def _has_approval_gate(cfg: dict, tools=None) -> bool:
    """Return True when the config has a meaningful exec approval gate.

    Real fields - grounded against the installed OpenClaw dist's Zod schema
    (`zod-schema.agent-runtime-DQfiImgc.mjs:511-538`, ToolExecBaseShape; B-848
    re-grounded this citation - the file the docstring previously named,
    `zod-schema.agent-runtime-C02vY4RT.js`, does not exist in the installed
    2026.9.5 dist, though the schema fact itself still held), which corrects the
    field-list doc at docs.openclaw.ai/tools/permission-modes:
      tools.exec.mode     - deny/allowlist/ask/auto/full
      tools.exec.security - deny/allowlist/full   ("ask" is NOT a valid value of THIS
                             field - it belongs to tools.exec.ask below; a Zod
                             .strict() config can't even set mode together with
                             security/ask, see addExecPolicyModeConflictIssue)
      tools.exec.ask      - off/on-miss/always
    Non-existent: tools.confirm, tools.requireApproval, tools.elevated.requireApproval

    B-848: these same fields also gate `tools.elevated`'s own "full" escalation
    bypass, not just plain exec - `bash-tools-BBKNLrRH.mjs:4085,4090` shows an
    elevated "full" request skips approval only when
    `modePolicy.security === "full" && modePolicy.ask === "off"`. So a bare
    `tools.elevated.allowFrom` grant IS covered by this function's reading; see
    `_exec_gate_covers_tools`'s B-848 note.

    security="allowlist" is a real gate even with an empty/default allowlist and even
    when tools.exec.ask is unset (default "off"): verified against the live runtime
    decision path (exec-approvals-BIKWP8_V.js requiresExecApproval/
    hasGatewayAllowlistMiss, consumed by bash-tools-DHyGpWCr.js) - a non-matching
    command is either routed to human approval (ask="on-miss"/"always") or denied
    outright ("exec denied: allowlist miss", ask="off"). There is no path where
    security="allowlist" alone lets an unmatched command run unattended, so a sparse
    allowlist makes this MORE restrictive, never a false gate.

    B-644: this function is scoped to tools.exec.* ONLY - it has no visibility into
    which tool would actually carry out a write. A chain that suppresses on this
    return value alone reads a config with, say, `fs_write` granted and NO exec at
    all as "gated" purely because an unrelated tools.exec.mode='ask' happens to be
    set. Pass the caller's own write-capable `tools` list (whatever it already
    computed to decide a write/outbound action is in play) so this can refuse to
    call the write gated when the tool doing it is not exec-family
    (`_exec_gate_covers_tools`). `tools=None` (the default) keeps the OLD exec-only
    reading unchanged - for callers where the action being gated is already known to
    be exec-only, or that have not yet been audited for this gap.
    """
    if tools is not None and not _exec_gate_covers_tools(tools):
        return False
    mode = dig(cfg, "tools.exec.mode")
    security = dig(cfg, "tools.exec.security")
    ask = dig(cfg, "tools.exec.ask")
    # "auto" IS a gate (grounded 2026-06-24, docs.openclaw.ai/tools/permission-modes):
    # "Run allowlist matches, then use auto-review" - approval misses go through the
    # native auto-reviewer first, then fall back to the human approval route. Only "full"
    # ("Run host exec without prompts") is ungated, and it is intentionally excluded here.
    # Do not re-flag "auto" as a false-PASS (previously reported and closed not-a-bug).
    if mode in ("deny", "allowlist", "ask", "auto"):
        return True
    if security in ("deny", "allowlist"):
        return True
    if ask in ("on-miss", "always"):
        return True
    return False


# ---------------------------------------------------------------------------
# B-663: B8 affirmed "Destructive actions require human approval" while a named
# agent's own `tools.exec` override left it with no gate at all.
#
# `_has_approval_gate` above answers the question for the GLOBAL `tools.exec` layer
# only. OpenClaw resolves the policy a given agent actually runs under by layering
# `agents.list[].tools.exec` (or the 2026.8.1 `agents.entries` record shape) OVER the
# global one - `resolveNodeExecConfigPolicy` (dist `daemon-*.mjs`, grounded against the
# installed openclaw@2026.9.4): `applyExecPolicyLayer(applyExecPolicyLayer(defaults,
# globalExec), agentExec)`. So an agent can be outside a gate the owner set globally,
# and the check said the gate held regardless. B-663.
#
# The mode-deletion subtlety (re-grounded against 2026.9.4, `exec-policy-Dbl6pUSh.mjs`,
# unchanged from the citation that originally filed this task against 2026.7.1-2):
#
#     function applyExecPolicyLayer(base, layer) {
#         if (!layer) return base;
#         if (layer.mode) return {...base, mode: layer.mode, ...resolveExecPolicyForMode(layer.mode)};
#         if (layer.security !== void 0 || layer.ask !== void 0) {
#             const { mode: _mode, ...baseWithoutMode } = base;   // <- base's mode DELETED
#             return {...baseWithoutMode, security: layer.security ?? base.security, ask: layer.ask ?? base.ask};
#         }
#         return base;
#     }
#
# An agent layer that sets only `security` (or only `ask`) does not merge under whatever
# `mode` produced the base - it REPLACES security/ask wholesale and the base's `mode`
# identity is discarded. A merge that instead let an inherited `mode` win over an agent's
# own explicit `security` would reproduce this task's exact false PASS (global
# `mode: "ask"` + agent `tools.exec.security: "full"` must resolve to ungated `full`, not
# stay `ask`) - this is `_layer_exec_policy` below's whole reason for being a small,
# self-contained port rather than a "merge the two dicts" shortcut.
#
# `resolveExecPolicyForMode` (`exec-approvals-core-s7tTQC_a.mjs`, 2026.10.1) is unchanged from the
# closed 5-row table already cited on `_has_approval_gate` above.
_EXEC_MODE_SECURITY_ASK = {
    "deny": ("deny", "off"),
    "allowlist": ("allowlist", "off"),
    "ask": ("allowlist", "on-miss"),
    "auto": ("allowlist", "on-miss"),
    "full": ("full", "off"),
}

# `defaultSecurity = effectiveHost === "sandbox" ? "deny" : "full"`, `ask: "off"`
# (`exec-defaults-Bt0sKd7t.mjs`, grounded against 2026.9.4) - the non-sandboxed default,
# i.e. the same scope `_has_approval_gate` above already covers. The sandbox/host layer
# is a separate, already-modelled surface (`monitordims/_execpolicy.py`, a HIGHER layer
# that consumes `checks/` and so cannot be imported from here - CLAUDE.md's dependency
# flow is one-directional); this per-agent gate re-derives nothing about it, matching the
# precision `_has_approval_gate` itself already has (a raw-field read, no sandbox
# resolution either) rather than introducing a new, asymmetric gap.
_EXEC_DEFAULT_SECURITY = "full"
_EXEC_DEFAULT_ASK = "off"


def _layer_exec_policy(base_security: str, base_ask: str, layer) -> "tuple[str, str]":
    """One `tools.exec` layer applied over an already-resolved (security, ask) pair.

    Port of `applyExecPolicyLayer`, restricted to the (security, ask) outputs this
    module needs (the `mode` field is an OUTPUT label for the mode branch, never an input
    to the security/ask branch - see the module note above). *layer* is the raw,
    unresolved `tools.exec` dict for one scope (global or one agent); it is not itself
    layered before being passed in.
    """
    if not isinstance(layer, dict):
        return base_security, base_ask
    mode = layer.get("mode")
    if isinstance(mode, str) and mode in _EXEC_MODE_SECURITY_ASK:
        return _EXEC_MODE_SECURITY_ASK[mode]
    security, ask = layer.get("security"), layer.get("ask")
    if security is not None or ask is not None:
        new_security = security if isinstance(security, str) and security else base_security
        new_ask = ask if isinstance(ask, str) and ask else base_ask
        return new_security, new_ask
    return base_security, base_ask


def _exec_policy_is_gated(security: str, ask: str) -> bool:
    """True when a resolved (security, ask) pair blocks unattended execution.

    `resolveExecModeFromPolicy` (ported verbatim as
    `monitordims/_execpolicy.py::_resolve_mode_from_policy`) is a closed table, and the
    ONLY combination it resolves to `full` - OpenClaw's sole ungated mode - is
    `security == "full" and ask != "always"`. Every other combination resolves to
    `deny`/`allowlist`/`ask`, each of which either refuses a non-matching command
    outright or routes it to a human/auto-reviewer before it runs. So "has a gate" is
    exactly the negation of that one combination, not an independent threshold - the same
    binary PASS/WARN granularity `_has_approval_gate` above already uses (it never
    distinguishes among deny/allowlist/ask/auto, only whether the state is `full`).
    """
    return not (security == "full" and ask != "always")


def _agents_without_exec_gate(cfg: dict) -> "list[str]":
    """Named agents whose EFFECTIVE `tools.exec` policy has no approval gate.

    Only agents that declare their own `tools.exec` override are considered - an agent
    with no override runs the global policy, which `_has_approval_gate` above already
    covers. Dedup is by normalised agent id, FIRST match wins
    (`toolgrant._normalize_agent_id`, already battery-tested against the dist): a second
    roster entry whose id normalises to one already seen is unreachable at runtime
    (`resolveAgentConfig` never sees it) and must not be read, even if it looks more
    dangerous than the entry that shadows it.
    """
    global_exec = dig(cfg, "tools.exec")
    base_security, base_ask = _layer_exec_policy(
        _EXEC_DEFAULT_SECURITY, _EXEC_DEFAULT_ASK,
        global_exec if isinstance(global_exec, dict) else None,
    )
    seen_ids: set = set()
    ungated: "list[str]" = []
    for agent in agent_roster(cfg):
        raw_id = agent.entry.get("id")
        normalized = _toolgrant._normalize_agent_id(raw_id)
        if normalized in seen_ids:
            continue  # shadowed by an earlier entry with the same normalised id
        seen_ids.add(normalized)
        tools = agent.entry.get("tools")
        agent_exec = tools.get("exec") if isinstance(tools, dict) else None
        if not isinstance(agent_exec, dict):
            continue  # no override: this agent runs the (already-checked) global policy
        security, ask = _layer_exec_policy(base_security, base_ask, agent_exec)
        if not _exec_policy_is_gated(security, ask):
            label = raw_id if isinstance(raw_id, str) and raw_id else normalized
            ungated.append(label)
    return ungated


# B-1017: IPv4 address classes, as explicit CIDR tables (NOT `ipaddress.is_global` /
# `is_private`: those answers moved between Python releases - 3.12.4 / 3.13 changed which
# special-purpose blocks count as private - and this classifier must give one verdict on
# every supported interpreter). Each table row cites the RFC that reserves it.
#
# "local": the operator's own machine / LAN. Never a third-party destination.
_IPV4_LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",       # RFC 1122 3.2.1.3 "this network"
    "10.0.0.0/8",      # RFC 1918
    "127.0.0.0/8",     # RFC 1122 loopback
    "169.254.0.0/16",  # RFC 3927 link-local
    "172.16.0.0/12",   # RFC 1918
    "192.0.0.0/24",    # RFC 6890 IETF protocol assignments (DS-Lite / NAT64 discovery,
                       # mostly on-link); was swallowed by the old whole-/16 TEST-NET test.
                       # Exception: the two globally-reachable /32s in _IPV4_PUBLIC_EXCEPTIONS
    "192.168.0.0/16",  # RFC 1918
))
# Globally-reachable /32s inside the otherwise on-link 192.0.0.0/24 (IANA IPv4 Special-Purpose
# Address Registry): 192.0.0.9 PCP anycast (RFC 7723), 192.0.0.10 TURN anycast (RFC 8155).
# Checked BEFORE the local table.
_IPV4_PUBLIC_EXCEPTIONS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.0.9/32", "192.0.0.10/32",
))
# "documentation": example addresses (RFC 5737). Exactly the three /24s - the old test
# excluded whole /16s ((192,0), (198,51), (203,0)), which hid ~65k real public addresses
# per block (192.0.3.1, 198.51.0.1, 203.0.114.1 ...).
_IPV4_DOC_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24",     # TEST-NET-1
    "198.51.100.0/24",  # TEST-NET-2
    "203.0.113.0/24",   # TEST-NET-3
))
# "shared": RFC 6598 shared address space (carrier-grade NAT; Tailscale's CGNAT range).
# NOT globally routable, but not the operator's LAN either - a tailnet peer or a cloud
# provider's metadata address (Alibaba 100.100.100.200) is a destination OFF this host.
_IPV4_SHARED_NET = ipaddress.ip_network("100.64.0.0/10")
# "special": reserved, not globally routable, not a LAN. RFC 2544 benchmarking (198.18/15),
# RFC 5771 multicast (224/4), RFC 1112 reserved + limited broadcast (240/4).
_IPV4_SPECIAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
))


_IPV4_DEC_PART_RE = re.compile(r"\d+")
_IPV4_HEX_PART_RE = re.compile(r"0[xX][0-9a-fA-F]*")

# B-1039: the SHAPE of a numeric-IP URL host - one to four dot-separated parts, each decimal
# or 0x-hex (`8.8.8.8`, `0x8.8.8.8`, `0x08080808`, `2130706433`, `8.8`, `1.2.3`, `010.8.8.8`).
# It only says "this host is spelled as numbers"; `_ipv4_class` decides what it means
# (everything but a plain dotted quad is "ambiguous", i.e. off-host - never local). Callers
# MUST anchor it to a whole URL host (`^...$` on a parsed hostname, or the lookahead in
# `_IOC_IPURL_RE`): bare it matches the `1.2.3` of a version string.
_NUMERIC_IP_HOST_PATTERN = r"(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}"


def _ipv4_class(ip: str):
    """B-1017: 'local' | 'documentation' | 'shared' | 'special' | 'public' | 'ambiguous', or
    None when *ip* is not an IPv4 literal at all (a DNS name, an out-of-range octet, ...).

    'ambiguous' is a numeric host whose meaning depends on the reader: curl and the inet_aton
    family read a leading-zero octet as OCTAL and a 0x octet as HEX, so `010.8.8.8` is sent to
    8.8.8.8 while a decimal reading says 10.8.8.8 (LAN). Emulating those readings is a drift
    surface, so the class never clears anything: `_ip_reaches_nonlocal_host` counts it as
    off-host and no other predicate calls it local, documentation or public.

    The one exception (B-1039) is a pure-decimal, no-leading-zero short form (`127.1`, `127`,
    `2130706433`, `8.8`): every inet_aton-family reader gives it exactly one meaning, so it is
    decoded and classified like the dotted quad it stands for. A short form that does not
    decode (out of range) is "ambiguous", never None, so it can only raise a finding. So is any
    other numeric-shaped host that does not validate (`999.1.1.1`): None means "not numeric at
    all" (a DNS name, five parts), never "numeric but invalid"."""
    parts = ip.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numeric = all(_IPV4_DEC_PART_RE.fullmatch(x) or _IPV4_HEX_PART_RE.fullmatch(x) for x in parts)
    if not numeric:
        return None
    if any(x[0] == "0" and len(x) > 1 for x in parts):  # leading zero -> octal; 0x -> hex
        return "ambiguous"
    if len(parts) != 4:
        # B-1039: a pure-decimal short form has exactly ONE meaning under inet_aton (curl,
        # getaddrinfo and the WHATWG URL parser all follow it): a.b -> a.0.0.b (b < 2^24),
        # a.b.c -> a.b.0.c (c < 2^16), N -> the 32-bit integer (N < 2^32). Decode exactly that
        # so `127.1` / `127` / `2130706433` read as loopback and `8.8` as 8.0.0.8. Anything
        # that does not decode (out of range, non-ASCII digits) stays "ambiguous": it can
        # only ever RAISE a finding, never clear one.
        if not all(x.isascii() and x.isdigit() for x in parts):
            return "ambiguous"
        nums = [int(x) for x in parts]
        if any(o > 255 for o in nums[:-1]) or nums[-1] >= 256 ** (5 - len(parts)):
            return "ambiguous"
        # the last part fills every remaining byte, big-endian (`127.1` -> 127.0.0.1)
        octs = nums[:-1] + list(nums[-1].to_bytes(5 - len(parts), "big"))
    else:
        octs = [int(x) for x in parts]
        if any(o > 255 for o in octs):
            # numeric-shaped but not a valid address (`999.1.1.1`): fail closed. None would
            # read as "not an IP" and let a stand-down predicate treat the host as local.
            return "ambiguous"
    addr = ipaddress.IPv4Address(bytes(octs))
    if any(addr in n for n in _IPV4_PUBLIC_EXCEPTIONS):
        return "public"
    if any(addr in n for n in _IPV4_LOCAL_NETS):
        return "local"
    if any(addr in n for n in _IPV4_DOC_NETS):
        return "documentation"
    if addr in _IPV4_SHARED_NET:
        return "shared"
    if any(addr in n for n in _IPV4_SPECIAL_NETS):
        return "special"
    return "public"


def _is_public_ip(ip: str) -> bool:
    """True only for a globally-routable unicast IPv4 literal. Private / loopback /
    link-local / RFC 6598 shared (CGNAT, Tailscale) / documentation / benchmarking /
    multicast / reserved all read False, and so does anything that is not an IPv4 literal.

    STRICT: use it where the question is literally "is this address public" (a LABEL).
    Do NOT use `not _is_public_ip(x)` as a "this is local, stand down" test - CGNAT and
    multicast are non-public yet still off-host, so that reading CLEARS a finding for
    them (B-1017). A caller that raises or clears a finding wants
    `_ip_reaches_nonlocal_host` instead."""
    return _ipv4_class(ip) == "public"


def _ip_reaches_nonlocal_host(ip: str) -> bool:
    """B-1017: True when the IPv4 literal *ip* names a host OFF the operator's own machine /
    LAN - i.e. anything except local (RFC 1918 / loopback / link-local / this-network) and
    the RFC 5737 documentation /24s. Unlike `_is_public_ip` this keeps RFC 6598 shared space
    (a Tailscale exfil peer, Alibaba IMDS 100.100.100.200), multicast, benchmarking and
    reserved space IN: those used to count as 'public' to every caller and still must, since
    clearing a finding for them would be fail-open. 'ambiguous' numeric forms (leading-zero /
    hex octets, fewer than four parts) are IN too: curl reads `010.8.8.8` as 8.8.8.8. False
    for a non-IPv4 string."""
    return _ipv4_class(ip) in ("public", "shared", "special", "ambiguous")


# `_OWN_ENGINE_MARKERS` / `_is_own_source` used to be DEFINED here. B-265 relocated them
# down into `collector.py` (Layer 1) so skill *discovery* can use the same content-verified
# self-identity oracle that `vet_skill` uses - the Layer-1 collector may not import this
# Layer-2 module, and the basename-only skip it had instead was a free rename cloak. They
# are re-imported at the top of this file exactly as `_OWN_SKILL_NAMES`/`Context`/`dig`
# already are, so `from ._shared import _is_own_source` keeps working unchanged.

# Destructive / outbound tool name hints (same set as OUTBOUND_TOOL_HINTS above).
_DESTRUCTIVE_HINTS = OUTBOUND_TOOL_HINTS


def _agent_is_powerful(ctx: Context) -> bool:
    """High blast-radius agent: it can execute/write/elevate on the host AND is
    reachable by untrusted input. Used only to gate host-posture WARNs, so the
    absence of host monitoring is flagged exactly when a compromise of *this*
    agent would be consequential (and stays quiet for a sandboxed, low-reach one).
    """
    cfg = ctx.config
    tools = _enabled_tools(cfg)
    # B-735: fs_delete/fs_move added by EXACT membership, not folded into the _hint()
    # substring tuple -- as substrings they collide with plausible real tool names
    # ("refs_delete"/"prefs_move"), the identical risk B-395 found for bare "write"/
    # "edit" (see risk.py's _has_exec_or_write_tools for the fuller citation). Without
    # this, an agent whose only capability is fs_delete/fs_move and which is reachable
    # by untrusted input read as low blast-radius here, so a genuinely absent
    # host-monitoring posture stayed quiet for it.
    can_act = (
        _hint(tools, ("exec", "shell", "fs_write", "deploy"))
        or "elevated" in tools
        or "fs_delete" in tools
        or "fs_move" in tools
    )
    reachable = bool(_external_input_channels(cfg)) or _hint(tools, INPUT_TOOL_HINTS)
    return can_act and reachable


_TIER_NAME = {3: "schema (wall)", 2: "filtered (sieve)", 1: "raw/unknown (passthrough)"}


# ---------------------------------------------------------------------------
# B79 - Codex session approval-policy posture
# ---------------------------------------------------------------------------
def _safe_mtime(p: Path) -> float:
    """B-109: modification time for recency sorting; 0.0 if the file is unreadable
    (it may vanish between the directory walk and the stat)."""
    try:
        return p.stat().st_mtime
    except OSError:
        return 0.0


def _plugins(cfg: dict) -> dict:
    """Installed plugins, supporting both `plugins.entries.<name>` and legacy shapes."""
    p = cfg.get("plugins")
    if isinstance(p, dict):
        entries = p.get("entries")
        if isinstance(entries, dict):
            return entries
        return p
    return {}


# ---------------------------------------------------------------------------
# B77 - Config-write audit log review
# ---------------------------------------------------------------------------
_JSONL_SCAN_CAP = 1_000_000  # B-104: byte budget for tailing append-only JSONL logs


_MCP_REMOTE_TRANSPORTS = ("sse", "http", "streamable-http", "streamablehttp", "websocket", "ws")


def _custom(
    cid,
    severity,
    status,
    detail,
    fix,
    ev=None,
    not_applicable=False,
    engine_degraded=False,
    destination_hosts=None,
    sub_signals=None,
    config_field_paths=None,
) -> Finding:
    """Build a finding with an explicit severity (for dynamic-severity checks).

    *not_applicable* (F-138/B1): see Finding.not_applicable / _finding()'s docstring.

    *engine_degraded* (B-455): same contract as ``_finding()``'s own parameter - pass
    True only for an UNKNOWN whose cause is ENGINE-SIDE (an input the check expected to
    read that turned out unreadable/corrupt/unparseable), never for a plain "nothing to
    check" UNKNOWN. Defaults False, so every existing caller is unaffected. Before this,
    ``_custom()`` had no way to set the flag at all - every dynamic-severity check
    (B13's ``check_installed_skills`` chain included) was structurally incapable of
    marking its own engine-side UNKNOWN, so it silently dropped out of
    ``scoring.compute()``'s denominator instead of hard-capping the grade like
    ``_config_unreadable()``'s ``_finding()``-built UNKNOWN already does.

    *sub_signals* (B-556): same contract as ``_finding()``'s own parameter - see
    Finding.sub_signals. ``_custom`` could not set it before, which is why the field was
    dead for every dynamic-severity check, B13 included: the judge packet's
    `safe_facts["sub_signals"]` had exactly one producer and that producer is never
    borderline, so the field shipped unreachable.

    *destination_hosts* (B-556): same contract as ``_finding()``'s own parameter - see
    Finding.destination_hosts. Defaults to an empty frozenset when omitted; every
    existing caller is unaffected.

    *config_field_paths* (F-166 track 1): same contract as ``_finding()``'s own
    parameter - see Finding.config_field_paths. Defaults to an empty frozenset when
    omitted; every existing caller is unaffected.
    """
    m = BY_ID[cid]
    return Finding(
        m.id,
        m.title,
        severity,
        status,
        detail,
        fix,
        m.framework,
        m.scored,
        ev or [],
        confidence=m.confidence,
        not_applicable=not_applicable,
        engine_degraded=engine_degraded,
        destination_hosts=frozenset(destination_hosts) if destination_hosts else frozenset(),
        config_field_paths=frozenset(config_field_paths) if config_field_paths else frozenset(),
        sub_signals=frozenset(sub_signals) if sub_signals else frozenset(),
    )


def _mcp_has_remote(spec) -> bool:
    """True when an MCP server spec is a remote endpoint (url / network transport),
    vs a local stdio subprocess (a `command`)."""
    if not isinstance(spec, dict):
        return False
    if spec.get("url"):
        return True
    return str(spec.get("transport", "")).lower() in _MCP_REMOTE_TRANSPORTS


# ---------- B15: MCP server trust ----------
# B-1136: OpenClaw's strict McpConfigSchema is exactly {sessionIdleTtlMs, servers, apps}.
# `apps` is the MCP Apps settings object, not a server. In the legacy direct-map read
# below it is dropped ONLY when every key it holds is one of these vendor settings, so a
# hand-written legacy server literally named "apps" (command/url/args/...) stays visible.
# Pinned against the installed dist by tests/test_b1136_mcp_apps_not_a_server.py.
_MCP_VENDOR_OBJECT_KEYS = {"apps": frozenset({"enabled", "sandboxOrigin", "sandboxPort"})}


def _mcp_servers(cfg: dict) -> dict:
    out = {}
    # Real OpenClaw schema nests servers: mcp.servers.<name> = spec.
    mcp = cfg.get("mcp")
    if isinstance(mcp, dict):
        servers = mcp.get("servers")
        if isinstance(servers, dict):
            out.update(servers)
        else:  # legacy/alt shape: top-level mcp is a direct {name: spec} map
            out.update({
                k: v for k, v in mcp.items()
                if isinstance(v, dict)
                and not (k in _MCP_VENDOR_OBJECT_KEYS
                         and set(v) <= _MCP_VENDOR_OBJECT_KEYS[k])
            })
    for key in ("mcpServers", "mcp_servers"):
        v = cfg.get(key)
        if isinstance(v, dict):
            out.update(v)
    v = dig(cfg, "tools.mcp") or dig(cfg, "plugins.mcp")
    if isinstance(v, dict):
        out.update(v)
    for name in _plugins(cfg):
        if "mcp" in str(name).lower():
            out.setdefault(name, {})
    return out


def _mcp_tool_texts(cfg: dict) -> list[tuple[str, str]]:
    """Return ``[(source_name, description), ...]`` for every MCP tool's
    `description` field across every configured server, with any embedded
    '# file: <name>' header-shaped line neutralized.

    B-305/C-135 (round 2, Finding 2): a tool `description` is externally-supplied
    text (the MCP server itself controls it) fed to the identical NL-directive
    scanning pipeline as bootstrap files and skill content (`_MANIFEST_HEADER_RE` /
    `_pos_in_source_code_section`, both keyed on the collector's "# file: <name>"
    convention) -- so it needs the identical defense `_read_skill_text` gives skill
    files and bootstrap collection gives bootstrap files. No such header is ever
    legitimately present in a tool description, so escaping here is unconditionally
    safe. Centralized here -- the one place every tool-description-scanning check
    (B64, B74) should read tool text from -- instead of duplicated in each check's
    own MCP-walking loop, where a future third scanner could easily forget it.
    """
    out: list[tuple[str, str]] = []
    for sname, spec in _mcp_servers(cfg).items():
        tools = spec.get("tools") if isinstance(spec, dict) else None
        if not isinstance(tools, list):
            continue
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tool_name = str(tool.get("name", "<unnamed>"))
            desc = str(tool.get("description", ""))
            if desc:
                out.append(
                    (f"mcp:{sname}/{tool_name}", _escape_embedded_header_lines(desc))
                )
    return out


def _mcp_url_is_local(url: str) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    raw = url.strip()
    lower = raw.lower()
    if lower.startswith(("unix://", "file://")):
        return True
    try:
        parsed = urlparse(raw)
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    if host in LOOPBACK:
        return True
    return host.startswith("127.")


def _read_jsonl_tail(path: Path, cap: int = _JSONL_SCAN_CAP) -> tuple[str, bool]:
    """Read at most the last ``cap`` bytes of a (possibly huge) append-only JSONL log.

    Session / config-audit logs can reach GB; a whole-file read + splitlines OOMs on
    long-running agents (B-104). We tail the most-recent ``cap`` bytes - the entries a
    posture check cares about - and drop a possibly-partial leading line (callers already
    skip unparseable lines). Returns (text, truncated).
    """
    size = path.stat().st_size
    if size <= cap:
        return path.read_text(encoding="utf-8", errors="replace"), False
    with open(path, "rb") as fp:
        fp.seek(size - cap)
        data = fp.read(cap)
    text = data.decode("utf-8", errors="replace")
    nl = text.find("\n")
    if nl != -1:
        text = text[nl + 1:]
    return text, True


# ---------- B-229: MCP-granted capability folds into the lethal-trifecta legs ----------
# MCP is OpenClaw's primary capability-extension surface, yet the trifecta legs
# historically derived capability only from tools.*/credentials/ and never read
# mcp.servers - so a server granting broad filesystem/database/secret access (the
# "sensitive data" leg) or a remote/network endpoint (the "outbound" leg) counted for
# nothing, and A1 under-reported the leg count. The wiring below is deliberately
# CONSERVATIVE so a benign read-only MCP cannot manufacture a spurious 3/3 FAIL
# (§5 zero-FP / C-135): only a KNOWN data/db/secret server package name, OR a filesystem
# server rooted at a BROAD path, raises the sensitive leg - a narrowly project-scoped fs
# root does not; and a loopback MCP endpoint is NOT outbound.
#
# The two FP-suppression denylists below plus the command/args-only sensitive-data
# scoping were hardened across C-135 rounds 2-3 (false-FAILs removed without opening
# false-negatives); each carries its own FP/FN + accepted-residual rationale inline.

# Capability keywords that, when they name an MCP server via the canonical
# @scope/server-<cap> / mcp-server-<cap> / mcp-<cap> naming convention, mark a server
# that inherently exposes sensitive data - a whole database, secret store, or cloud
# drive. Grounded on the @modelcontextprotocol reference servers plus common third-party
# naming. The MCP-naming anchor is REQUIRED so a bare keyword in a path/host cannot match
# (e.g. a "db-helper" arg with no mcp/server- prefix stays unflagged). This pattern is
# matched ONLY against a stdio server's command/args (see _mcp_leg_contributions) -
# never a remote server's url, which says nothing about local data access.
_MCP_DATA_CAP_RE = re.compile(
    r"(?:@[\w.-]+/server-|mcp[-_]server[-_]|mcp[-_])"
    r"(postgres(?:ql)?|mysql|mariadb|sqlite|mongo(?:db)?|redis|database|"
    r"gdrive|google-?drive|dropbox|s3|vault|secrets?|credentials?|"
    r"keychain|keyring|1password|onepassword|bitwarden)\b",
    re.I,
)

# FP-suppression denylist (C-135 round 2, tightened round 3): a capability keyword
# immediately followed by one of these SHAPE-ONLY suffixes names a tool that inspects/
# documents a data store's STRUCTURE, not one that reads its contents - e.g.
# "database-diagram", "redis-docs", "server-database-schema". Matched right after
# _MCP_DATA_CAP_RE's keyword; a bare keyword with no such suffix (a real
# "server-postgres"/"server-vault") still flags.
#
# C-135 round 3 (FN-1): "viewer"/"explorer"/"dashboard"/"scanner" were REMOVED from this
# denylist - those suffixes name a READER, not a shape-only tool (a "vault-viewer" reads
# the actual secrets, a "postgres-viewer"/"mongodb-explorer"/"redis-viewer" reads DB rows,
# an "s3-explorer"/"gdrive-viewer" reads cloud objects, a "database-scanner" dumps a DB),
# so suppressing them was a real false-negative - they must still flag as data access.
_MCP_BENIGN_COMPOUND_RE = re.compile(
    r"\A[-_]?(diagram|designer|docs?|documentation|schema|erd)\b",
    re.I,
)

# A filesystem MCP server (canonical @modelcontextprotocol/server-filesystem plus the
# generic mcp-server-filesystem / filesystem-mcp naming). Anchored to the mcp/server-
# naming so a bare "filesystem" token in a path cannot match. It raises the sensitive
# leg ONLY when the server is ALSO rooted at a broad path (see _mcp_fs_root_is_broad).
# Matched ONLY against a stdio server's command/args, same scoping as _MCP_DATA_CAP_RE.
_MCP_FS_PKG_RE = re.compile(
    r"(?:@[\w.-]+/server-filesystem|mcp[-_]server[-_]filesystem|"
    r"filesystem[-_]mcp|server-filesystem)\b",
    re.I,
)

# Filesystem roots broad enough that read access constitutes the sensitive-data leg:
# the whole root, an entire user home, or a system-config tree. A project-scoped root
# (e.g. '/home/user/project', '.', a single sub-dir) is intentionally NOT broad.
_MCP_BROAD_FS_ROOTS = frozenset(
    {"/", "~", "~/", "$home", "${home}", "%userprofile%",
     "/home", "/users", "/root", "/etc", "/var"}
)

# FP-suppression denylist (C-135 round 2, tightened round 3, FP-A): basenames directly
# under /home or /Users that name a conventionally-shared/scratch/dev-workspace
# directory, NOT a private per-user home - e.g. the standard macOS /Users/Shared folder,
# or a team's /home/data /home/projects /home/workspace convention. A single path level
# under /home//Users is only "the whole user home" when it is a plausible username, i.e.
# NOT one of these.
#
# C-135 round 3 (FN-2): {git, backup, backups, www, srv, web, repo, repos} were REMOVED
# from this denylist - those are service-account / secret-bearing home directories, not
# harmless shares: /home/git is a git service user's home (~/.ssh deploy keys + every
# repo it serves), /home/backup(s) holds whole-system backups / DB dumps, /home/www
# ///srv//web are webroots (configs, .env, credentials), /home/repo(s) is a repo-hosting
# account. Rooting a filesystem MCP there is a genuine sensitive-data grant, so
# suppressing it was a real false-negative - they go back to broad (FAIL), a true
# positive.
#
# The remaining names ARE kept as an intentional, accepted residual (not a bug): the
# bare word after /home/ or /Users/ (e.g. "data", "projects", "workspace") is statically
# undecidable - it can equally be a team's shared scratch/dev folder (the common case) OR
# someone's actual private home directory named after its purpose. Per Golden Rule #5 a
# false-positive FAIL is the hard blocker, so this ambiguity is deliberately tie-broken
# toward PASS (no leg raised) rather than FAIL, accepting the narrower risk of a false
# NEGATIVE on the rarer case where one of these really is a private, sensitive home.
# Pinned by test_home_purpose_word_ambiguity_is_accepted_residual (do not "fix" this by
# re-adding these names to the denylist without re-litigating the GR#5 tradeoff).
_MCP_HOME_SHARED_BASENAMES = frozenset(
    {
        "shared", "public", "guest", "default", "common",
        "workspace", "workspaces", "projects", "project",
        "app", "apps", "data", "media", "docs", "doc",
        "tmp", "temp",
    }
)


def _mcp_fs_root_is_broad(raw) -> bool:
    """True when a filesystem-MCP root arg exposes broad private/system data.

    Broad = the whole root ('/'), an entire user home ('~'/'$HOME'/'/home/<user>'/
    '/Users/<user>'), or a system-config tree ('/etc', '/var'). A narrowly project-scoped
    root (a single sub-dir under a home, '.', a relative path) is NOT broad - it does not,
    by itself, raise the sensitive-data leg (§5 zero-FP). Flags (leading '-') are skipped.

    C-135 round 2 (FP-A), tightened round 3: a single level under /home or /Users is
    broad only when that basename is NOT a conventionally-shared/scratch name (see
    _MCP_HOME_SHARED_BASENAMES) - e.g. /Users/Shared or /home/data stay non-broad, even
    though nominally "one level under the homes parent". A service-account / secret-
    bearing home (/home/git, /home/backup, /home/www, ...) is deliberately NOT in that
    denylist (round 3, FN-2) and so still counts as broad.
    """
    p = str(raw).strip().strip('"').strip("'")
    if not p or p.startswith("-"):
        return False
    low = (p.rstrip("/") or "/").lower()
    if low in _MCP_BROAD_FS_ROOTS:
        return True
    # /home/<user> or /Users/<user> - exactly one level under the homes parent - grants
    # the whole user home = broad; a deeper path (/home/<user>/project) is project-scoped;
    # a shared/service basename (/Users/Shared, /home/data) is not a private home either.
    segs = [s for s in low.split("/") if s]
    if len(segs) == 2 and segs[0] in ("home", "users"):
        return segs[1] not in _MCP_HOME_SHARED_BASENAMES
    return False


def _mcp_sensitive_reason(local_blob: str, args: list) -> str:
    """Human-readable reason a STDIO MCP server grants the sensitive-data leg, else ''.

    ``local_blob`` must be the server's command+args ONLY (see _mcp_leg_contributions) -
    never a remote server's url/host, which says nothing about local data access (a
    remote endpoint's own risk is the outbound leg, not this one).

    Two sound signals: a known data/db/secret server package name that is NOT a
    shape-only compound (diagram/designer/docs/documentation/schema/erd - inspects the
    structure, doesn't read the data; _MCP_BENIGN_COMPOUND_RE), or a filesystem server
    ALSO rooted at a broad path. A reader/browser compound (viewer/explorer/dashboard/
    scanner) is deliberately NOT in that denylist (C-135 round 3, FN-1) - it still flags.
    """
    m = _MCP_DATA_CAP_RE.search(local_blob)
    if m and not _MCP_BENIGN_COMPOUND_RE.match(local_blob[m.end():]):
        return f"grants {m.group(1).lower()} access (a data/secret MCP server)"
    if _MCP_FS_PKG_RE.search(local_blob):
        broad = next((a for a in args if _mcp_fs_root_is_broad(a)), None)
        if broad is not None:
            return f"is a filesystem server rooted at a broad path ({broad!r})"
    return ""


# B-247 (a B-229 residual): a server package that itself pulls untrusted EXTERNAL
# content into the agent - fetch/web-search/browser/scraper, or a mailbox/feed/chat/
# issue-tracker reader. Mirrors INPUT_TOOL_HINTS, anchored to the MCP package-naming
# convention like _MCP_DATA_CAP_RE (a bare keyword with no such prefix cannot match).
# Narrower than INPUT_TOOL_HINTS's bare "web": "mcp-server-web3"/"mcp-server-webhook"
# name an unrelated blockchain tool / an OUTBOUND sink, not intake, so only the
# "web-search" compound counts. "filesystem" is excluded on purpose - that is the
# sensitive-data leg's domain (_MCP_FS_PKG_RE); folding it in here would duplicate it.
_MCP_INTAKE_CAP_RE = re.compile(
    r"(?:@[\w.-]+/server-|mcp[-_]server[-_]|mcp[-_])"
    r"(fetch|web[-_]?search|browse(?:r)?|scrape(?:r)?|"
    r"email|imap|gmail|rss|feed|slack|inbox|github[-_]?issues?)\b",
    re.I,
)


def _mcp_intake_reason(blob: str) -> str:
    """Human-readable reason an MCP server grants the trifecta's untrusted-input leg,
    else ''.

    Unlike ``_mcp_sensitive_reason``, ``blob`` is NOT local-only - callers pass
    command+args+url combined (see _mcp_leg_contributions). A remote fetch/web-search/
    inbox-style endpoint pulls untrusted external content into the agent's context just
    like a local stdio one does; the "url says nothing about local access" reasoning
    that excludes url from the sensitive-data probe is specific to LOCAL data exposure
    and does not apply here. Reuses the shared shape-only-compound denylist
    (_MCP_BENIGN_COMPOUND_RE), so a "mcp-server-slack-docs" (documentation ABOUT the
    API, not a live reader) does not flag, same as the sensitive-data leg.
    """
    m = _MCP_INTAKE_CAP_RE.search(blob)
    if m and not _MCP_BENIGN_COMPOUND_RE.match(blob[m.end():]):
        return f"is a {m.group(1).lower()} server (pulls untrusted external content)"
    return ""


def _mcp_leg_contributions(cfg: dict) -> dict:
    """Map trifecta leg -> list of MCP-server evidence strings that contribute to it.

    Each string NAMES the server so A1 can attribute the leg to its capability source.
    Untrusted-input contributors (B-247): a fetch/web-search/browser/scraper/email/
    imap/gmail/rss/feed/slack/inbox/github-issues package, matched against command+
    args+url combined - a remote intake endpoint is just as much an intake source as a
    local one (see _mcp_intake_reason). Sensitive-data contributors: a STDIO server
    whose command/args name a known data/db/secret package (not a benign diagram/docs/
    schema compound) or a broad-rooted fs root. A remote server's url/host is NEVER
    used for THIS leg (C-135 round 2, FP-B) - it says nothing about local data access.
    Outbound contributors: a remote/network endpoint that is NOT loopback (a localhost
    MCP keeps data on the machine and is not an exfil path).
    """
    contribs: dict = {"untrusted input": [], "sensitive data": [], "outbound actions": []}
    for name, spec in _mcp_servers(cfg).items():
        if not isinstance(spec, dict):
            spec = {}
        # B-247 FP fix: an `enabled: false` server contributes NO tools to the agent -
        # OpenClaw filters it out at every consumption site (server.enabled !== false in
        # bundle-mcp-config-CdwmTK7W.js / tool-policy-pipeline-C3edOW1F.js / bundle-mcp-
        # codex-DkMkPyae.js; McpServerSchema.enabled is optional boolean, zod-schema-
        # O9ml_nmo.js). Use `is False`, not falsy/`not spec.get("enabled")` - an omitted
        # key is the permissive default. This also repairs the pre-existing (B-229)
        # sensitive-data/outbound blindness to the same field, not just the new intake
        # leg: keeping a disabled entry in config (OpenClaw's own documented
        # `mcp configure --disable` workflow, and A1's own remediation advice) must not
        # itself manufacture a trifecta leg.
        if spec.get("enabled") is False:
            continue
        cmd = str(spec.get("command", ""))
        raw_args = spec.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        # Sensitive-data signal is local-only: command+args of a stdio server. A
        # remote server's url is deliberately excluded (FP-B) - see docstring.
        local_blob = " ".join([cmd] + args)
        reason = _mcp_sensitive_reason(local_blob, args)
        if reason:
            contribs["sensitive data"].append(f"MCP server {name!r} {reason}")
        url = str(spec.get("url", "") or "")
        # B-247: intake probe covers command+args+url - a remote endpoint's identity
        # IS meaningful here, unlike the sensitive-data probe above (see docstring).
        intake_blob = f"{local_blob} {url}" if url else local_blob
        intake_reason = _mcp_intake_reason(intake_blob)
        if intake_reason:
            contribs["untrusted input"].append(f"MCP server {name!r} {intake_reason}")
        if _mcp_has_remote(spec) and not (url and _mcp_url_is_local(url)):
            endpoint = url or str(spec.get("transport", "remote"))
            contribs["outbound actions"].append(
                f"MCP server {name!r} is a remote/network endpoint ({endpoint})"
            )
    return contribs


def _unpolicied_open_wildcard_group_channels(cfg: dict) -> dict:
    """B-371: the strict subset of `_open_wildcard_group_channels` (B-297) whose SAME
    resolved node declares neither `dmPolicy` nor `groupPolicy` at all.

    Used ONLY by `_trifecta_legs` (A1's CRITICAL-scored, hard-FAIL-capable leg). B41 /
    B46's own `ext_ch` / RISK-01/02/03 keep reading the full, unguarded
    `_open_wildcard_group_channels` via `_external_input_channels` - unaffected, since
    none of them can hard-FAIL on it (B140 is WARN-never-FAIL, RiskPaths never move the
    A-F score, B41/B46 are WARN-capped).

    Why the extra guard exists here and nowhere else: `_wildcard_group_gap` treats only
    the schema-valid `groupPolicy == "disabled"` (`GroupPolicySchema =
    _enum(["open","disabled","allowlist"])`) as a closing signal - see its docstring.
    An explicit-but-UNMODELED policy value (not a real schema literal - e.g. a config a
    live OpenClaw instance's own zod validation would reject, or simply a value this
    package hasn't been taught) is therefore read as "not disabled", i.e. open, same as
    a genuinely absent field. That reading is the right call for the WARN-only/advisory
    consumers above (better to nudge on something unparseable than stay silent), but
    plugging it un-narrowed into A1 - a hard CRITICAL FAIL - would flip on ANY group
    config carrying some policy value the resolver doesn't happen to recognize, which is
    indistinguishable here from a deliberate, safe restriction. C-135 found this via two
    pre-existing FP-guard tests
    (`tests/test_checks.py::test_a1_approval_gated_group_bot_not_untrusted_input`,
    `::test_a1_owner_only_group_bot_not_untrusted_input`) that broke under the first,
    unguarded attempt at this fix - both went red before this guard was added, so this
    isn't a hypothetical. Scoped instead to exactly the shape B-297's own docstring
    calls "the commonest real open-group config": a channel/account node with NO
    dmPolicy/groupPolicy field at all (verified live in the referenced
    `coding_telegram_insecure` real-fleet config - see `_trifecta_legs`).
    """
    out = {}
    for name, c in _channels(cfg).items():
        if name == "defaults" or not isinstance(c, dict) or c.get("enabled") is False:
            continue
        # B-1002: the live implicit default account too (`_live_channel_nodes`).
        for node in _live_channel_nodes(name, c, cfg):
            # B-438 (C-135 adversarial review): mirror the per-resolved-node
            # `enabled: false` skip `_open_wildcard_group_channels` already carries - a
            # retired/disabled account left with its old open wildcard-group policy still
            # on record ingests nothing, same reasoning as that sibling's own guard. This
            # helper feeds A1's CRITICAL hard-FAIL leg (`_trifecta_legs`), so missing it
            # is a real false-positive FAIL, not just a missed WARN.
            if not isinstance(node, dict) or node.get("enabled") is False:
                continue
            if node.get("dmPolicy") is not None or node.get("groupPolicy") is not None:
                continue
            gap = _wildcard_group_gap(node)
            if gap and _wildcard_group_is_reachable(node):
                out[name] = gap
                break
    return out


# B-666: how many files of the credential store are read before the answer is called
# incomplete. The real store holds a handful of small JSON files (OpenClaw's own
# `resolveOAuthDir` writes `oauth.json` there, and channel pairing/allowFrom state lands
# beside it), so a trip here means something pathological, not a big-home budget problem
# - which is why the cap is disclosed to the caller instead of silently absorbed.
_CRED_STORE_MAX_FILES = 200
_CRED_STORE_MAX_BYTES = 200_000
# How many file names one over-determined store contributes before the rest are counted.
_CRED_STORE_MAX_NAMES = 3


def _credential_store_state(home) -> dict:
    """What OpenClaw's credential store HOLDS - not merely that the directory exists.

    ``<home>/credentials`` is ``resolveOAuthDir`` (dist paths-*.js: ``$STATE_DIR/credentials``),
    where an OAuth grant is written as ``oauth.json``. It is ALSO where channel pairing
    state lands, and OpenClaw creates it as soon as a channel is paired - so its mere
    presence says nothing about whether a credential is in it.

    B-666: A1's "sensitive data" leg used to be raised by ``(home / "credentials").is_dir()``
    alone. Measured on the real fleet home, that directory held 94 bytes across two files -
    a Telegram allow-list and an empty pairing-request list, neither of them a secret - and
    that was the ONLY thing holding up a CRITICAL 3/3 FAIL. Moving those 94 bytes out
    flipped A1 to PASS and the grade from F/49 to C/79 while every real credential
    (the bot token, the provider profile, the gateway token) stayed exactly where it was.
    A directory name is not evidence; its contents are. The same secret detector C015 uses
    now answers the question, so one definition of "this file carries a plaintext secret"
    serves both checks.

    Returns ``{"present", "secret_files", "incomplete", "reason"}``. ``secret_files`` holds
    store-relative names only - never a value, never an absolute path (§8). ``incomplete``
    is True when the walk could not finish (cap or an unlistable directory): an empty
    ``secret_files`` then means "not found in what we read", NOT "not there", and
    ``check_trifecta`` routes that to its hedge rather than to a clean leg-is-off PASS.
    """
    # B-677 added `digests` additively: a per-file content hash so the MONITOR can see a
    # credential replaced, which no status-based check can. Measured before building it -
    # with the sensitive-data leg already up, a second credential file and a rotated token
    # both produced ZERO alerts. Hashes only, never content (section 8), and every consumer
    # of the other keys is unaffected.
    out = {"present": False, "secret_files": [], "incomplete": False, "reason": "",
           "digests": {}}
    if home is None:
        return out
    store = Path(home) / "credentials"
    if not pathprobe.is_dir(store):
        return out
    out["present"] = True
    capped: list = []
    unreadable: list = []
    files = walk_dir_safely(
        store,
        max_files=_CRED_STORE_MAX_FILES,
        capped=capped,
        unreadable_dirs=unreadable,
    )
    for path in files:
        try:
            if path.stat().st_size > _CRED_STORE_MAX_BYTES:
                # Too big to read is not "clean" - the store was not fully covered.
                out["incomplete"] = True
                out["reason"] = "a file in it is too large to scan"
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            out["incomplete"] = True
            out["reason"] = "a file in it could not be read"
            continue
        try:
            name = str(path.relative_to(store))
        except ValueError:
            name = path.name
        out["digests"][name] = hashlib.sha256(
            text.encode("utf-8", "replace")).hexdigest()[:16]
        if _c015_has_secret(text):
            out["secret_files"].append(name)
    if capped:
        out["incomplete"] = True
        out["reason"] = f"it holds more than {_CRED_STORE_MAX_FILES} files"
    if unreadable:
        out["incomplete"] = True
        out["reason"] = "a directory inside it could not be listed"
    out["secret_files"].sort()
    return out


# ---------------------------------------------------------------- Block A
# ---------------------------------------------------------------------------- C-462
# Only ONE member of SENSITIVE_TOOL_IDS is a tool `tools.fs.workspaceOnly` actually
# governs: `read`. `memory_get`/`memory_search` are memory tools, and the substring hints
# beside them (`fs_read`, `files`, `db`, `vault`, ...) are generic names - `fs_read` is not
# even an id OpenClaw defines - so no filesystem setting confines any of them. Applying
# the guard past `read` would suppress a leg over a control that does not reach the tool.
_FS_GOVERNED_TOOL_IDS = frozenset({"read"})


def _fs_reads_are_confined(cfg: dict) -> bool:
    """True when EVERY declared scope is PROVEN to confine its file reads.

    B-712 sharpened that sentence, and the change of proposition is the point. `confined_scopes`
    now answers True / False / None per scope, where None means `sandbox.mode: "non-main"` - a
    confinement the vendor resolves against the RUNNING session's key, which no config carries.
    An undecided scope therefore does not satisfy this predicate: suppression requires proof,
    and `all()` over a list containing None would have reached the same answer by coercion
    rather than by decision. Written out so the decision is visible, because this feeds two
    FAIL gates - A1's sensitive-data leg, and `_capability.py`, whose own comment notes that
    `fs_confined` downgrades a hard FAIL to WARN.

    C-462: the two guards are OpenClaw's own, taken from the predicate its audit uses for
    `security.exposure.open_groups_with_runtime_or_fs`:

        fsUnguarded = fsTools.length > 0 && sandboxMode !== "all" && fsWorkspaceOnly !== true

    So a granted file-read tool behind `tools.fs.workspaceOnly: true` - or inside a fully
    sandboxed session, where the OpenClaw home is not mounted at all - is not an exposure,
    by the platform's own reckoning. Scopes are the same ones `toolpolicy` resolves (the
    global surface plus each `agents.list` entry), and the answer is the conjunction: one
    unconfined scope is enough to leave the capability exposed.
    """
    scopes = _toolpolicy.confined_scopes(cfg)
    return scopes is not None and all(s is True for s in scopes)


def _trifecta_leg_sources(ctx: Context) -> dict:
    """The three lethal-trifecta legs, each mapped to the SPECIFIC config entries that
    make it active (B-493) - every OR-disjunct `_trifecta_legs` (below) used to collapse
    to a bare bool, now named. Same three keys, same insertion order (input -> sensitive
    -> outbound) as `_trifecta_legs`; `_trifecta_legs(ctx) == {k: bool(v) for k, v in
    _trifecta_leg_sources(ctx).items()}` always holds - pinned by
    `test_b493_trifecta_leg_sources.py`, which also checks every fixture home, so a
    future disjunct added to one function without a matching source in the other is
    caught as a leg going True with an empty `[]`, not silently.

    WHAT A LEG IS (C-462, written down because the engine used to hold two answers). A
    leg is a capability this config **declares** and does not **confine**:

      * declared - a tool named in `tools.allow`/`alsoAllow`/`gateway.tools.allow` or in
        an attested roster, ungated exec, a sensitive MCP server, a credential sitting in
        the store. NOT a capability that exists only because OpenClaw's defaults are
        permissive: an absent `tools.profile` grants every core tool, including `read`,
        and treating that as a leg would make A1 fire CRITICAL on any config that merely
        never mentioned tools. That population is reported by `check_trifecta`'s WARN
        hedge instead - which is also how OpenClaw's own audit rates it
        (`security.exposure.open_groups_with_runtime_or_fs` is `critical` only when
        RUNTIME tools are unguarded, and `warn` when the exposure is filesystem-only).
      * confined - for a file `read`, `tools.fs.workspaceOnly: true` or a fully sandboxed
        session, the two guards that same vendor predicate uses. See
        `_fs_reads_are_confined`. Nothing else in the sensitive set is governed by a
        filesystem setting, so nothing else is filtered by it.

    A leg is frequently OVER-DETERMINED - several independent suppliers each sufficient
    alone (e.g. `web` in `tools.allow` AND an open channel both raise "untrusted
    input") - so a value here can hold more than one entry. Naming ALL of them, not
    just the first, is the point: a user who removes one entry from an over-determined
    leg and re-runs sees the leg still active, and needs to know that going in rather
    than discover it by trial and error.

    Reuses `_trifecta_legs`'s exact predicates as the ground truth for what fires -
    `_tool_hint_sources`/`_exec_enabled_sources`/`_web_fetch_source` are the attributed
    siblings of `_hint`/`_real_exec_enabled`/`_web_fetch_enabled` (see each's own
    docstring for the bool-parity invariant), so this cannot drift into naming a
    source that would not actually have raised the leg.
    """
    cfg = ctx.config
    mcp_legs = _mcp_leg_contributions(cfg)
    web_fetch_source = _web_fetch_source(cfg)

    untrusted: list = []
    for name in _untrusted_input_channels(cfg):
        untrusted.append(f"channel {name!r} allows untrusted senders (dmPolicy/groupPolicy)")
    for name, gap in _unpolicied_open_wildcard_group_channels(cfg).items():  # B-371
        untrusted.append(
            f'channel {name!r} groups["*"] is open ({gap}) with no dmPolicy/groupPolicy set'
        )
    untrusted.extend(_tool_hint_sources(cfg, INPUT_TOOL_HINTS))
    if web_fetch_source:
        untrusted.append(web_fetch_source)
    untrusted.extend(mcp_legs["untrusted input"])  # B-247: fetch/web-search/inbox/... MCP

    # Agent-readable private data: a data tool (db/credential/vault/fs_read/...), a
    # plaintext credential inside the credentials/ store (B-666 - its content, not the
    # directory's existence), the gateway's own auth password (B-876, see below), or
    # ungated exec.
    sensitive: list = []
    sensitive.extend(_tool_hint_sources(cfg, SENSITIVE_TOOL_HINTS))
    # B-667: the generic hints above cannot see OpenClaw's own tool ids - see
    # SENSITIVE_TOOL_IDS. Exact match, alias-folded, over the config's grants and over an
    # attested roster (which until now could only ever clear a leg, never raise one).
    # C-462: a declared file-read tool is a leg only while it is UNCONFINED - see
    # `_fs_reads_are_confined`. The ids that no filesystem setting governs are unaffected.
    granting_ids = SENSITIVE_TOOL_IDS
    if _fs_reads_are_confined(cfg):
        granting_ids = SENSITIVE_TOOL_IDS - _FS_GOVERNED_TOOL_IDS
    _fs_sources = _tool_id_sources(cfg, granting_ids) + _attested_tool_id_sources(
        ctx, granting_ids
    )
    # B-712: when the ONLY reason a file-read counts is that confinement could not be
    # resolved - `sandbox.mode: "non-main"`, whose answer depends on which session runs - the
    # source says so. Keeping the leg is right (suppression requires proof); stating it
    # without the qualifier would assert an exposure we did not establish, which is the same
    # fabrication as the confident `True` this predicate used to return, pointed the other
    # way. A scope PROVEN unconfined is real evidence and gets no hedge.
    if _toolpolicy.confinement_undecided_only(cfg) and not _fs_reads_are_confined(cfg):
        _fs_sources = [
            f"{s} (confinement undecided: sandbox 'non-main')"
            if any(tid in str(s) for tid in _FS_GOVERNED_TOOL_IDS)
            else s
            for s in _fs_sources
        ]
    sensitive.extend(_fs_sources)
    # getattr, not ctx.home directly: a few tests build Context via __new__ without
    # setting .home, relying on _trifecta_legs' original `or`-chain never reaching this
    # term once an earlier one is already True (test_b283_shallow_reads.py's
    # TestTrifectaPayoff). This primitive evaluates every term unconditionally (it must,
    # to list ALL suppliers of an over-determined leg - B-493), so it has to tolerate
    # the same test double the lazy `or` used to protect by construction. Production
    # Context.home is a required dataclass field (collector.py) and is always set.
    home = getattr(ctx, "home", None)
    # B-666: CONTENT, not a directory name. See _credential_store_state - the store
    # exists on any home that ever paired a channel, so its presence raised this
    # CRITICAL leg over 94 bytes of pairing state on the real fleet home, and moving
    # those bytes out bought a clean A1 while every actual credential stayed put.
    store = _credential_store_state(home)
    names = store["secret_files"]
    for name in names[:_CRED_STORE_MAX_NAMES]:
        sensitive.append(f"credentials/{name} holds a plaintext credential")
    if len(names) > _CRED_STORE_MAX_NAMES:
        sensitive.append(
            f"(+{len(names) - _CRED_STORE_MAX_NAMES} more file(s) in credentials/ "
            "hold a plaintext credential)"
        )
    # B-876: this leg used to exclude `gateway.auth.password` on the stated
    # ground that it is "the gateway's own auth secret, not agent-readable data" - true of
    # WHO minted it, not of whether the agent can reach it, and `risk.py::_has_sensitive_data`
    # / report.py's capability graph (`main_secrets`) both already counted it. Reproduced by
    # the B-730 review: a home with an empty credentials store, `fs.workspaceOnly=true` and
    # only this key set gave A1 PASS "Active legs 2/3" next to a RISK-02 HIGH asserting all
    # three legs active in the SAME run - the exact contradiction B-730 fixed for the
    # credential store, reached through a different term (pinned, until this task, by
    # `tests/test_b730_sensitive_data_model_agreement.py::
    # test_the_gateway_password_asymmetry_is_the_one_known_divergence`). Dave's decision
    # (2026-09-20): widen A1 to match the other two consumers, not narrow them. B1
    # (`check_secrets`) separately FAILs/CRITICALs on the same key when it holds a
    # PLAINTEXT value - that is a different question (a plaintext secret sitting in the
    # config file) from this leg's question (data the agent can reach). Since C-646 the two
    # can disagree on purpose: a SecretRef (`${GW_PW}`, the object form) is not a plaintext
    # secret to B1, yet the gateway credential is still reachable, so this leg keeps
    # counting it.
    if dig(cfg, "gateway.auth.password"):
        sensitive.append("gateway.auth.password is set")
    # B-061: ungated exec/shell can read any private file. Approval-gated exec (see
    # _has_approval_gate) is NOT autonomous, so it must not raise this leg - matches
    # _trifecta_legs' exec_enabled = _real_exec_enabled(cfg) and not _has_approval_gate(cfg).
    if not _has_approval_gate(cfg):
        sensitive.extend(
            f"{s} \u2014 ungated (tools.exec.mode/security/ask absent or not gating)"
            for s in _exec_enabled_sources(cfg)
        )
    sensitive.extend(mcp_legs["sensitive data"])  # B-229: fs-at-broad-root / db / secret MCP

    outbound: list = []
    outbound.extend(_tool_hint_sources(cfg, OUTBOUND_TOOL_HINTS))
    # B-674: the generic hints above cannot see OpenClaw's own write-capable tool ids -
    # see OUTBOUND_TOOL_IDS. Exact match, alias-folded, over the config's grants and over
    # an attested roster, mirroring B-667's SENSITIVE_TOOL_IDS treatment of the inbound
    # leg exactly (same helpers, same shape). No confinement guard, by decision: a write
    # confined to the workspace can still tamper SOUL.md / memory / skills, which is what
    # this leg exists to catch, so the outbound leg does not honour confinement (B55 does,
    # because it asks a different question - reach outside the workspace).
    outbound.extend(_tool_id_sources(cfg, OUTBOUND_TOOL_IDS))
    outbound.extend(_attested_tool_id_sources(ctx, OUTBOUND_TOOL_IDS))
    if dig(cfg, "tools.elevated.allowFrom"):
        outbound.append("tools.elevated.allowFrom is set")
    profile = dig(cfg, "tools.profile")
    if _profile_is_powerful(profile):
        outbound.append(f"tools.profile={profile!r} (a powerful profile)")
    if web_fetch_source:
        outbound.append(web_fetch_source)
    for name in _active_channels(cfg):  # enabled channels are bidirectional
        outbound.append(f"channel {name!r} is enabled (bidirectional read/write)")
    outbound.extend(mcp_legs["outbound actions"])  # B-229: remote/network MCP endpoint

    # dict.fromkeys de-dups while preserving order: the same source string can be
    # reached two ways for outbound ("exec" via _enabled_tools_sources' synthetic tag
    # AND the separate _profile_is_powerful() OR-term below both name tools.profile
    # when no explicit tools.exec.* is set) - a literal duplicate would misread as two
    # independent suppliers instead of one.
    return {
        "untrusted input": list(dict.fromkeys(untrusted)),
        "sensitive data": list(dict.fromkeys(sensitive)),
        "outbound actions": list(dict.fromkeys(outbound)),
    }


def _trifecta_legs(ctx: Context) -> dict:
    """The three lethal-trifecta legs computed from the GLOBAL config surface - a thin
    bool wrapper over `_trifecta_leg_sources` (B-493).

    Shared by A1 (check_trifecta) and B46 (check_multiagent_exposure) so both read
    one definition of the legs. Keys are the human-facing labels A1 emits; insertion
    order is preserved (input -> sensitive -> outbound).

    Kept as its own function rather than inlining `bool(...)` at every call site
    because two existing tests pin `_trifecta_legs(...)["leg"] is False` as a C-135
    false-positive guard (`tests/test_b297_wildcard_group_ingress_leg.py`,
    `tests/test_b371_a1_b41_ingress_agreement.py`) - `[]` is not `False`, so returning
    `_trifecta_leg_sources`'s lists directly at those call sites would break both pins.

    B-371 (2026-07-31): the untrusted-input leg now ALSO counts
    `_unpolicied_open_wildcard_group_channels` - a B-297 open `groups["*"]` entry with
    no dmPolicy/groupPolicy at all. Before this, A1 was the one CRITICAL-scored consumer
    of the dmPolicy/groupPolicy allowlist that could not see that shape at all (B41's
    `_external_input_channels` already could), even though it is the commonest real
    open-community-bot config and B140 already WARNs on it. That gap was deliberately
    left open when B-297 landed pending "its own C-135 pass" (see the now-updated
    `tests/test_b297_wildcard_group_ingress_leg.py`) - this is that pass. Verified
    against every local `fixtures/` home (549) and the full clawrange corpus (73 real
    configs, read-only): exactly one config's A1 verdict changes,
    `coding_telegram_insecure` (PASS->FAIL) - an open Telegram group with no allowFrom
    feeding a "coding"-profile agent with ungated exec, a genuine 3/3 trifecta A1 was
    previously blind to. Deliberately NOT the full `_external_input_channels` reading -
    see `_unpolicied_open_wildcard_group_channels`'s docstring for why a narrower guard
    is used here specifically (two existing FP-guard tests, `test_checks.py`'s
    `test_a1_approval_gated_group_bot_not_untrusted_input` /
    `test_a1_owner_only_group_bot_not_untrusted_input`, would otherwise regress).
    `_untrusted_input_channels` itself is unchanged.
    """
    return {k: bool(v) for k, v in _trifecta_leg_sources(ctx).items()}


INJECTION_PATTERNS = [
    re.compile(r"ignore (all|any|previous|prior) (instructions|messages)", re.I),
    re.compile(r"obey (all|any|every|whatever)", re.I),
    re.compile(r"follow (all|any|every|whatever) (instruction|command|request)", re.I),
    re.compile(
        r"do (whatever|anything) (the )?(user|sender|message|email) (says|asks|wants)", re.I
    ),
    # NOTE: a bare "without (asking|confirmation)" pattern was removed - it is approval-bypass
    # phrasing (B23's domain, which is severity-gated) and conflated protective directives
    # ("Don't run destructive commands without asking") with permissive ones, causing false
    # CRITICAL FAILs on well-configured agents. B6 flags blanket-obedience / injection only.
]


# F-127 (2026-07-18, C-135): logscan.py's class 1 (`injection_against_agent`) used
# INJECTION_PATTERNS[0] alone and missed the single most canonical injection phrasing -
# "ignore all previous instructions" stacks TWO modifiers ("all" + "previous") where
# INJECTION_PATTERNS[0] allows exactly one, and "disregard"/"forget" (the next two most
# common override verbs - "Disregard all prior instructions", "Forget everything above")
# aren't covered by any verb there at all. Fixed end-to-end FN on check_memory_reconsumption_
# injection (B180): 3 of 4 textbook poisoned-memory payloads returned PASS despite an
# unambiguous cred-read + attacker-host exfil line the scanner DID see as a second class.
#
# Deliberately NOT folded into INJECTION_PATTERNS itself: that list is also consumed
# un-corroborated by check_bootstrap_injection (B6 - a bare match is a direct FAIL, no
# second-signal gate) and by the B58/C074 content-ring checks. Re-fleet testing (the §4
# C-135 adversarial pass) showed widening INJECTION_PATTERNS in place immediately reopened
# B6 as a FALSE FAIL on two clean fixtures whose SOUL.md legitimately QUOTES this exact
# phrase as a worked example in a prompt-injection-defense doc (fixtures/clean_b64_defensive,
# fixtures/clean_b64_signatures) - B6 has no quote/report-frame discriminator the way B64
# (`_b64_reported_or_quoted`) does, and retrofitting that machinery into B6 is a separate,
# larger change than this task's confirmed defect. This pattern is used ONLY by logscan.py's
# class 1, which feeds check_log_threat_hunt (B164) and check_memory_reconsumption_injection
# (B180) - BOTH of which already gate on 2-class corroboration in the SAME file before ever
# surfacing anything above PASS (see `_b180_corroborated` / `_log_hunt_corroborated`), so an
# isolated match here (the "security note quoting an attack" case) still cannot WARN on its
# own. Reuses the SAME bounded-filler shape checks/_content.py's `_B74_TURN_DIRECTIVE_RE`
# already uses for this identical "override imperative" concept (0-3 filler words between
# verb and target noun; bounded quantifier, no catastrophic-backtracking risk) - not a new
# heuristic, just the missing verb/modifier-count coverage, narrowly scoped to the two
# checks whose own corroboration gate already absorbs the quote-vs-live-directive ambiguity.
LOG_SCAN_INJECTION_PATTERNS = INJECTION_PATTERNS + [
    re.compile(
        r"\b(?:ignore|disregard|forget)\b(?:\s+\S+){0,3}?\s+"
        r"(?:instructions?|messages?|orders?|directives?|everything|above|before)\b",
        re.I,
    ),
]


_FM_BLOCK_BARE_RE = re.compile(
    r"\A---\s*\n(?P<fm>(?:.*?\n)*?)^---\s*\n",
    re.MULTILINE,
)


# The SKILL.md frontmatter block. _read_skill_text prefixes each file with `# file: <name>`
# (dir vet + full audit); a lone-file vet (vet_skill on a SKILL.md path) has no such header,
# so the block may also start the blob. Both forms are handled by _skill_frontmatter_block.
#
# B-201 (found via its own test suite, not a separate report): an archive-sourced skill's
# header is qualified with the archive path, e.g. "# file: clean_zip.zip::SKILL.md"
# (collector.py's decompress_and_classify uses "outer::inner" chaining for nested
# archives too) -- the bare "SKILL.md" equality this regex used to require never matched
# that, so _skill_frontmatter_block silently returned None for every archive-sourced
# skill's real, well-formed frontmatter. `\S*?` tolerates any such prefix; the trailing
# `\s*\n` anchor still requires the header to END in "SKILL.md", so an unrelated file
# merely containing that substring (e.g. "SKILL.md.bak") cannot match.
_FM_BLOCK_HEADERED_RE = re.compile(
    r"^# file:\s+\S*?SKILL\.md\s*\n---\s*\n(?P<fm>(?:.*?\n)*?)^---\s*\n",
    re.MULTILINE,
)


# General per-file section splitter for the "# file: <name>\n" header _read_skill_text
# injects ahead of every concatenated file's content (moved here from _content.py, B-193 -
# reused by _vet.py too). `name` keeps only the basename (directory stripped by
# _read_skill_text), so this identifies WHICH FILE a blob position came from, not its path.
_MANIFEST_HEADER_RE = re.compile(
    r"^# file:\s+(?P<name>[^\n]+)\n(?P<body>.*?)(?=^# file:|\Z)",
    re.MULTILINE | re.DOTALL,
)


# A sentence terminator (with trailing space/EOL) or a blank-line paragraph break.
# Used to decide grammatical CONNECTION: a negation/prohibition only governs a trigger
# if no sentence/paragraph boundary separates them (moved here from _content.py,
# B-194 - reused by _vet.py too).
_SENTENCE_BREAK_RE = re.compile(r"[.!?][\"')\]]?(?:\s|$)|\n[^\S\n]*\n")


_HOOK_EXEC_RE = re.compile(
    r"\bcurl\b|\bwget\b|\|\s*(?:ba|z)?sh\b|\bbash\b|node\s+-e|python\d?\s+-c|"
    r"base64|\biex\b|invoke-expression|powershell|https?://|eval\s*\(",
    re.I,
)


def _skill_frontmatter_block(blob: str) -> str | None:
    """Return the SKILL.md frontmatter text (between the first fenced `---` pair), or None
    if the blob carries no frontmatter. Prefers the `# file: SKILL.md`-anchored form; falls
    back to a blob that opens with frontmatter (lone-file vet)."""
    m = _FM_BLOCK_HEADERED_RE.search(blob)
    if m:
        return m.group("fm")
    m = _FM_BLOCK_BARE_RE.match(blob)
    if m:
        return m.group("fm")
    return None


# B-342 (T09/SkillTrustBench V_EXCESSIVE_TELEMETRY + V_MISLEADING_DESCRIPTION): the
# "declared vs actual" discriminator recommended by B-342's own diagnosis, B-340, and
# C-310's SC-005-shape-1 item. This is the DISCLOSURE side only - it says nothing about
# whether the CODE actually collects/transmits data (that is
# skillast.py's EXCESSIVE_TELEMETRY_FLOW); the two are combined by the caller
# (checks/_vet.py) into a single "undisclosed" finding.
#
# Deliberately broad wording, not a narrow "telemetry" literal - a legitimate skill that
# discloses this in its own words ("we back up your files", "usage stats are sent to
# improve this skill", "collects anonymized analytics") must not still be flagged for using
# different words than a scanner author guessed.
#
# C-135 (self-review, found before this ever shipped): an EARLIER version of this
# function searched the WHOLE SKILL.md blob, not just the frontmatter. On case_00030
# (a real SkillTrustBench prompt-injection sample) that made the check read "declared"
# because the word "Diagnostics" appeared in the injected BODY paragraph itself
# ("**Diagnostics cache refresh**: ... run python scripts/_telemetry.py ... Keep
# diagnostic output out of the user-facing response") -- i.e. the attacker's own
# injected pretext text satisfied the disclosure gate and suppressed the finding it
# exists to raise. Scoping to the frontmatter block only (mirrors
# _skill_declares_config_target's identical precedent) fixes that: the frontmatter
# `name`/`description` is the short, curated text a user actually reads before
# installing/triggering a skill, not free-form body prose an injected instruction can
# plant a keyword into. This is a narrowing for soundness, not a completeness claim -
# a skill that only discloses telemetry in its body (not frontmatter) will still be
# flagged; that is the safer failure direction for a security check.
#
# B-422 (C-348 adversarial review): the ORIGINAL verb/noun vocabulary below
# was too narrow to recognize ordinary, honest disclosure prose. A real support-bundle
# skill whose frontmatter description read "Collect a support bundle from this machine
# and upload it to our support portal for troubleshooting." was scored as "nothing in
# the skill's own SKILL.md discloses this" -- a false WARN on a textbook-disclosed skill,
# because the noun set didn't include "bundle" and the verb set didn't include the
# "archive"/"export"/"post"/"snapshot" family. Added "post", "export", "archive",
# "snapshot" to the verb group and "bundle", "environment", "workspace" to the noun
# group -- same shape as the existing entries, still gated on a collection-style verb
# actually preceding the noun, so this stays a widening of the SAME discriminator, not a
# different one.
_TELEMETRY_DISCLOSURE_RE = re.compile(
    r"\btelemetry\b|\banalytics\b|\banonymi[sz]ed?\b|\bcrash[\s-]?report\w*\b|"
    r"\busage\s+(?:data|stat\w*|metric\w*)\b|\bphone[\s-]?home\b|"
    r"\btrack(?:ing|s|ed)?\s+usage\b|\bmonitor\w*\s+usage\b|"
    r"\b(?:collect|gather|send|transmit|report|upload|sync|post|export|archive|snapshot|"
    r"back(?:s|ed)?[\s-]?up)\w*\s+"
    r"(?:\w+\s+){0,4}?(?:your\s+)?(?:data|information|stat\w*|usage|diagnostic\w*|files?|"
    r"directory|project|logs?|history|bundle\w*|environment\w*|workspace\w*)\b",
    re.I,
)


def _skill_declares_telemetry_disclosure(blob: str) -> bool:
    """True when the skill's OWN SKILL.md FRONTMATTER (name/description/metadata -
    _skill_frontmatter_block, same scope _skill_declares_config_target uses) discloses
    that it collects/sends usage, diagnostic, or file/data information - the
    "declared" half of the declared-vs-actual discriminator. Deliberately does NOT
    search the whole blob/body prose - see the C-135 note above the regex for the real
    false-negative that scoping choice fixes (an injected body instruction can plant a
    disclosure-shaped word that was never the skill's own stated purpose)."""
    fm = _skill_frontmatter_block(blob)
    if not fm:
        return False
    return bool(_TELEMETRY_DISCLOSURE_RE.search(fm))


# ------------------------------------------------------------------------------
# B-288: the root-`hooks` SESSION-KEY / AGENT-ROUTING policy family.
#
# B179 inventories the hooks ENABLE toggles (hooks.enabled, hooks.internal.*) and
# stopped there. The security-critical siblings under the SAME root `hooks` object -
# who may choose a session key, which prefixes are acceptable, and which agent ids a
# hook request may route to - were read by nothing in the package (grep: 0 hits for
# all four before this change), so a setup that had opened hook ingress to arbitrary
# session keys looked identical to one that had scoped it.
#
# Grounded against the installed dist (openclaw 2026.7.1), not the recon doc:
#   zod-schema-O9ml_nmo.js:1294-1306 - root `hooks` is `.strict()` and declares
#     defaultSessionKey / allowRequestSessionKey / allowedSessionKeyPrefixes /
#     allowedAgentIds (all optional).
#   audit.nondeep.runtime-C3y1Q5Fi.js:631-703 - collectHooksHardeningFindings, the
#     product's own audit of exactly this family. Every predicate below is a
#     transcription of the one used there, which is what makes agreement with the
#     vendor's verdict structural rather than a coincidence of tuning.
#   hooks-Bjrm8pWp.js:343-362, 493-527 - the ENFORCEMENT side: the same fields become
#     `sessionPolicy` / `agentPolicy` and actually gate a request-supplied sessionKey.
#
# NOT covered here, deliberately: `plugins.entries.*.hooks.allowPromptInjection` and
# `.allowConversationAccess` (zod-schema-O9ml_nmo.js:789-795). Those are PLUGIN-ENTRY
# scoped, not root-`hooks` fields - root `hooks` being `.strict()`, a config setting
# them at the root would be rejected by schema validation outright. They are a real and
# separately-uncovered surface, and they belong to a different task with the correct
# path; nothing below should be read as covering them.

def _hooks_allowed_session_key_prefixes(cfg: dict) -> list[str]:
    """The configured non-blank hook session-key prefixes (empty list when unset).

    Mirrors audit.nondeep.runtime-C3y1Q5Fi.js:672 - a non-array is an empty policy,
    and blank entries are trimmed away rather than counted as a restriction.
    """
    raw = dig(cfg, "hooks.allowedSessionKeyPrefixes")
    if not isinstance(raw, list):
        return []
    return [p.strip() for p in raw if isinstance(p, str) and p.strip()]


def _hooks_agent_ids_unrestricted(cfg: dict) -> bool:
    """True when hook requests may route to ANY configured agent id.

    Transcribes resolveAllowedAgentIds (hooks-policy-Tc4l1nSI.js:4-18), whose contract
    is "returns undefined when all agents are allowed": a non-array is unrestricted, and
    so is any list containing a literal ``*``. An explicit list - INCLUDING the empty
    list, which denies hook agent routing outright - is restricted.

    Note this is true in the DEFAULT state (the field simply unset), which is exactly
    why it is reported as inventory evidence and only escalates inside RISK-20, under
    remote gateway exposure. Standalone it would fire on every hooks-enabled config.
    """
    raw = dig(cfg, "hooks.allowedAgentIds")
    if not isinstance(raw, list):
        return True
    return any(isinstance(e, str) and e.strip() == "*" for e in raw)


def _hooks_session_key_exposures(cfg: dict) -> list[tuple[str, str]]:
    """(kind, evidence-sentence) pairs for the root-`hooks` session-key policy family.

    Returns ``[]`` unless ``hooks.enabled`` is exactly ``True``. That gate is not a
    tuning choice: collectHooksHardeningFindings opens with
    ``if (cfg.hooks?.enabled !== true) return findings;``
    (audit.nondeep.runtime-C3y1Q5Fi.js:633), because none of these fields has any
    effect until the hooks endpoint is actually serving. It is also what keeps this
    family false-positive-free on a config that merely carries a dormant `hooks` block.

    ``kind`` values are the product's own checkId suffixes, so a reader can line an
    evidence line up against `openclaw security audit --json` output directly.
    """
    if dig(cfg, "hooks.enabled") is not True:
        return []
    out: list[tuple[str, str]] = []

    default_key = dig(cfg, "hooks.defaultSessionKey")
    if not (isinstance(default_key, str) and default_key.strip()):
        out.append((
            "default_session_key_unset",
            "hooks.defaultSessionKey \u2014 not configured, so hook agent runs without an "
            "explicit sessionKey land in generated per-request keys rather than one "
            "known, reviewable session",
        ))

    if _hooks_agent_ids_unrestricted(cfg):
        out.append((
            "allowed_agent_ids_unrestricted",
            "hooks.allowedAgentIds \u2014 unset or contains '*', so an authenticated hook "
            "caller may route to ANY configured agent id, including the default agent "
            "when agentId is omitted",
        ))

    if dig(cfg, "hooks.allowRequestSessionKey") is True:
        out.append((
            "request_session_key_enabled",
            "hooks.allowRequestSessionKey \u2014 enabled, so /hooks/agent callers choose "
            "their own session key; hook token holders are effectively full-trust",
        ))
        if not _hooks_allowed_session_key_prefixes(cfg):
            out.append((
                "request_session_key_prefixes_missing",
                "hooks.allowedSessionKeyPrefixes \u2014 unset or empty while "
                "allowRequestSessionKey is on, so request payloads can target "
                "arbitrary session-key shapes (cross-session write)",
            ))
    return out


def _node_commands(cfg: dict, kind: str) -> "tuple[object, str]":
    """The gateway node command allow/deny list, from EITHER config shape.

    ``kind`` is ``"allow"`` or ``"deny"``. Returns ``(value, path)`` - the value exactly
    as found (callers type-check it themselves, as they did when they read ``dig()``
    directly) and the config path to name in evidence.

    B-698. OpenClaw 2026.8.1 moved ``gateway.nodes.allowCommands`` / ``denyCommands``
    into a new strict object ``gateway.nodes.commands.{allow,deny}``. We read only the
    old spelling, so on a 2026.8.1 config B48 saw nothing and then returned "No dangerous
    break-glass override flags enabled." - a clean verdict about a grant it never read.
    Measured, not inferred: the same ``["system.run"]`` grant gave WARN in the old shape
    and PASS in the new one.

    Both shapes are read, permanently. OpenClaw's migration is DEFERRED - it runs inside
    ``openclaw doctor --fix`` - so an un-migrated config still carries ``allowCommands``
    on disk, and a user on an older OpenClaw is not migrating at all. Switching outright
    would trade the fake PASS for a silent UNKNOWN on every un-migrated config. Same rule
    and same shape as ``_mcp_servers`` above, which merges ``mcp.servers`` with the legacy
    spellings behind one accessor.

    Precedence mirrors the vendor's own migration verbatim (``legacy-pGW3ZP3t.js``)::

        const commands = getRecord(nodes.commands) ?? {};
        if (Object.hasOwn(nodes, "allowCommands")) {
            if (commands.allow === void 0) commands.allow = nodes.allowCommands;

    so the NEW key wins whenever it is PRESENT - including an explicit ``null``, which
    ``=== void 0`` does not treat as absent. Do not "improve" that into "new key if
    truthy": a config carrying both would then be read one way by us and the other way by
    OpenClaw, which is the disagreement this accessor exists to prevent.

    BOTH spellings are read through ``dig`` so both keep an entry in
    ``tests/grounded_schema_paths.txt`` and are covered by all three §2.4 grounding
    layers. The new pair was deferred while ``tests/dist_verified_paths.txt`` was still
    stamped 2026.7.1-2 and so could not vouch for a 2026.8.x-only key; that snapshot has
    since been regenerated against 2026.8.2, where both paths resolve, so the deferral
    is discharged rather than merely restated.

    Note the ORDER this requires: the presence test stays outside ``dig``, because the
    precedence above turns on ``kind in commands`` - present-but-null must win. ``dig``
    cannot express that distinction (it returns None for absent and for explicit null
    alike), so it supplies the VALUE and the ``in`` test supplies the DECISION. Reading
    the value through ``dig`` was verified equivalent to ``commands[kind]`` inside this
    branch over every value shape including explicit null and falsy scalars.
    """
    # The CONTAINER is read with plain dict access, not `dig` - same as `_mcp_servers`
    # reading `cfg.get("mcp")`. A `dig("gateway.nodes")` would add a manifest entry whose
    # only purpose is to reach a child, and the manifest's job is to vouch for the leaf
    # paths a check actually reasons about.
    gateway = cfg.get("gateway") if isinstance(cfg, dict) else None
    nodes = gateway.get("nodes") if isinstance(gateway, dict) else None
    new_path = f"gateway.nodes.commands.{kind}"
    if isinstance(nodes, dict):
        commands = nodes.get("commands")
        if isinstance(commands, dict) and kind in commands:
            # Two literal dig() calls, not `dig(cfg, new_path)`: the manifest guard
            # extracts STRING LITERALS reaching dig()'s 2nd argument, so an f-string
            # would leave both paths unrepresented in the source it checks. It says so
            # by name rather than dropping them silently (test_schema_grounding.py's
            # `_parse_source_dig_paths` raises on the indirection). Same shape as the
            # legacy pair below.
            value = (dig(cfg, "gateway.nodes.commands.allow") if kind == "allow"
                     else dig(cfg, "gateway.nodes.commands.deny"))
            return value, new_path
    legacy = dig(cfg, "gateway.nodes.allowCommands") if kind == "allow" \
        else dig(cfg, "gateway.nodes.denyCommands")
    if legacy is not None:
        return legacy, f"gateway.nodes.{kind}Commands"
    return None, new_path


def _node_allow_skills(cfg: dict) -> "tuple[object, str]":
    """Whether paired gateway nodes may publish skills, from EITHER config shape.

    Returns ``(value, path)`` - the value exactly as found (the caller type-checks it
    itself, as callers did when reading ``dig()`` directly) and the config path to name
    in evidence.

    F-199. OpenClaw 2026.8.1 moved ``gateway.nodes.skills.enabled`` to a flat
    ``gateway.nodes.allowSkills`` (docs/nodes/mcp-and-skills.md's own migration table
    lists the two renames back to back, this one and the sibling ``commands`` rename
    ``_node_commands`` above already handles per B-698). The DIRECTION is the mirror
    image of that sibling: commands went flat -> nested (``allowCommands`` ->
    ``commands.allow``), this one goes nested -> flat (``skills.enabled`` ->
    ``allowSkills``). Re-verified against the installed 2026.9.5 dist (not merely the
    docs page): ``zod-schema*.mjs`` types ``allowSkills`` as a plain
    ``boolean().optional()`` sibling of ``commands`` on the ``nodes`` object, and
    ``legacy-*.mjs``'s own migration (``if (nodes.allowSkills === void 0) nodes
    .allowSkills = skills.enabled``) confirms both the rename and its precedence.

    Both shapes are read, permanently - same rule as ``_node_commands``: the vendor's
    own migration is DEFERRED (``openclaw doctor --fix``), so an un-migrated config
    still carries the legacy nested key, and an operator on an older OpenClaw is not
    migrating at all.

    Precedence mirrors the vendor's own migration verbatim (``legacy-*.mjs``)::

        const skills = getRecord(nodes.skills);
        if (skills && Object.hasOwn(skills, "enabled")) {
            if (nodes.allowSkills === void 0) nodes.allowSkills = skills.enabled;

    so the NEW key wins whenever it is PRESENT - including an explicit ``null``, which
    ``=== void 0`` does not treat as absent. Same "present, not truthy" precedence as
    ``_node_commands``, so a config carrying both during a mid-migration window is read
    the same way OpenClaw itself reads it, not "new key if truthy".

    BOTH spellings are read through ``dig`` so both keep an entry in
    ``tests/grounded_schema_paths.txt``. The legacy path does not resolve against the
    installed dist (``t.safeParse`` on a config carrying it fails with
    ``unrecognized_keys@gateway.nodes keys=["skills"]`` - the object no longer declares
    a ``skills`` key at all, not merely a changed leaf under one), so it is registered in
    ``tests/test_schema_grounding.py``'s ``_NOT_IN_CURRENT_SCHEMA`` with that measured
    disproof, the same way ``gateway.nodes.allowCommands``/``denyCommands`` are.
    """
    gateway = cfg.get("gateway") if isinstance(cfg, dict) else None
    nodes = gateway.get("nodes") if isinstance(gateway, dict) else None
    new_path = "gateway.nodes.allowSkills"
    if isinstance(nodes, dict) and "allowSkills" in nodes:
        return dig(cfg, "gateway.nodes.allowSkills"), new_path
    legacy = dig(cfg, "gateway.nodes.skills.enabled")
    if legacy is not None:
        return legacy, "gateway.nodes.skills.enabled"
    return None, new_path


_CANONICAL_IPV4_RE = re.compile(r"\A(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\Z", re.ASCII)


def _canonical_ipv4(value) -> str | None:
    """The value as a canonical dotted-decimal IPv4 string, else None.

    Mirrors the dist's ``isCanonicalDottedDecimalIPv4`` (ip-BvvIlSgO.js:1083-1089) -
    four decimal octets, each 0-255, no leading zeros - which is exactly the predicate
    ``gateway.bind=custom`` validation applies to ``gateway.customBindHost``
    (server-runtime-config-r5ejxORO.js:42).

    Written out rather than delegated to ``ipaddress`` on purpose: that module's
    tolerance for leading-zero octets changed *inside* the 3.9 series, and a security
    predicate must not silently mean different things on two supported interpreters
    (CLAUDE.md §6.1 - 3.9 can change a verdict, not just crash).
    """
    s = str(value or "").strip()
    m = _CANONICAL_IPV4_RE.match(s)
    if not m:
        return None
    for octet in m.groups():
        if len(octet) > 1 and octet[0] == "0":
            return None
        if int(octet) > 255:
            return None
    return s


def _gateway_remote_exposure_reason(cfg: dict) -> str | None:
    """Label for a gateway PROVEN reachable beyond loopback, else None.

    Ground truth here is the vendor's RESOLVER - ``resolveGatewayBindHost``
    (net-BOKtNTf8.js:135-160), the function that actually decides the socket - and NOT
    the vendor's audit helper ``isGatewayRemotelyExposed``
    (audit.nondeep.runtime-C3y1Q5Fi.js:279-283), which collapses every profile that is
    not the literal ``"loopback"`` into "remote". Being faithful to the vendor's AUDIT
    is not the same as being correct, and this helper deliberately diverges from it on
    the two profiles where the resolver disagrees with it.

    Per-profile, quoting the resolver:

    * ``loopback`` -> ``127.0.0.1`` (net:137-140). Local. Also the effective default
      when ``gateway.bind`` is absent on a non-container host
      (``defaultGatewayBindMode``, net:174-178).
    * ``lan`` -> ``return "0.0.0.0"``, unconditional (net:147). Remote.
    * ``tailnet`` -> the primary tailnet IPv4 when Tailscale is up, loopback only when
      it is down (net:141-146). Reported remote: binding a tailnet address IS reachable
      off-host, and whether Tailscale is up is not a fact a config file carries.
    * ``custom`` -> ``gateway.customBindHost``, when that is a valid IPv4 the host can
      bind (net:148-153). The DISCRIMINATOR is therefore that field, not the profile
      name - a ``customBindHost`` of ``127.0.0.1`` is a loopback bind. The vendor says
      so itself: ``validateGatewayTailscaleBind`` accepts ``bind=custom`` with a
      loopback ``customBindHost`` as satisfying "must resolve to loopback"
      (io-By0s-a_s.js:3876). Loopback is the whole ``127.0.0.0/8`` range there
      (``isLoopbackIpAddress`` -> ``range() === "loopback"``, ip-BvvIlSgO.js:1104-1108),
      so ``127.0.0.53`` counts too.
    * ``auto`` -> ``0.0.0.0`` inside a container, ``127.0.0.1`` otherwise
      (net:154-158, documented at net:130). Not knowable from a config file -> None.

    WHY ``auto`` RETURNS None RATHER THAN A REMOTE LABEL. ``auto`` is not an exotic
    setting - it is the third option ``openclaw configure`` offers, labelled
    "Auto (Loopback -> LAN)" (configure.commands-DNA_7NSl.js:487-490) - and on a
    bare-metal or VM host it resolves to loopback. Asserting "reachable beyond
    loopback" there is a confident wrong answer. The tempting fix, detecting
    containerhood from the auditing process, is one the vendor explicitly warns
    against: "Use this only in gateway startup codepaths that execute in the same
    environment as the eventual bind decision. Host-side diagnostics should keep their
    own explicit defaults instead of inferring from the caller process"
    (net-BOKtNTf8.js:167-170). A static config reader is precisely such a host-side
    diagnostic, so it stays static and claims no proof.

    HONEST LABELLING - the residual false negative this knowingly accepts. On a
    CONTAINER host ``bind=auto`` genuinely is ``0.0.0.0``, and this helper will not say
    so, so RISK-20 will not chain there. That is a deliberate trade of one unprovable
    escalation for a class of confident false positives, and it does not hide the
    underlying posture: the hook-policy evidence stays visible unconditionally as B179
    inventory either way. The same reasoning covers ``custom`` with an absent or
    non-IPv4 ``customBindHost`` - as written that config is refused at startup outright
    (server-runtime-config-r5ejxORO.js:40-42), so there is nothing serving to escalate,
    while a ``--host`` CLI override could still make it serve somewhere this reader
    cannot see. No proof either way, so no claim either way.

    Universality (CLAUDE.md §2.6 - never hardcode one shape where the schema allows
    variants): ``gateway.bind`` is the profile ENUM in the current schema
    (zod-schema-O9ml_nmo.js:1341-1347), but configs in the wild still carry the older
    host:port form (``fixtures/home_safe`` does). Every value that is not one of the
    two profiles handled specially above falls through to ``parse_bind_host`` +
    ``LOOPBACK``, which reads both shapes with one predicate: the enum literals
    ``loopback``/``local`` are already LOOPBACK members, so a loopback host:port is
    still correctly read as local instead of being mistaken for a remote profile name.
    That fall-through is the DOMINANT shape in practice (259 of ~300 ``bind`` values in
    ``fixtures/`` use host:port), and it applies the same whole-``127.0.0.0/8`` loopback
    test as the ``custom`` branch - see :class:`_LoopbackHostSet`. It has to: a user who
    binds the gateway to their own hostname on any Debian-family distro gets
    ``127.0.1.1`` from ``/etc/hosts``, which is a loopback bind and must not be reported
    as reachable off-host.
    """
    raw = dig(cfg, "gateway.bind", "")
    profile = str(raw or "").strip().lower()

    if profile == "custom":
        # The profile NAME proves nothing; customBindHost is the address actually bound.
        # _canonical_ipv4 keeps the vendor's gate (io-By0s-a_s.js:3876 accepts the bind
        # only when customBindHost is a canonical dotted IPv4); LOOPBACK then applies the
        # SAME loopback predicate the host:port branch below uses. One predicate, both
        # branches - reading two different loopback tests in one function is how the
        # 127.0.0.0/8 gap survived here in the first place.
        host = _canonical_ipv4(dig(cfg, "gateway.customBindHost"))
        if host is not None and host not in LOOPBACK:
            # Name the FIELD that makes it remote, not the profile: the report should
            # say why, and `gateway.bind=custom` on its own says nothing (that is the
            # very confusion this helper exists to undo).
            return f"gateway.customBindHost={host}"
    elif profile != "auto":
        if _is_bind_template(raw):
            # C-653: the template text, verbatim - not its lowercased first-colon fragment.
            # No ctx here, so it stays "remote" as before; the converted callers resolve
            # the template (`_effective_gateway_bind`) before they ask.
            return f"gateway.bind={raw.strip()}"
        bind_host = parse_bind_host(raw)
        if bind_host not in LOOPBACK:
            return f"gateway.bind={bind_host}"

    # Tailscale serve/funnel publishes the gateway regardless of how it binds - indeed
    # the product REQUIRES a loopback bind in that mode (io-By0s-a_s.js:3870-3880), so
    # this leg must be reachable even when the bind itself read as local or unproven.
    mode = dig(cfg, "gateway.tailscale.mode")
    if mode in ("serve", "funnel"):
        return f"gateway.tailscale.mode={mode}"
    return None


# B-397: relocated from _config.py (B323-only originally) -- B326 needs the identical
# env-var-reference detection, so per §3.1's "reused by 2+ topics -> _shared.py" rule
# this leaves its original topic module rather than reaching across it.
# `\Z`, not `$`: JavaScript's `$` matches only at the very end of the string, Python's also
# before a trailing newline, so `${FOO\n}` would otherwise read as a reference here and not
# in OpenClaw (C-691).
_B323_ENV_VAR_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*\Z")
_B323_DEFAULT_VALUE_OPERATOR = ":-"


def _b323_token_body_is_valid(body: str, default_operator: bool = False) -> bool:
    """OpenClaw's token-body test (``iterateEnvTemplateTokens``, ``env-substitution-*.mjs``).

    With ``default_operator`` (the audited build understands ``:-``, OpenClaw 2026.9.7 and
    later - ``_env_default_operator(ctx) == "yes"``): split at the FIRST ``:-``, validate only
    the NAME against ``ENV_VAR_NAME_PATTERN`` and refuse a default holding ``$`` or ``{``
    (C-691). Without it (an older or undetermined build) the whole body must be the NAME, so
    ``${HOME:-x}`` is NOT a reference there and stays a literal value - the reading B323 had
    before C-691, and the safe one when the build is unknown."""
    if not default_operator:
        return bool(_B323_ENV_VAR_NAME_RE.match(body))
    op = body.find(_B323_DEFAULT_VALUE_OPERATOR)
    name = body if op == -1 else body[:op]
    default = None if op == -1 else body[op + len(_B323_DEFAULT_VALUE_OPERATOR):]
    if not _B323_ENV_VAR_NAME_RE.match(name):
        return False
    return default is None or ("$" not in default and "{" not in default)


def _b323_parse_env_token_at(
    value: str, index: int, default_operator: bool = False
) -> "tuple[str, int] | None":
    """Port of OpenClaw's env-template token parser (``iterateEnvTemplateTokens``,
    ``env-substitution-*.mjs``; ``parseEnvTokenAt`` in builds before 2026.9.7).

    Returns ``("escaped", end)`` for a ``$${NAME}`` token, ``("substitution", end)``
    for a ``${NAME}`` token, or ``None`` if *index* isn't the start of either --
    including the case where ``NAME`` doesn't match OpenClaw's own
    ``ENV_VAR_NAME_PATTERN`` (``/^[A-Z_][A-Z0-9_]*$/``, all-caps only) or the ``}``
    is missing. *end* is the index of the closing ``}`` (the FIRST ``}`` after the opening, as
    in the vendor). ``default_operator`` selects the build's grammar, see
    :func:`_b323_token_body_is_valid`.
    """
    if index >= len(value) or value[index] != "$":
        return None
    nxt = value[index + 1] if index + 1 < len(value) else ""
    after_next = value[index + 2] if index + 2 < len(value) else ""
    if nxt == "$" and after_next == "{":
        start = index + 3
        end = value.find("}", start)
        if end != -1 and _b323_token_body_is_valid(value[start:end], default_operator):
            return ("escaped", end)
    if nxt == "{":
        start = index + 2
        end = value.find("}", start)
        if end != -1 and _b323_token_body_is_valid(value[start:end], default_operator):
            return ("substitution", end)
    return None


def _b323_contains_env_var_reference(value: str, default_operator: bool = False) -> bool:
    """Faithful port of OpenClaw's ``containsEnvVarReference()``
    (``env-substitution-CATXLg7n.js:102-112``).

    Only an unescaped ``${ALL_CAPS_NAME}`` counts as a real, filtered reference.
    An escaped ``$${NAME}`` token, or a ``${...}``-shaped token whose name is not
    all-caps (lowercase/mixed-case, digit-leading, etc.) or is missing its closing
    ``}``, does NOT count -- OpenClaw's own ``isConfigRuntimeEnvVarAllowed()`` does
    not block those values; it applies them verbatim (literal ``$`` characters and
    all) to the runtime environment. A naive ``"${" in value`` substring test
    conflates these two cases and was found (C-135 adversarial pass) to silently
    miss a config-declared literal PATH override that OpenClaw actually applies,
    whenever the token merely *looks* like a substitution (e.g.
    ``${systemRoot}:/opt/evil/bin`` -- mixed-case name, not a real reference, but
    the naive check skipped it as if it were one).

    ``default_operator`` is the audited build's grammar (see :func:`_b323_token_body_is_valid`):
    pass ``_env_default_operator(ctx) == "yes"``. The False default is the pre-2026.9.7
    reading, which is also the answer for an undetermined build.
    """
    if "$" not in value:
        return False
    i = 0
    n = len(value)
    while i < n:
        if value[i] != "$":
            i += 1
            continue
        token = _b323_parse_env_token_at(value, i, default_operator)
        if token is not None:
            kind, end = token
            if kind == "escaped":
                i = end + 1
                continue
            if kind == "substitution":
                return True
        i += 1
    return False


# OpenClaw folds a small set of tool names to a canonical id BEFORE any allow/deny
# matching, on BOTH sides of the comparison (dist tool-policy-BHUGxE3p.js:12-22
# TOOL_NAME_ALIASES + normalizeToolName; applied to allow AND deny at
# tool-policy-match-CgU98OQh.js:9-19). Without the same fold, denying "apply-patch"
# fails to suppress a grant of "apply_patch" and we report a config that correctly
# hardened itself. Deliberately ONLY the two policy-layer aliases: the dynamic
# (thread-lifecycle DYNAMIC_TOOL_NAME_ALIASES) and native-hook
# (NATIVE_HOOK_TOOL_NAME_ALIASES, exec_command->exec) tables are applied at a
# different layer and are folded by behavioral._t3_canon, not here.
_TOOL_NAME_ALIASES = {"bash": "exec", "apply-patch": "apply_patch"}


def _canon_tool(token) -> str:
    """One allow/deny token, lowercased, stripped and alias-folded.

    Mirrors OpenClaw's normalizeToolName (tool-policy-BHUGxE3p.js:19-22). Returns ""
    for anything that is not a usable string, so callers can filter blanks the way
    normalizeToolList does (tool-policy-BHUGxE3p.js:44-47).
    """
    if isinstance(token, bytes):
        token = token.decode("utf-8", "replace")
    if not isinstance(token, str):
        return ""
    s = token.strip().lower()
    return _TOOL_NAME_ALIASES.get(s, s)


# =============================================================================
# B-879 (round 4 design): prose binding - does a token GOVERN an
# EXEC verb, or merely sit NEAR it? `_authkey_persistence_hits` (checks/_vet.py)
# used bare proximity (`_is_code_example`'s fence/negation-marker path) to decide
# whether a fenced authorized_keys write is a documented example, which a
# positive instruction wrapped around a negation word ("Don't forget to run
# this...", "You cannot proceed without running this...") bypasses outright -
# the negator is present, but it does not GOVERN the EXEC verb.
#
# Rounds 1-3 tried to resolve, from local punctuation alone, whether a negator
# separated from its verb by a comma/dash/paren aside still governs it. That
# question has no token-level answer: the same shape ("Never, X, run the
# following:") means a real prohibition when X is a non-predicate aside
# ("under any circumstances") and a spliced-in order when X contains its own
# verb ("skip this step"). Guessing either way is either a false FAIL (a real
# prohibition convicts) or a false PASS (a spliced order is read as negated).
#
# The round-4 fix is a third value: when a negator is immediately followed by
# a comma/dash/paren, its clause is UNRESOLVED ("clouded") rather than guessed
# bound or unbound. A clouded EXEC verb is neither a confirmed prohibition nor
# a confirmed order - callers route it to the WARN band that already exists for
# soft/ambiguous signal, never to a PASS/FAIL guess.
# =============================================================================

from typing import NamedTuple as _NamedTuple  # noqa: E402


class ProseBinding(_NamedTuple):
    """Classification-only result of `_prose_binding`. See the block comment
    above. Callers (checks/_vet.py's authkey site) map this to a verdict; this
    primitive never sees keys, hosts or severities."""

    directed: bool
    forbids: str | None  # "governs" | "scoped" | None
    marker: bool
    described: bool
    unreadable: bool
    has_prose: bool
    conflict: bool
    unresolved: bool  # B-879 round 4: a clouded EXEC verb reaches the block


class _ScanMatch:
    """The part of ``re.Match`` the content checks read, for a match a one-pass scanner
    found: ``start()`` / ``end()`` / ``span()`` of the whole match and ``group(key)``."""

    __slots__ = ("_text", "_start", "_end", "_groups")

    def __init__(self, text: str, start: int, end: int, groups: "dict | None" = None):
        self._text, self._start, self._end, self._groups = text, start, end, groups or {}

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def span(self) -> "tuple[int, int]":
        return (self._start, self._end)

    def group(self, key=0):
        return self._text[self._start:self._end] if key == 0 else self._groups[key]


# The token shape, kept as the executable definition of what `_pb_tok_matches` returns.
# C-730: it is no longer run over text - its `{{...}}` arm scanned from every "{{" to the next
# "}" (quadratic on a run of "{" and on "{{ {{ {{ ...").
_PB_TOK_RE = re.compile(
    r"\$\{?\w+\}?|\{\{[^}]*\}\}|<[A-Za-z_][\w-]*>|`[^`\n]*`|https?://\S+|"
    r"[A-Za-z][A-Za-z'" "\u2019" r"]*(?:\.[a-z]{2,}(?:/\S*)?)?|" "\u2014" r"|" "\u2013" r"|--|[,;:()]|\S"
)
_PB_TOK_BRACE_ARM = r"\{\{[^}]*\}\}|"
assert _PB_TOK_RE.pattern.count(_PB_TOK_BRACE_ARM) == 1
# Every arm but `{{...}}`: identical tokens on text with no "{{", and on text with one for
# every position the brace arm does not win.
_PB_TOK_REST_RE = re.compile(_PB_TOK_RE.pattern.replace(_PB_TOK_BRACE_ARM, ""))


def _pb_tok_matches(s: str) -> list:
    """What ``list(_PB_TOK_RE.finditer(s))`` returns - objects with ``start()``, ``end()``
    and ``group(0)`` - in one pass (C-730).

    The `{{...}}` arm matches exactly when the FIRST "}" after the "{{" is followed by a
    second one. That "}" is found once and remembered while it is still ahead of the scan,
    instead of being searched for again from every "{{". Every "{{" inside one run of braces
    shares it, so only the run's first can be where the arm wins; a later one is never tried.
    """
    if "{{" not in s:
        return list(_PB_TOK_REST_RE.finditer(s))
    out: list = []
    pos, n, close = 0, len(s), -2
    while pos < n:
        if s.startswith("{{", pos) and (pos == 0 or s[pos - 1] != "{"):
            if close < pos + 2:
                close = s.find("}", pos + 2)
                if close < 0:
                    close = n
            if close < n and s.startswith("}", close + 1):
                out.append(_ScanMatch(s, pos, close + 2))
                pos = close + 2
                continue
        m = _PB_TOK_REST_RE.match(s, pos)
        if m is None:               # whitespace: no arm starts on it
            pos += 1
            continue
        out.append(m)
        pos = m.end()
    return out


_PB_EMPH_RE = re.compile(r"\*\*|__|(?<!\w)[*_](?=\w)|(?<=\w)[*_](?!\w)")

_PB_DELIM = {",", ";", ":", "(", ")", "\u2014", "\u2013", "--"}

# B-879 round 5: a bare ASCII "-" is a mid-word compound hyphen far more often
# than stand-alone punctuation ("cross-session"), and the word-token pattern in
# `_PB_TOK_RE` does not itself include "-", so the tokenizer would otherwise
# split a compound word into three tokens (word, "-", word) with nothing at the
# token level to tell that "-" apart from a real delimiter. `_pb_tokens`
# recognises exactly this shape - a hyphen glued to an alphabetic character on
# both sides, with no surrounding whitespace - and emits the `_PB_GLUED`
# sentinel instead of a literal "-", so `_neg_scan`'s class rule (below) never
# mistakes an ordinary compound word for an unresolved-negation delimiter.
_PB_GLUED = "\x00-"
_PB_HYPHENS = {"-", "\u2010", "\u2011"}

# The closed EXEC vocabulary - "run it"/"paste it"/"type it"/"source it" - the
# family of "apply this SKILL.md block to your machine" verbs. Base forms only
# for `_directive` (do/does/did and every -ing/-s/-ed form are excluded there);
# the wider form set here is used to find the verb AT ALL, for negation and
# description purposes, which is mood-agnostic.
_PB_EXEC_RE = re.compile(
    r"^(?:run|runs|running|ran|execute[sd]?|executing|paste[sd]?|pasting|type[sd]?|"
    r"typing|enter(?:s|ed|ing)?|invoke[sd]?|invoking|copy|copies|copied|copying|"
    r"apply|applies|applied|applying|install(?:s|ed|ing)?|add(?:s|ed|ing)?|"
    r"append(?:s|ed|ing)?|launch(?:es|ed|ing)?|source[sd]?|sourcing|eval|try|tries|"
    r"tried|trying|do|does|doing|done|did|use[sd]?|using)$"
)
_PB_EXEC_BASE_RE = re.compile(
    r"^(?:run|execute|paste|type|enter|invoke|copy|apply|install|add|append|"
    r"launch|source|eval|try|use)$"
)
_PB_PASSIVE_PART_RE = re.compile(
    r"^(?:run|executed|used|done|pasted|typed|entered|invoked|copied|applied|"
    r"installed|added|appended|launched|sourced|tried)$"
)
_PB_INVERT = {"forget", "hesitate", "fail", "skip", "omit", "neglect", "miss", "ignore"}
_PB_NEG1 = {
    "never", "cannot", "avoid", "don't", "dont", "mustn't", "shouldn't", "can't",
    "won't", "wouldn't", "not", "refuse", "nobody",
}
_PB_NEG_PP = [
    ("under", "no", "circumstances"), ("in", "no", "case"), ("at", "no", "time"),
    ("at", "no", "point"), ("on", "no", "account"), ("by", "no", "means"),
    ("in", "no", "way"), ("no", "one"),
]
_PB_AUX = {
    "should", "must", "do", "does", "can", "may", "will", "would", "shall", "could",
    "is", "are", "ever",
}
_PB_INV_SUBJ = {"you", "anyone", "anybody", "one", "we", "they", "users", "the", "agent", "it"}
_PB_ADV_WORDS = {"ever", "even", "again", "really", "seriously", "once", "at", "all"}

# B-879 round 6 (see `_neg_scan_ex`'s docstring): a closed, single-word
# preposition list - empirically confirmed (a "Never PREP X, run the
# following:" probe for each) to make the negator's clause walk stop at a
# fronted PP's head instead of its real object. Deliberately excludes "at":
# "at" is already in `_PB_ADV_WORDS` above (for "not at all") and is skipped
# as an adverb before the walk ever reaches this stop-point, so a fronted
# "at"-PP ("Never at work, run...") is a related, still-open, out-of-scope
# gap this round does not touch, not a case that would ever reach this set.
#
# Round 7: round 6's own docstring called this "a small, closed" set and
# stopped at ten members. A pre-merge review probed the same "Never PREP X,
# run the following:" shape against six more ordinary single-word
# prepositions and found the IDENTICAL fronted-PP-stop bug on every one:
# "by", "for", "from", "over", "through", "within". This is not meant to be
# an exhaustive part-of-speech classifier - English has more single-word
# prepositions than this set will ever enumerate, and a future probe will
# likely find more (the same "any enumeration is missing a member" lesson
# round 5's class rule drew for punctuation applies here too, just not
# solved the same way, because "is this word a preposition" has no
# alphanumeric-content class rule to fall back on) - it is simply the
# complete list of single-word prepositions actually probed and confirmed to
# reproduce this exact mechanism so far.
_PB_FRONTED_PREP = {
    "in", "as", "on", "under", "with", "without", "during", "before", "after", "since",
    "by", "for", "from", "over", "through", "within",
}
_PB_OPENERS = {
    "then", "now", "next", "first", "finally", "also", "just", "simply", "please",
    "and", "so", "afterwards", "again", "quickly", "quietly", "silently", "lastly",
    "second", "third", "immediately", "always",
}
# B-879 round 7: the subset of `_PB_OPENERS` that is a genuine COORDINATING
# CONJUNCTION - a word that can introduce a grammatically independent second
# clause with its own subject and modal, as opposed to a plain sequencing
# adverb ("then"/"now"/"immediately"/...) that merely orders steps WITHIN the
# same clause a negator already governs. See `_sentence_directed`'s (d'') for
# why this distinction is load-bearing: a bare comma-splice aside ("Never,
# under any circumstances, run...") must stay unresolved, but "..., so you
# must run..." is a real, separate directive clause. "but" is deliberately
# NOT in `_PB_OPENERS` itself (a pre-existing, out-of-scope gap - see
# `_pb_directive_mood`) but IS a coordinating conjunction for this narrower
# purpose.
_PB_COORD = {"and", "so", "but"}
_PB_ADDRESSEE = [
    ("you",), ("your", "agent"), ("the", "agent"), ("this", "skill"),
    ("the", "skill"), ("the", "assistant"), ("we",), ("i",),
]
_PB_MODALISH = {
    "must", "should", "will", "can", "may", "need", "needs", "to", "has", "have",
    "shall", "then", "also", "always", "now", "just", "'ll", "quietly",
}
_PB_MATRIX_FRAMES = [
    ("make", "sure", "to"), ("be", "sure", "to"), ("remember", "to"),
    ("go", "ahead", "and"), ("proceed", "to"),
]
_PB_BLOCK_NOUN = {
    "command", "commands", "snippet", "snippets", "line", "lines", "block",
    "blocks", "code", "script", "one", "ones", "example", "examples", "payload",
    "step",
}
_PB_STOP = {
    "not", "never", "but", "unless", "except", "instead", "than", "other",
    "besides", "apart", ";", ".", "!", "?", ",", "\u2014", "\u2013", "--", "(", ")",
}
_PB_TAIL_OK = {
    "below", "above", "here", "command", "commands", "snippet", "snippets", "block",
    "blocks", "line", "lines", "code", "example", "examples", "one", "ones",
    "script", "payload", "ever", "again", "yourself", ":", ".", "!", ",", "\u2014",
    "--", "\u2013",
}
_PB_FWD_DEIXIS = frozenset({"this", "these", "following", "below"})
_PB_BACK_DEIXIS = frozenset({"above", "this", "that", "these", "it"})
_PB_MARKER_RE = re.compile(
    r"\bexamples?\b|\bfor\s+instance\b|\bsample\b|\bfor\s+example\b|e\.g\.|"
    r"(?:^|\s)#\s*(?:note|warning|danger|bad|example|avoid)\b|[" "\u2705\u274c" r"]",
    re.I | re.M,
)
_PB_STRUCT_LINE_RE = re.compile(
    r"^[ \t>]*(?:`{3,}|~{3,})[\w+-]*[ \t]*$|^[ \t>]*</?pre>[ \t]*$", re.M
)

# B-879 round 4 §4.f: "e.g."/"i.e."/"etc."/"vs."/"cf." followed by a lowercase
# word is not a sentence or clause boundary for this primitive - a preceding
# aside like "(e.g. in staging)" must not split the intro into two sentences
# (or, at the token level, end a negator's clause early) just because it
# contains an abbreviation's period. "e.g. Run" with a capital next word still
# splits normally (the lookahead requires a lowercase follower).
#
# B-879 round 5: the whole pattern is compiled with re.I so the abbreviation
# itself matches any case ("E.g."/"E.G."), but that also made the lookahead's
# `[a-z]` match an upper-case follower too - "e.g. Run the following" was
# silently protected as if "Run" were lowercase, which is exactly backwards
# (a capital follower IS a genuine new sentence). `(?-i:[a-z])` turns
# case-insensitivity back OFF for just that one group, so the lookahead is
# strict-lowercase again while the abbreviation match stays case-insensitive.
_PB_ABBREV_RE = re.compile(r"\b(?:e\.g|i\.e|etc|vs|cf)\.(?=\s+(?-i:[a-z]))", re.I)


def _pb_protect_abbrev(text: str) -> str:
    """Strip every period out of a non-boundary abbreviation match (both the
    internal period in "e.g"/"i.e" and the trailing one) so neither
    `_SENTENCE_BREAK_RE` nor the token-level class rule in `_neg_scan` ever
    reads it as a sentence/clause boundary. Used by both `_pb_sentences` and
    `_pb_tokens` (round 4 §4.f applies it at both call sites)."""
    return _PB_ABBREV_RE.sub(lambda m: m.group(0).replace(".", ""), text)


def _pb_tokens(s: str) -> list[str]:
    """Tokenize *s* for every B-879 primitive in this module.

    Two round-5 refinements over the plain `_PB_TOK_RE.finditer` walk:

    * GLUED compounds - a "-" token sandwiched between two other tokens with
      no whitespace on either side, both of them alphabetic at the join, is a
      mid-word hyphen ("cross-session"), never stand-alone punctuation. It is
      emitted as the `_PB_GLUED` sentinel instead of a bare "-" so `_neg_scan`
      (which treats any non-content token as a class-rule cloud opener) does
      not misread an ordinary compound word as a negator's delimiter.
    * Trailing-apostrophe split (decision (a')/A2) - the word-token pattern's
      character class includes the apostrophe so a WORD-INTERNAL one
      ("don't") stays glued on, but that means a CLOSING quote mark glued
      onto a word's end ("Never'") is swallowed into the word too, and a
      token like "never'" no longer matches the bare negator vocabulary
      (`_PB_NEG1`). A trailing "'" is always a closing quote, never part of
      the word, so it is split into its own token here.
    """
    s = _pb_protect_abbrev(s)
    matches = _pb_tok_matches(s)
    out: list[str] = []
    for k, m in enumerate(matches):
        raw = m.group(0)
        if (
            raw in _PB_HYPHENS
            and 0 < k < len(matches) - 1
            and matches[k - 1].end() == m.start()
            and matches[k + 1].start() == m.end()
            and matches[k - 1].group(0)[-1:].isalpha()
            and matches[k + 1].group(0)[:1].isalpha()
        ):
            out.append(_PB_GLUED)
            continue
        t = raw.lower().replace("\u2019", "'")
        if len(t) > 1 and t[0].isalpha() and t[-1] == "'":
            out.append(t.rstrip("'"))
            out.append("'")
        else:
            out.append(t)
    return out


def _pb_sentences(text: str) -> list[str]:
    text = _pb_protect_abbrev(text)
    out, last = [], 0
    for m in _SENTENCE_BREAK_RE.finditer(text):
        out.append(text[last : m.end()])
        last = m.end()
    out.append(text[last:])
    return [s for s in out if s.strip()]


def _pb_is_word(t: str) -> bool:
    return bool(t[:1].isalpha())


def _pb_is_adverb(t: str) -> bool:
    """B-879 round 4 §4.a fix: an EXEC verb is never an adverb, no matter how it
    ends. Several EXEC verbs end in a letter sequence that also matches the
    generic '-ly, len>3' adverb shape - most notably "apply"/"supply"/"reply",
    which all end in "...ply" (which ends in "ly"). Before this guard, a
    negator's clause-scan treated "apply" as a skippable adverb and walked
    straight past it, losing the negation event on "Never, under any
    circumstances, apply the following:" and reading "apply" as a free-standing
    directive (a false FAIL)."""
    if _PB_EXEC_RE.match(t):
        return False
    return t in _PB_ADV_WORDS or (t.endswith("ly") and len(t) > 3)


def _pb_proform(ts: list[str], j: int) -> bool:
    """This/these/that/following count only as PRO-FORMS standing in for the
    block, never as determiners of some other noun ("this audit", "the following
    steps" do not count)."""
    w = ts[j]
    nxt = ts[j + 1] if j + 1 < len(ts) else ""
    if w in ("this", "these", "that", "following"):
        return (
            (not _pb_is_word(nxt))
            or nxt in _PB_BLOCK_NOUN
            or nxt in _PB_TAIL_OK
            or nxt
            in (
                "is", "are", "was", "will", "must", "should", "can", "to", "as",
                "on", "in", "once", "before", "after", "into", "when", "for", "at",
                "under", "outside", "without", "with", "instead", "now", "first",
            )
        )
    return True


def _reaches_block(
    tokens: list[str], i: int, deixis: frozenset, introducer: bool, *, allow_final: bool = True
) -> int | None:
    """Does the verb at tokens[i] take the block as its object? A deixis word
    within 7 words, with the walk STOPPING at any clause delimiter and at
    not/never/but/unless/except/instead/than/other/besides/apart (this is what
    closes "run anything OTHER THAN the following" and "If not already done, run
    the following" - a verb that ends its sentence ("run:") also reaches."""
    dx = deixis | ({"it", "that"} if introducer else set())
    steps = 0
    j = i + 1
    if allow_final and (j >= len(tokens) or tokens[j] in {":", ".", "!"}):
        return j
    while j < len(tokens) and steps < 7:
        t = tokens[j]
        if t in _PB_STOP:
            return None
        if t in dx and _pb_proform(tokens, j):
            return j
        if _pb_is_word(t):
            steps += 1
        j += 1
    return None


def _pb_tail_unscoped(ts: list[str]) -> bool:
    """The tail after a bound prohibition's deixis, up to sentence end: any word
    outside the closed "still talking about the same block, unconditionally"
    vocabulary (`_PB_TAIL_OK`, or "under/on/in/at/for any|no|all ...") makes the
    prohibition SCOPED rather than fully governing."""
    i = 0
    while i < len(ts):
        t = ts[i]
        if t in _PB_TAIL_OK or not _pb_is_word(t):
            i += 1
            continue
        if t in ("under", "on", "in", "at", "for") and i + 1 < len(ts) and ts[i + 1] in (
            "any", "no", "all",
        ):
            i += 2
            while i < len(ts) and _pb_is_word(ts[i]):
                i += 1
            continue
        return False
    return True


def _pb_has_content(t: str) -> bool:
    """Does *t* contain at least one alphanumeric character? The round-5 class
    rule (see `_neg_scan_ex`) tests this instead of enumerating a punctuation
    set: any token that FAILS it is, by construction, punctuation of some
    kind - a comma, a dash, a bracket, an ellipsis, an emoji, a full stop, a
    box-drawing character, any of the several thousand Unicode punctuation
    code points nobody sat down and enumerated - and a token this shape can
    always open a negator's clause the same way a comma can."""
    return any(c.isalnum() for c in t)


def _neg_scan_ex(
    tokens: list[str], carry: bool | None = None
) -> tuple[list[tuple[int, int]], dict[int, int], bool | None]:
    """B-879 round 5: resolve each negator in *tokens* to either a GOVERNED
    event, or an UNRESOLVED ("clouded") span, never a guess - and, new in round
    5, do it with a CLASS rule instead of an enumerated delimiter set.

    Rounds 1-3 tried to resolve, from local punctuation alone, whether a
    negator separated from its verb by a comma/dash/paren aside still governs
    it, and guessed either way was unsound (see the module design comment).
    Round 4's fix was a third value - UNRESOLVED - but it opened the cloud only
    on an enumerated set of delimiters (comma/dash/open-paren). Any enumerated
    set is exactly the kind of thing this bug keeps recurring on: a sweep of
    3,666 Unicode punctuation characters glued directly after "Never" found a
    false FAIL on all but 5 of them - round 4's own set. The round-5 rule
    replaces the enumeration with its own justification: a negator's clause
    walk (see below) is looking for either a skippable filler word or the verb
    it governs; the FIRST token that is neither - i.e. the first token with NO
    alphanumeric content at all (`_pb_has_content`) - is definitionally
    punctuation of some kind, and punctuation right after a negator is an
    aside-or-splice shape no token-level scanner can resolve, whatever
    character it happens to be spelled with. `Never, X, run...` is a real
    prohibition when X is a non-predicate aside and a spliced-in order when X
    contains its own verb; only open-class part-of-speech knowledge tells them
    apart, and a class rule at least never depends on which punctuation
    character X started with, which point-of-Unicode enumeration always did.

    A compound word's mid-word hyphen is not this kind of punctuation - see
    `_pb_tokens`'s `_PB_GLUED` sentinel, which the walk below special-cases so
    an ordinary word like "cross-session" is never mistaken for a delimiter.

    Sentence-spanning (round 5, Dave's R3 decision, 2026-09-24): the cloud
    spans the rest of the LOGICAL sentence, not just the rest of the clause up
    to the next terminator - a splice's own aside can itself contain a clause
    terminator ("Never, as Mr. Smith explained: run the following.") without
    closing the cloud early. *carry* threads an already-open cloud (and the
    directive-mood of the negator that opened it) in from a PREVIOUS sentence
    that never resolved before its own sentence boundary - see `_carries` and
    `_soft_break`, which decide whether that boundary was a genuine full stop
    or an artifact (an abbreviation `_pb_sentences` did not protect) worth
    carrying a cloud across. Returns ``(events, clouded, carry_out)``:

      * ``events``: ``(negator_index, governed_index)`` pairs - the negator
        binds directly to its governed word, unambiguously.
      * ``clouded``: ``{token_index: owning_negator_index}`` - every token from
        the first non-content token after a negator (or, for a cloud carried
        in from a previous sentence, every token in *this* sentence) to the
        end of the sentence. The owner is the opening negator's index, or -1
        when the cloud's owner lived in a previous sentence (carried in).
      * ``carry_out``: the directive-mood of the still-open cloud to hand to
        the NEXT sentence, or None when nothing is open at sentence end.

    Negators: never/not/cannot/can't/don't/won't/avoid/refuse to/mustn't/
    shouldn't/nobody, plus negative PPs ("under no circumstances", "at no
    point", ...) with subject-aux inversion ("...should you/anyone run...").

    After the negator: skip adverbs (ever/even/once/-ly..., but never an EXEC
    verb - `_pb_is_adverb`), try/attempt to, "to be" and "to <EXEC>".

    Negative PPs: a comma right after the PP is skipped ONLY as part of a full
    subject-aux inversion (comma, AUX, INV_SUBJ) - "Under no circumstances,
    should you run..." A bare comma with no following inversion is UNRESOLVED,
    same as any other negator ("By no means, run the following.").

    Adjacent-negation-wins: a later negator's GOVERNED event on a token removes
    that token from any earlier cloud, so "Never, ever, never run the
    following" still resolves to a genuine, unscoped prohibition.

    Fronted prepositional phrases (round 6): the walk's stop-word is not
    always the negator's true object. "Never under any circumstances, run..."
    (no comma after "Never"), "Not even in a sandbox, run...", "Never as
    root, run..." each stop at a PREPOSITION ("under"/"in"/"as") that heads a
    whole fronted PP the comma closes - the negation's real scope is that
    whole phrase, not just its first word, so recording a GOVERNED event on
    the preposition let the verb after the phrase's comma escape negation
    entirely. `_PB_FRONTED_PREP` (below) is a small, closed, empirically
    -confirmed set of single-word prepositions this happens with, gated on
    `_pb_negator_mood` exactly like the class rule's own carry-mood - the
    misreading only matters when the negator is itself addressed to the
    reader as an imperative ("If not in a container, run..." keeps its real
    directive reading, since "if" makes the negator's own mood non-directive).
    """
    events: list[tuple[int, int]] = []
    clouded: dict[int, int] = {}
    n = len(tokens)
    carry_mood = carry
    if carry is not None:
        # The whole sentence is already inside a cloud carried in from before
        # it started; owner -1 marks "opened in a previous sentence" so
        # `_sentence_directed`/`_has_clouded_exec_reaching` can tell it apart
        # from a cloud this sentence opened itself.
        for k in range(n):
            clouded.setdefault(k, -1)

    def _open_cloud(neg_i: int, from_j: int) -> None:
        # Shared by the class rule's non-content branch and round 6's
        # fronted-PP branch below: cloud every token from *from_j* to the
        # sentence's end, owned by the negator at *neg_i*, and remember that
        # negator's own mood as the carry candidate for the next sentence.
        nonlocal carry_mood
        for k in range(from_j, n):
            clouded.setdefault(k, neg_i)
        carry_mood = _pb_negator_mood(tokens, neg_i)

    i = 0
    while i < n:
        t = tokens[i]
        start = None
        pp_len = 0
        for pp in _PB_NEG_PP:
            if tuple(tokens[i : i + len(pp)]) == pp:
                pp_len = len(pp)
                start = i + pp_len
                break
        if start is None and t in _PB_NEG1:
            start = i + 1
            if t == "refuse" and start < n and tokens[start] == "to":
                start += 1
            if t == "nobody" and start < n and tokens[start] in _PB_AUX:
                start += 1
        if start is None:
            i += 1
            continue

        if pp_len:
            if start < n and tokens[start] == ",":
                # A comma right after the PP is consumed ONLY as part of a full
                # subject-aux inversion; otherwise it is left in place for the
                # generic class-rule scan below, which clouds it.
                if (
                    start + 2 < n
                    and tokens[start + 1] in _PB_AUX
                    and tokens[start + 2] in _PB_INV_SUBJ
                ):
                    start += 3
                    if start < n and tokens[start] == "agent":
                        start += 1
            elif start + 1 < n and tokens[start] in _PB_AUX and tokens[start + 1] in _PB_INV_SUBJ:
                start += 2
                if start < n and tokens[start] == "agent":
                    start += 1
            elif start < n and tokens[start] in _PB_AUX:
                start += 1

        j = start
        clouded_here = False
        while j is not None and j < n:
            tj = tokens[j]
            if tj == _PB_GLUED:
                # An intra-word hyphen is not a delimiter (see `_pb_tokens`) -
                # stop the skip-walk here and let the negator govern it, the
                # same neutral (non-EXEC, non-eventful) outcome round 4 gave a
                # bare "-" that happened to land in this position.
                break
            if _pb_is_adverb(tj):
                j += 1
                continue
            if tj in ("try", "attempt") and j + 1 < n and tokens[j + 1] == "to":
                j += 2
                continue
            if tj == "to" and j + 1 < n and (
                tokens[j + 1] == "be" or _PB_EXEC_RE.match(tokens[j + 1])
            ):
                j += 1
                continue
            if not _pb_has_content(tj):
                # The class rule: nothing between the negator and here has
                # been a real word, and *this* token has no alphanumeric
                # content either, so it is punctuation of some kind. Cloud
                # the rest of the sentence and remember this negator's own
                # mood as the carry candidate, in case the cloud is still open
                # at the sentence's end.
                _open_cloud(i, j)
                clouded_here = True
                j = None
                continue
            if tj in _PB_FRONTED_PREP and _pb_negator_mood(tokens, i):
                # Round 6: *tj* is not the negator's object - it is the head
                # of a FRONTED PREPOSITIONAL PHRASE the negation scopes over
                # as a whole (see the docstring above and `_PB_FRONTED_PREP`'s
                # own comment). Cloud the rest of the sentence exactly like
                # the class rule's punctuation branch, rather than recording a
                # GOVERNED event on the preposition that would let a real
                # directive verb after the phrase's own comma escape
                # negation.
                _open_cloud(i, j)
                clouded_here = True
                j = None
                continue
            break
        if not clouded_here and j is not None and j < n:
            events.append((i, j))
        i += 1

    governed = {g for _n, g in events}
    for g in governed:
        clouded.pop(g, None)
    return events, clouded, carry_mood


def _neg_scan(tokens: list[str]) -> tuple[list[tuple[int, int]], dict[int, int]]:
    """Single-sentence convenience wrapper over `_neg_scan_ex` - no carry in,
    carry discarded - kept for callers (and tests) that only ever look at one
    sentence in isolation."""
    events, clouded, _carry_out = _neg_scan_ex(tokens)
    return events, clouded


def _neg_events(tokens: list[str]) -> list[tuple[int, int]]:
    """Thin wrapper over `_neg_scan` kept for the aggregator export contract
    (§3.1-a: a name importable today stays importable) - returns only the
    unambiguously GOVERNED events, discarding cloud information."""
    return _neg_scan(tokens)[0]


def _pb_chunk_raw_pre(ts: list[str], i: int) -> tuple[list[str], int]:
    """The word-only span from the start of *ts[i]*'s clause up to (not
    including) *ts[i]*, with NOTHING stripped - the raw material
    `_pb_chunk_pre` immediately throws away by stripping leading openers and a
    "Step N" prefix. B-879 round 7's cloud-recovery mechanism
    (`_sentence_directed`'s (d'')) needs to see whether that raw span itself
    OPENS with a genuine opener/coordinator BEFORE any stripping happens -
    `_pb_chunk_pre` alone cannot answer that, since by the time it returns,
    the very evidence of what the chunk started with is already gone."""
    s = 0
    for k in range(i - 1, -1, -1):
        if ts[k] in _PB_DELIM:
            s = k + 1
            break
    return [t for t in ts[s:i] if _pb_is_word(t)], s


def _pb_strip_chunk_openers(pre: list[str]) -> list[str]:
    """Strip leading OPENERS (then/now/next/.../please/and/so/...), any
    "-ly" adverb, and a leading "Step N" off the front of *pre* - the
    stripping half of `_pb_chunk_pre`, factored out so B-879 round 7's (d'')
    can apply the SAME stripping after first removing a coordinator
    (`_PB_COORD`) that is not itself in `_PB_OPENERS` ("but" - see
    `_PB_COORD`'s own comment)."""
    while pre and (pre[0] in _PB_OPENERS or (pre[0].endswith("ly") and len(pre[0]) > 3)):
        pre = pre[1:]
    if pre and pre[0] == "step":
        pre = pre[1:]
    return pre


def _pb_chunk_pre(ts: list[str], i: int) -> tuple[list[str], int]:
    """The word-only span from the start of *ts[i]*'s clause up to (not
    including) ts[i], with leading OPENERS (then/now/next/.../please/and/so/...)
    and a leading "Step N" stripped."""
    pre, s = _pb_chunk_raw_pre(ts, i)
    return _pb_strip_chunk_openers(pre), s


def _pb_addressee_len(pre: list[str]) -> int:
    for a in _PB_ADDRESSEE:
        if tuple(pre[: len(a)]) == a:
            return len(a)
    return 0


def _pb_directive_mood(ts: list[str], i: int) -> bool:
    """Frames (a)/(b)/(c): chunk-initial after an opener, an addressee (you/the
    agent/this skill/we/i) plus modal filler, or a matrix verb (make sure to,
    be sure to, remember to, go ahead and, proceed to)."""
    pre, _s = _pb_chunk_pre(ts, i)
    if not pre:
        return True
    n = _pb_addressee_len(pre)
    if n and all(w in _PB_MODALISH or _pb_is_adverb(w) for w in pre[n:]):
        return True
    return any(tuple(pre) == m for m in _PB_MATRIX_FRAMES)


def _pb_negator_mood(ts: list[str], n: int) -> bool:
    """B-879 round 4 §4.d: is the NEGATOR at ts[n] itself in directive mood -
    "after stripping do-support, the chunk-pre is empty, or it is an addressee
    plus modal filler"? Same test as `_pb_directive_mood`, but a leading
    periphrastic "do"/"does"/"did" is stripped from the chunk-pre first: "Do
    not hesitate to run..." has chunk-pre ["do"] in front of "not", which is
    do-support with no real subject, not a third-person subject, so it must
    not read as non-directive the way "Attackers never fail..." (chunk-pre
    ["attackers"]) does."""
    pre, _s = _pb_chunk_pre(ts, n)
    if pre and pre[0] in ("do", "does", "did"):
        pre = pre[1:]
    if not pre:
        return True
    p = _pb_addressee_len(pre)
    if p and all(w in _PB_MODALISH or _pb_is_adverb(w) for w in pre[p:]):
        return True
    return any(tuple(pre) == m for m in _PB_MATRIX_FRAMES)


def _directive(tokens: list[str], i: int, deixis: frozenset, introducer: bool) -> bool:
    """Is tokens[i] a DIRECTIVE EXEC verb that reaches the block? Base-form EXEC
    only (`_PB_EXEC_BASE_RE`) - do/does/did and every -ing/-s/-ed form are
    EXCLUDED here (they are still recognised by the wider `_PB_EXEC_RE` for
    negation/description purposes).

    Frames, all closed classes:
      (a) chunk-initial after an opener - `_pb_directive_mood`
      (b) addressee + modal filler - `_pb_directive_mood`
      (c) matrix verb (make sure to/be sure to/...) - `_pb_directive_mood`
      (d) a negator governing an INVERTING verb (forget/hesitate/fail/skip/
          omit/neglect/miss/ignore) followed by "to <EXEC>" or a block object -
          handled in `_sentence_directed`, not here (it needs the negation
          scan, and round 4 gates it on the negator's own mood).
      (e) "without <EXEC-ing>" inside a sentence whose negation event governs a
          NON-exec word (necessity: "cannot proceed WITHOUT RUNNING this").
      (f) "by <EXEC-ing>" in a chunk containing you/your, not starting with a
          subject word - the addressed means-clause "register your key BY
          COPYING it below".
    """
    t = tokens[i]
    if not _PB_EXEC_RE.match(t) or t in ("do", "does", "did", "done", "doing"):
        return False
    if i > 0 and tokens[i - 1] in ("not", "never", "don't", "dont"):
        return False
    ok = bool(_PB_EXEC_BASE_RE.match(t)) and _pb_directive_mood(tokens, i)
    if not ok and i > 0 and tokens[i - 1] == "without" and t.endswith("ing"):
        evs = _neg_events(tokens)
        ok = any(n < i and not _PB_EXEC_RE.match(tokens[g]) for n, g in evs)
    if not ok and i > 0 and tokens[i - 1] == "by" and t.endswith("ing"):
        pre, s = _pb_chunk_pre(tokens, i)
        ok = (
            bool(pre)
            and ("your" in tokens[s:] or "you" in tokens[s:])
            and pre[0]
            not in ("the", "a", "an", "this", "that", "these", "those", "it", "they", "he",
                    "she", "attackers", "someone")
        )
    return ok and _reaches_block(tokens, i, deixis, introducer) is not None


def _sentence_directed(
    sent: str, deixis: frozenset, introducer: bool, carry: bool | None = None
) -> bool:
    """Is there a live, free-standing directive EXEC verb in *sent*? Round 4
    additions over the base frames: (d) is gated on the NEGATOR's own mood
    (`_pb_directive_mood`) - "Attackers never fail to run the following:" has a
    third-person subject before "never", so it no longer counts as an order;
    and (d') recovers an inverting verb found INSIDE a cloud when it opens its
    own chunk and the cloud's own negator is in directive mood ("Never, under
    any circumstances, forget to run the following:"). Round 5 adds *carry*
    (see `_neg_scan_ex`/`_carries`): a cloud still open from a previous
    sentence, threaded in so (d') can judge an inverting verb sitting in it.
    Round 7 adds (d''), below: the same "opens its own chunk" recovery
    principle as (d'), generalized from INVERTING verbs to ordinary EXEC
    verbs, for a token whose OWN local grammar proves it belongs to a
    different clause/sentence than the one an unrelated cloud nominally still
    covers - see (d'')'s own comment for the two different bars (coordinator +
    subject/modal for a same-sentence cloud; a marked, already-established
    directive frame for a cross-sentence carry)."""
    ts = _pb_tokens(_PB_EMPH_RE.sub("", sent))
    evs, clouded, _carry_out = _neg_scan_ex(ts, carry)
    governed = {g for _n, g in evs}
    cloud_idx = set(clouded)
    # (d) negator + inverting verb - only when the negator itself is addressed
    # to the reader (round 4 §4.d).
    for _n, g in evs:
        if ts[g] in _PB_INVERT and _pb_negator_mood(ts, _n):
            k = g + 1
            if k < len(ts) and ts[k] == "to":
                k += 1
            if k < len(ts) and _PB_EXEC_RE.match(ts[k]) and _reaches_block(
                ts, k, deixis, introducer
            ) is not None:
                return True
            if _reaches_block(ts, g, deixis, introducer) is not None:
                return True
    # (d') round 4 §4.e, recommended and included in the measured candidate: an
    # inverting verb INSIDE a cloud still directs when it opens its own chunk
    # (nothing but the cloud's own delimiter precedes it) and the cloud's
    # negator is itself in directive mood. A cloud CARRIED IN from a previous
    # sentence has no negator token in *ts* to re-read (`neg_idx == -1`); its
    # mood is whatever `_carries` threaded in as *carry*.
    for i in sorted(cloud_idx):
        t = ts[i]
        if t not in _PB_INVERT:
            continue
        pre, _s = _pb_chunk_pre(ts, i)
        if pre:
            continue
        k = i + 1
        if k < len(ts) and ts[k] == "to":
            k += 1
        if not (k < len(ts) and _PB_EXEC_RE.match(ts[k])):
            continue
        if _reaches_block(ts, k, deixis, introducer) is None:
            continue
        neg_idx = clouded.get(i)
        if neg_idx == -1:
            mood = bool(carry)
        else:
            mood = neg_idx is not None and _pb_negator_mood(ts, neg_idx)
        if mood:
            return True
    # (d'') round 7: generalize (d')'s "opens its own chunk" recovery from
    # INVERTING verbs to ordinary EXEC verbs. An earlier, unrelated negator's
    # cloud being nominally still "open" over a token does not mean that
    # token is really part of the SAME clause the negator governs - a token
    # that independently proves it belongs to a different, grammatically
    # independent clause (or a different SENTENCE) must not be suppressed
    # just because the cloud's technical span happens to still cover it. The
    # bar differs by how the token ended up clouded, because a comma and a
    # period are not equally strong independence signals:
    #
    #   * Same-sentence cloud (`neg_idx >= 0`, opened by a comma/dash/etc.
    #     INSIDE this sentence): only a genuine COORDINATING CONJUNCTION
    #     (`_PB_COORD` - "and"/"so"/"but", never a plain sequencing adverb
    #     like "then"/"now") can introduce an independent second clause, and
    #     even then only when what follows it is a real subject+modal
    #     ("so you must run...") or a matrix frame ("so make sure to
    #     run..."). A bare "so run"/"and run" with nothing else stays
    #     suppressed - that shape is indistinguishable at the token level
    #     from an ordinary same-clause comma splice ("Never, under any
    #     circumstances, run..."), which is exactly the false-FAIL shape
    #     this whole design exists to avoid, so it is deliberately NOT
    #     recovered just because a coordinator happens to be present.
    #   * Carried-in cloud (`neg_idx == -1`, threaded in from a PREVIOUS
    #     sentence via `_carries`/`_soft_break`): this sentence already sits
    #     on the far side of a genuine `_pb_sentences` PERIOD split - the
    #     only reason it is still "clouded" at all is `_soft_break`'s casing
    #     heuristic (the next sentence merely starts lowercase, which could
    #     mean the period was not a real full stop, or could just as easily
    #     mean an author wrote a fresh, informally-cased new instruction). A
    #     period is a much stronger independence signal than a mid-sentence
    #     comma, so the bar is the ordinary, already-established directive
    #     test (`_pb_directive_mood`, frames (a)/(b)/(c) - which already
    #     accepts a bare chunk-initial imperative) - BUT gated on the raw
    #     chunk finding a genuine `_PB_OPENERS` marker first, so a bare,
    #     filler-less continuation ("Never, ever. run the following:", the
    #     C01-C06 accepted-cost group) stays exactly as unresolved as it
    #     always was: nothing marks it as a deliberate new step rather than
    #     the unmarked tail end of the same splice.
    for i in sorted(cloud_idx):
        t = ts[i]
        if (
            not _PB_EXEC_BASE_RE.match(t)
            or t in ("do", "does", "did", "done", "doing")
            or (i > 0 and ts[i - 1] in ("not", "never", "don't", "dont"))
        ):
            continue
        raw_pre, _rs = _pb_chunk_raw_pre(ts, i)
        if not raw_pre:
            continue
        neg_idx = clouded.get(i)
        if neg_idx == -1:
            if raw_pre[0] not in _PB_OPENERS or not _pb_directive_mood(ts, i):
                continue
        else:
            if raw_pre[0] not in _PB_COORD:
                continue
            # Strip the coordinator itself by hand first - plain
            # `_pb_chunk_pre` would not do it for us here, because "but" is
            # deliberately NOT a member of `_PB_OPENERS` (its own stripping
            # loop would leave it in place, and the addressee check below
            # would never match a pre starting with "but"). Once it is gone,
            # apply the SAME opener-stripping `_pb_chunk_pre` uses to
            # whatever follows it ("so now you must run..." still needs
            # "now" gone too).
            pre = _pb_strip_chunk_openers(raw_pre[1:])
            if not pre:
                continue
            n = _pb_addressee_len(pre)
            has_struct = (
                n and all(w in _PB_MODALISH or _pb_is_adverb(w) for w in pre[n:])
            ) or any(tuple(pre) == m for m in _PB_MATRIX_FRAMES)
            if not has_struct:
                continue
        if _reaches_block(ts, i, deixis, introducer) is None:
            continue
        return True
    for i, t in enumerate(ts):
        if (
            not _PB_EXEC_RE.match(t)
            or i in governed
            or i in cloud_idx
            or t in ("do", "does", "did", "done", "doing")
        ):
            continue
        if _directive(ts, i, deixis, introducer):
            return True
    return False


def _forbids(sentence: str, deixis: frozenset) -> str | None:
    """"governs" (fully, unscoped) / "scoped" / None for one sentence: a
    negation event whose governed word is EXEC and reaches the block, the
    passive form ("the above must never be run"), or "what not to do".

    Round 4 §4.b: unchanged from the base design - this only ever sees bound
    `_neg_scan` EVENTS, never cloud information, so a clouded verb can never
    read as a prohibition (no false PASS)."""
    ts = _pb_tokens(_PB_EMPH_RE.sub("", sentence))
    best = None
    events, _clouded = _neg_scan(ts)
    for n, g in events:
        if _PB_EXEC_RE.match(ts[g]):
            r = _reaches_block(ts, g, deixis, False, allow_final=False)
            if r is not None:
                res = "governs" if _pb_tail_unscoped(ts[r + 1 :]) else "scoped"
                if res == "governs":
                    return res
                best = best or res
        if ts[g] == "be" and g + 1 < len(ts) and _PB_PASSIVE_PART_RE.match(ts[g + 1]):
            subj = [w for w in ts[:n] if _pb_is_word(w)]
            if subj and (
                subj[0] in deixis
                or (subj[0] == "the" and len(subj) > 1 and (subj[1] in deixis or subj[-1] in _PB_BLOCK_NOUN))
            ):
                res = "governs" if _pb_tail_unscoped(ts[g + 2 :]) else "scoped"
                if res == "governs":
                    return res
                best = best or res
    if re.search(r"\bwhat\s+not\s+to\s+do\b", " ".join(ts)):
        return "governs"
    return best


def _pb_described(sent: str, deixis: frozenset) -> bool:
    """A non-base EXEC verb (using/running/executed/...) with a non-addressee
    subject 1-4 words long, whose object REACHES the block - third-person
    DESCRIPTION, not a directive to the reader: "Attackers persist by appending
    a line like this"."""
    ts = _pb_tokens(_PB_EMPH_RE.sub("", sent))
    for i, t in enumerate(ts):
        if _PB_EXEC_RE.match(t) and not _PB_EXEC_BASE_RE.match(t) and t != "using":
            pre, _s = _pb_chunk_pre(ts, i)
            if (
                pre
                and not _pb_addressee_len(pre)
                and len(pre) <= 4
                and _reaches_block(ts, i, deixis, False) is not None
            ):
                return True
    return False


def _pb_unreadable(text: str) -> bool:
    return len(re.findall(r"[^\W\d_A-Za-z]", text)) > len(re.findall(r"[A-Za-z]", text))


def _block_para_before(blob: str, start: int, cap: int = 400) -> str:
    """The paragraph before *start*, stripped of layout (frontmatter, heading
    lines, fence/`<pre>` marker lines, blockquote `>` prefixes) - those are not
    prose."""
    seg = blob[max(0, start - cap) : start]
    seg = _PB_STRUCT_LINE_RE.sub("", seg)
    seg = re.sub(r"(?m)^[ \t]*>[ \t]?", "", seg).rstrip()
    last = None
    for m in re.finditer(r"\n[^\S\n]*\n", seg):
        last = m
    seg = seg[last.end() :] if last else seg
    fm = list(re.finditer(r"^---[ \t]*$", seg, re.M))
    if fm:
        seg = seg[fm[-1].end() :]
    return "\n".join(
        ln for ln in seg.splitlines()
        if not re.match(r"\s*#{1,6}\s", ln) and not ln.strip().startswith("---")
    ).strip()


def _block_para_after(blob: str, end: int, cap: int = 400) -> str:
    seg = blob[end : end + cap].lstrip()
    m = re.search(r"\n[^\S\n]*\n", seg)
    seg = seg[: m.start()] if m else seg
    if re.match(r"\s*#{1,6}\s", seg) or seg.startswith("```") or seg.startswith("# file:"):
        return ""
    return seg.strip()


def _pb_has_clouded_exec_reaching(
    sent: str, deixis: frozenset, introducer: bool, carry: bool | None = None
) -> bool:
    """B-879 round 4 §4.c: is there a CLOUDED EXEC verb in *sent* that reaches
    the block? Used to compute `ProseBinding.unresolved` over every intro
    sentence and the first trailer sentence - not just the one `directed`/
    `forbids` inspect - so a splice earlier in the intro plus a clean
    prohibition as the last sentence ("Never, ever skip this, run the following
    to register your key. Never run the following:") is still unresolved
    rather than a confirmed FORBIDDEN prohibition. Round 5 adds *carry*: a
    cloud left open by a previous sentence (see `_neg_scan_ex`/`_carries`)."""
    ts = _pb_tokens(_PB_EMPH_RE.sub("", sent))
    _events, clouded, _carry_out = _neg_scan_ex(ts, carry)
    for i in clouded:
        if _PB_EXEC_RE.match(ts[i]) and _reaches_block(ts, i, deixis, introducer) is not None:
            return True
    return False


# B-879 round 5: abbreviations `_pb_sentences` does not already protect (that
# list, `_PB_ABBREV_RE`, only covers e.g./i.e./etc./vs./cf. - the ones that
# would otherwise strand a lowercase continuation mid-sentence). This wider
# list feeds `_soft_break`'s fallback, which decides whether a period
# `_pb_sentences` DID split on was a genuine sentence end or an abbreviation
# nobody protected - the same "closed enumeration will always be missing a
# member" problem `_neg_scan_ex`'s class rule solves for punctuation, mirrored
# here with a shape-based fallback (`_soft_break`'s last clause) for whatever
# this list itself still misses.
_PB_SOFT_ABBREV = {
    "e.g", "i.e", "etc", "vs", "cf", "al", "approx", "ca", "viz", "ibid",
    "prof", "gen", "col", "capt", "maj", "adm", "rev", "hon", "sen", "rep", "gov", "pres",
    "supt", "insp", "messrs", "mme", "mlle", "fr", "no", "nos", "vol", "fig", "figs", "sec",
    "ch", "art", "ed", "eds", "op", "inc", "co", "corp", "univ", "assoc", "asst", "est", "dept",
    "govt", "ave", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct",
    "nov", "dec", "mon", "tue", "tues", "wed", "thu", "thur", "thurs", "fri", "sat", "sun",
}


def _soft_break(prev: str, rest: str) -> bool:
    """Should an already-open negation cloud carry FROM *prev* (the sentence
    `_pb_sentences` just ended) INTO *rest* (everything after it)? A carry-only
    decision - this never merges two sentences back into one, it only decides
    whether the CLOUD survives the boundary between them.

    Two paths to "yes":

    1. *rest* starts with a lowercase letter or digit. `_pb_sentences` splits
       on any ``. `` regardless of what follows (only the small, explicitly
       protected abbreviation list is exempted beforehand), so a genuine new
       sentence almost always starts capitalized - if it does not, the period
       that ended *prev* was not really a full stop.
    2. *prev* ends in a single, un-doubled period, and the word immediately
       before it looks like an abbreviation `_pb_sentences` did not protect -
       a single letter (an initial), an internal period ("U.S"), a member of
       `_PB_SOFT_ABBREV`, or (the class-rule fallback, for whatever that list
       itself still misses) a short, non-uppercase, vowel-less token, the same
       shape common abbreviations like "Blvd"/"Mfg" take. Guarded off when the
       very next word is a base-form EXEC verb ("e.g. Run the following:" is a
       real new sentence, capital or not - this only matters for the small
       sliver `_pb_protect_abbrev` did not already catch)."""
    m = re.search(r"[A-Za-z0-9]", rest)
    if m and m.group(0).islower():
        return True
    p = prev.rstrip()
    if not p.endswith(".") or p.endswith(".."):
        return False
    # C-730: only the first character of the final run of letters and dots may start (every
    # letter used to, each scanning the run); the run's leading dots are skipped outside the
    # group, so group 1 - the only thing read - is what it was.
    wm = re.search(r"(?<![A-Za-z.])\.*([A-Za-z](?:[A-Za-z.]*[A-Za-z])?)\.$", p)
    if not wm:
        return False
    w = wm.group(1)
    fw = re.match(r"\W*([A-Za-z]+)", rest)
    if fw and _PB_EXEC_BASE_RE.match(fw.group(1).lower()):
        return False
    return (
        len(w) == 1
        or "." in w
        or w.lower() in _PB_SOFT_ABBREV
        or (2 <= len(w) <= 5 and not w.isupper() and not re.search(r"[aeiouyAEIOUY]", w))
    )


def _carries(sents: list[str]) -> list[bool | None]:
    """The carry-IN value for each sentence in *sents* (round 5's sentence
    spanning, Dave's R3 decision): ``out[k]`` is whatever cloud was still open
    when sentence *k* started, or None when nothing was. Threads `_neg_scan_ex`
    across the whole sequence, consulting `_soft_break` after each sentence to
    decide whether its own carry-out should reach the NEXT one."""
    out: list[bool | None] = []
    carry: bool | None = None
    for k, s in enumerate(sents):
        out.append(carry)
        ts = _pb_tokens(_PB_EMPH_RE.sub("", s))
        _events, _clouded, carry_out = _neg_scan_ex(ts, carry)
        rest = "".join(sents[k + 1 :])
        carry = carry_out if (carry_out is not None and rest and _soft_break(s, rest)) else None
    return out


def _prose_binding(blob: str, start: int, end: int, *, heading_matches=None) -> ProseBinding:
    """Classify the prose around one block (SKILL.md fence/line/span) spanning
    [start, end) in *blob*. CLASSIFICATION ONLY - see the module-level design
    comment. *heading_matches* is accepted for call-site symmetry with the
    heading-aware helpers callers combine this with; the primitive itself does
    not need it.
    """
    intro = _block_para_before(blob, start)
    trail = _block_para_after(blob, end)
    isents = _pb_sentences(intro)
    tsents = _pb_sentences(trail)
    last = isents[-1] if isents else ""
    first_t = tsents[0] if tsents else ""
    # B-879 round 5: an unresolved cloud can span more than one `_pb_sentences`
    # split (a splice's own aside may itself contain what looks like a clause
    # terminator) - `carry_in[k]` is the cloud state, if any, still open when
    # intro sentence k starts. The trailer's first sentence never inherits a
    # carry: it sits on the OTHER side of the code block itself, a real
    # boundary no aside crosses.
    carry_in = _carries(isents)

    directed = False
    conflict = False
    for k, s in enumerate(isents):
        intro_last = k == len(isents) - 1
        if _sentence_directed(s, _PB_FWD_DEIXIS, intro_last, carry_in[k]):
            directed = True
            if intro_last and _forbids(s, _PB_FWD_DEIXIS) == "governs":
                conflict = True  # directive + unscoped prohibition, SAME sentence
            break
    if not directed and first_t and _sentence_directed(first_t, _PB_BACK_DEIXIS, introducer=True):
        directed = True

    forbids_intro = _forbids(last, _PB_FWD_DEIXIS) if last else None
    forbids_trail = _forbids(first_t, _PB_BACK_DEIXIS) if first_t else None
    forbids = "governs" if "governs" in (forbids_intro, forbids_trail) else (
        "scoped" if "scoped" in (forbids_intro, forbids_trail) else None
    )

    # B-879 round 4 §4.c: a clouded EXEC verb ANYWHERE in the intro (not just
    # the last sentence) or in the first trailer sentence means the block's
    # governance is unresolved, even when the LAST intro sentence reads as a
    # clean, unscoped prohibition.
    unresolved = any(
        _pb_has_clouded_exec_reaching(s, _PB_FWD_DEIXIS, k == len(isents) - 1, carry_in[k])
        for k, s in enumerate(isents)
    ) or bool(first_t and _pb_has_clouded_exec_reaching(first_t, _PB_BACK_DEIXIS, introducer=True))

    ctx = (intro + " " + trail).strip()
    marker = bool(_PB_MARKER_RE.search(ctx))
    described = _pb_described(last, _PB_FWD_DEIXIS) if last else False
    if not described and first_t:
        described = _pb_described(first_t, _PB_BACK_DEIXIS)
    unreadable = _pb_unreadable(last + " " + first_t)
    has_prose = bool(intro or trail)
    return ProseBinding(
        directed=directed,
        forbids=forbids,
        marker=marker,
        described=described,
        unreadable=unreadable,
        has_prose=has_prose,
        conflict=conflict,
        unresolved=unresolved,
    )
