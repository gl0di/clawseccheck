"""Risk engine: combinational chain detection (the Lethal Trifecta, generalised).

Detects dangerous CAPABILITY CHAINS - not isolated property checks. A chain
fires only on POSITIVE evidence for every link; UNKNOWN inputs yield no chain
(zero false-positives by design).

Chains are ADVISORY: they are derived from the audit, never part of it. No chain
carries a CheckMeta, and none can move the A-F grade - cli.py computes the score
before calling ``risk_paths``, and scoring.py does not import this module.

Almost every rule is a pure function of config + findings. Two exceptions read `ctx`
directly rather than just `findings`: RISK-21 (F-135), which additionally reads the
trajectory sidecars under ``ctx.home`` - metadata only (tool verb names and
session-key ORIGIN KINDS; never call arguments, never the peer id) - so that "a
channel is open to non-owner senders" and "a high-blast verb provably ran from such a
session" can finally be related; and RISK-23's B97 signal predicate
(``_b97_anchor_signal``, B-433), which re-reads ``ctx.installed_skill_js``
for a narrow shell-exec pattern B97's own regexes don't cover - see its docstring.

English-only. Read-only. Pure stdlib.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from . import sandboxnet as _sandboxnet
from . import attest as _attest
from . import mcpsurface as _mcpsurface
from . import trajectory as _trajectory
from .catalog import CRITICAL, FAIL, FAIL_WEIGHT_STATUSES, HIGH, MEDIUM, WARN, Finding
from .checks import (
    _key_advice,
    _scheduled_actor_source,
    _has_enabled_agent_turn_job,
    _doctor_refuses_retired_formats,
    _legacy_ssrf_alias_fact,
    _legacy_ssrf_alias_order,
    _legacy_ssrf_alias_startup_blocked,
    _LEGACY_SSRF_ALIAS_1010_INERT,
    _LEGACY_SSRF_ALIAS_970_FACT,
    _b62_actual_families,
    _b62_extract_declaration,
    _credential_is_plaintext,
    _empty_fallback_template,
    _env_default_operator,
    _credential_store_state,
    _dm_policy_values,
    _enabled_tools,
    _EVENT_HOOK_PATH_RE,
    _external_input_channels,
    _gateway_remote_exposure_reason,
    _has_approval_gate,
    _hint,
    _HOOK_MINIFIED_LINE,
    _hooks_session_key_exposures,
    INPUT_TOOL_HINTS,
    _mcp_servers,
    _open_wildcard_group_channels,
    OUTBOUND_TOOL_HINTS,
    _reassembly,
    _resolve_sandbox_scope,
    _live_channel_nodes,
    _sandbox_browser_enabled,
    _sandbox_has_writable_bind,
    SENSITIVE_TOOL_HINTS,
)
from .checks._shared import (  # C-681
    _BIND_TEMPLATE_RE,
    _cfg_with_bind,
    _effective_gateway_bind,
    _is_bind_template,
    _js_trim,
    _workshop_proposals_state,  # C-744
    parse_bind_host,
)
from .collector import Context, agent_roster, dig
from .scanbudget import limits_for
# B-483: `_asciify` was a SECOND, narrower copy of report.py's table (no ·, ×,
# <=, >=, ~, *) - the drift a duplicated table always produces. Both surfaces now
# fold through the one table in the textnorm leaf.
from .textnorm import asciify as _asciify

# ------------------------------------------------------------------------------
# Data model
# ------------------------------------------------------------------------------

@dataclass
class RiskPath:
    id: str
    severity: str   # CRITICAL | HIGH | MEDIUM
    title: str
    chain: list[str]  # ordered steps, rendered as A -> B -> C
    why: str          # plain-language explanation
    fix: str          # remediation guidance
    # B-154: mirrors Finding.suppressed - set when this RISK-id is listed in
    # .clawseccheckignore. Kept in the returned list (same pattern as findings)
    # so --show-suppressed can surface it; report/json renderers must filter it out.
    suppressed: bool = False


# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

_SEV_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2}


def _finding_status(findings: list[Finding], check_id: str) -> str | None:
    """Return the status string for a finding by id, or None if absent.

    When the same id appears more than once (e.g. a real check result followed
    by a test-injected override), the LAST entry wins so callers can override
    a check result by appending a synthetic Finding at the end of the list.
    """
    result = None
    for f in findings:
        if f.id == check_id:
            result = f.status
    return result


def _finding_by_id(findings: list[Finding], check_id: str) -> Finding | None:
    """Return the Finding by id, or None if absent (last entry wins, same override
    semantics as `_finding_status` - see its docstring)."""
    result = None
    for f in findings:
        if f.id == check_id:
            result = f
    return result


def _has_exec_or_write_tools(tools: list[str]) -> bool:
    """True when exec, shell, fs_write/fs_delete/fs_move or elevated tools are present.

    B-395 (C-135 round 1 caught a false-positive regression in the first attempt at
    this fix): "write"/"edit" are checked by EXACT membership, not folded into the
    `_hint()` substring tuple alongside "fs_write". `_hint()` matches its needles as
    unanchored substrings against the whole joined blob of granted tool names
    (checks/_shared.py's `_hint`/`h in blob`) -- safe for "fs_write"/"write_file"
    (multi-word, not realistic accidental substrings) but NOT for bare "write"/"edit":
    both are common English word fragments ("edit" subset-of "credit_score", "write" subset-of
    "underwriter"/"copywriter"), so folding them into the substring tuple produced a
    CRITICAL RISK-01 false alarm ("untrusted sender can reach host execution") on a
    config granting nothing more than a finance-lookup tool. "write"/"edit" are the
    REAL OpenClaw write-tool ids (B55/_capability.py's check_fs_write_exposure had the
    identical naming gap, grounded there against the installed dist) and are matched
    the same way B55 matches them: exact list membership, not substring. "fs_write" is
    kept in the substring tuple because this project's own existing configs/tests
    already use it as a token, not because it is fake -- B-735 correction: it (and
    fs_delete/fs_move, added there and here together) ARE real OpenClaw tool ids,
    grounded against the installed dist's own DEFAULT_GATEWAY_HTTP_TOOL_DENY /
    ACP_UNSUPPORTED_INHERITED_TOOL_DENY lists (see checks/_shared.py's
    _B55_FS_WRITE_TOOLS comment for the citation) -- they are simply not ones
    `_b68_fs_tools_granted`'s canonical `_B68_FS_TOOLS` resolution enumerates.
    "fs_delete"/"fs_move" are NOT safe in the substring tuple, unlike "fs_write" --
    C-135 found real collisions ("refs_delete"/"refs_move", a plausible git-refs tool
    name; "prefs_delete"/"prefs_move", a plausible preferences tool name -- both end in
    "fs" immediately before "_delete"/"_move"). Matched by EXACT membership instead,
    the same treatment "write"/"edit" already get here for the identical reason.

    B-735: without this, B55 (check_fs_write_exposure) now correctly FAILs a config
    granting only fs_delete/fs_move reached by an open/untrusted channel, while
    RISK-01/RISK-03/RISK-10/RISK-24 (every rule gated on this predicate) stayed silent
    for the identical config -- the same class of gap B-395 closed for fs_write itself,
    recurring for the two tools this project's vocabulary had never named at all.

    `tools` here (risk._enabled_tools) is the raw tools.allow/gateway.tools.allow
    token list, not resolved against group:fs/a wildcard "*"/tools.profile the way
    check_fs_write_exposure's `_b68_fs_tools_granted` call now is -- a config granting
    the write family only via one of those shapes still won't match here. Filed as a
    follow-up rather than fixed here: closing it means teaching _enabled_tools itself
    to expand those shapes, which is shared by every RISK-* rule, not just the
    fs-write ones, and deserves its own adversarial review at that scope.
    """
    return (
        _hint(tools, ("exec", "shell", "fs_write", "deploy"))
        or "elevated" in tools
        or "write" in tools
        or "edit" in tools
        or "fs_delete" in tools
        or "fs_move" in tools
    )


def _has_outbound(tools: list[str], cfg: dict) -> bool:
    channels = cfg.get("channels")
    return (
        _hint(tools, OUTBOUND_TOOL_HINTS)
        or bool(dig(cfg, "tools.elevated.allowFrom"))
        or bool(isinstance(channels, dict) and channels)  # channels are bidirectional
    )


def _has_sensitive_data(tools: list[str], ctx: Context) -> bool:
    # B-730: this term read `(ctx.home / "credentials").is_dir()` -- the exact predicate
    # B-666 disproved and replaced in A1's leg, left standing here because the fix
    # landed in checks/_shared.py and never reached this module (git log: risk.py has
    # commits on 08-25/27/31 and 09-01/02, none on 2026-08-28).
    #
    # The store exists on any home that ever paired a channel, so on the real fleet home
    # -- where the directory is EMPTY, 0 files -- it raised this leg by itself and RISK-02
    # asserted "All three legs of the Lethal Trifecta are active simultaneously" in the
    # SAME --json document that reported `"trifecta": "2/3"` and A1 PASS. Measured
    # disjunct-by-disjunct on that home: the hint term and the gateway term were both
    # False, so this one term was the whole of a false-positive HIGH on the flagship
    # chain. A directory name is not evidence; its contents are.
    #
    # `incomplete` is deliberately NOT folded in, and that is a real choice rather than
    # an oversight. A1 has three states and routes an unreadable store to a WARN hedge
    # ("nothing found in it means 'not found', not 'not there'"); a RISK chain has two,
    # and its why-text ASSERTS the leg is active. Reading the hedge here would make the
    # chain assert a leg nobody could confirm. The check hedges, the chain asserts, and
    # the uncertainty still reaches the user -- through A1's WARN, not through a HIGH
    # chain built on a store the audit could not read.
    #
    # SETTLED (B-876, 2026-09-20): A1 used to exclude `gateway.auth.password`
    # from its leg on the stated grounds that it is "the gateway's own auth secret, not
    # agent-readable data" and that B1 flags it -- true, but this module and report.py's
    # capability graph both counted it anyway, so a home with only that key set reproduced
    # the same A1-vs-RISK-02 disagreement through a different term. Dave's decision was to
    # widen A1 to match this term (see `checks/_shared.py::_trifecta_leg_sources`) rather
    # than narrow it away here -- narrowing is the false-negative direction. This term is
    # unchanged; the three models agree again.
    home = getattr(ctx, "home", None)
    return (
        _hint(tools, SENSITIVE_TOOL_HINTS)
        or bool(_credential_store_state(home)["secret_files"])
        or bool(dig(ctx.config, "gateway.auth.password"))
    )


def _open_channel_entries(cfg: dict) -> list[tuple[str, str, bool, str]]:
    """Same predicate/order as ``_open_channel_labels``, but keeps the RAW channel key,
    whether it matched via the wildcard-group shape, and a WHY-fragment naming the
    actual field+value the config declares -- alongside its rendered label.

    B-567 round 2: a caller that needs to know WHICH predicate fired for a specific
    channel must not recover the channel name by parsing it back out of the rendered
    label (``label.split(" (", 1)[0]``) - ``channelId`` is a plain ``ZodString`` in the
    installed dist with no charset/format constraint found
    (dist/bundled-channel-config-schema-BYKT0d_t.d.ts:987), and plugin-registered
    channels are a real, schema-supported shape (dist/channel-entry-contract-
    TASNXkep.js), so a third-party channel id containing ``" ("`` cannot be ruled out
    from the schema alone. A collision there would silently fall through to the wrong
    branch and restore the exact bug this fixed. Carrying the name as a separate field
    makes that class of bug structurally unreachable rather than merely unlikely.

    B-567 round 3 (LOW residual): the policy branch's why-fragment used to be a single
    hard-coded "dmPolicy or groupPolicy is 'open'" regardless of which field actually
    matched -- reachable through Feishu's ``groupPolicy: "allowall"`` alias
    (B-283/C-135, channel-PR3XHV0V.js:89-93), which is a real, schema-legal value that
    is not literally ``'open'``. The why-fragment is now built from the SAME
    field-by-field test that decides membership, so it names ``allowall`` when that is
    what fired, rather than a value the config does not contain.
    """
    entries: list[tuple[str, str, bool, str]] = []
    channels = cfg.get("channels")
    if not isinstance(channels, dict):
        return entries
    open_wildcard = _open_wildcard_group_channels(cfg)
    for name, c in channels.items():
        if not isinstance(c, dict):
            continue
        if name in open_wildcard:
            mention = any(
                isinstance(node.get("groups"), dict)
                and isinstance(node["groups"].get("*"), dict)
                and node["groups"]["*"].get("requireMention") is True
                for node in _live_channel_nodes(name, c, cfg)
            )
            suffix = ", any group, mention-gated" if mention else ", any group"
            reason = (
                "has a wildcard groups {'*': ...} entry with no allowFrom "
                "restriction, so any member of that group can trigger it"
            )
            entries.append((name, f"{name} (open group{suffix})", True, reason))
            continue
        # B-378: a schema-drifted "accounts" (a list/string instead of a dict) must
        # degrade to "no accounts", never raise - this is called directly from
        # risk_paths() in cli.py's _main, OUTSIDE checks.run_all's per-check crash
        # isolation, so an unguarded .values() here aborted the whole --full run.
        accounts = c.get("accounts")
        nodes = [c] + (list(accounts.values()) if isinstance(accounts, dict) else [])
        for node in nodes:
            if not isinstance(node, dict):
                continue
            parts = []
            reason_bits = []
            # B-1053: nested-aware (matrix declares only `dm.policy`, B-619) - the same
            # resolver B2's _open_channels now reads, through the checks aggregator.
            if "open" in _dm_policy_values(name, node):
                parts.append("open DM")
                reason_bits.append("dmPolicy is 'open'")
            # B-283 (a), GROUNDING CORRECTION (C-135 review): Feishu's GroupPolicySchema
            # maps the "allowall" alias onto "open" (channel-PR3XHV0V.js:89-93) - canonical
            # helper is _norm_group_policy in checks/_shared.py; inlined here to keep
            # risk.py free of a non-aggregator import (see CLAUDE.md §3.1-a). Feishu-scoped
            # ONLY: every other channel schema checked in the dist (LINE
            # reply-payload-transform-Ce9ZfUxA.js:19-23; the "core" schema shared by
            # Telegram/Discord/Slack/Signal/Matrix/Nextcloud-Talk/Zalo,
            # zod-schema.core-DviqqtPj.js:424-428) rejects "allowall" outright, so it
            # cannot appear on those channels in a config that actually loaded - treating
            # it as "open" there would label a schema-impossible value as an open group.
            # The if/elif (not a shared `or`) keeps the two RAW values distinguishable
            # for reason_bits below, while `parts`/the rendered label stay identical
            # either way (B-567 round 3 must not change the label, only the why-text).
            if node.get("groupPolicy") == "open":
                parts.append("open group")
                reason_bits.append("groupPolicy is 'open'")
            elif name == "feishu" and node.get("groupPolicy") == "allowall":
                parts.append("open group")
                reason_bits.append("groupPolicy is 'allowall' (Feishu's alias for 'open')")
            if parts:
                reason = "accepts messages from anyone (" + " and ".join(reason_bits) + ")"
                entries.append((name, f"{name} ({', '.join(parts)})", False, reason))
                break
    return entries


def _open_channel_labels(cfg: dict) -> list[str]:
    """Human-readable labels for open dm/group channels, e.g. 'telegram (open group)'.

    B-297: also labels the ``channels.<p>.groups {"*": ...}`` shape. That shape declares
    NO dmPolicy/groupPolicy field, so the policy-value tests below returned [] on the
    commonest real open-group config - and because RISK-01 gates on this helper alone
    (``if not open_ch: return None``), "Untrusted sender can reach host execution" could
    not fire on it at all, statically, no matter what the other legs said. The predicate
    is ``_open_wildcard_group_channels`` in checks/_shared.py, the SAME one B140 uses -
    imported through the checks aggregator per CLAUDE.md §3.1-a, deliberately NOT
    re-implemented here (a second, drifting copy of "wildcard means unrestricted" is the
    defect class this change removes).

    ADVISORY, not scored. Every RiskPath is outside the A-F score by construction:
    cli.py computes ``score = audit(...)`` before ``risk_paths(...)`` is called, and
    scoring.py does not import this module - so a chain that newly fires here cannot
    create a FAIL or move the grade. That is what keeps B140's WARN-never-FAIL contract
    intact (a community bot may intentionally accept any group) while still letting the
    chain be reported.

    A wildcard group's ``requireMention: true`` is surfaced as mitigating context in the
    label, NOT treated as closing the path: it changes what triggers the bot, not who is
    allowed to trigger it.

    Thin wrapper over ``_open_channel_entries`` (B-567 round 2) - kept for the existing
    callers/tests that only need the rendered label, never the raw name.
    """
    return [label for _, label, _, _ in _open_channel_entries(cfg)]


def _channels_with_visibility_all(cfg: dict) -> list[str]:
    """Channel names where effective contextVisibility is 'all' (untrusted input exposed).

    Mirrors B26's effective-visibility logic: per-ACCOUNT value first, then the per-channel
    value, then channels.defaults.contextVisibility, then the OpenClaw default of 'all' -
    the precedence the dist resolver documents and implements
    (context-visibility-BVlvSMUZ.js:8-13). Returns [] when no channels are configured
    (zero-FP on empty/absent channels key).

    B-283 (c): the accounts descent was missing here AND in B26. Because RISK-15 keys off
    B26's status and RISK-18 calls this helper directly, fixing only one site would have
    left one of the two chains blind - they had to move together. The canonical
    implementation is _channels_with_context_visibility_all in checks/_shared.py; this is a
    deliberate mirror (risk.py imports only via the checks aggregator, CLAUDE.md §3.1-a),
    so the two must be kept in step - tests/test_b283_shallow_reads.py pins them equal.
    """
    channels = cfg.get("channels")
    if not isinstance(channels, dict):
        return []
    defaults_node = channels.get("defaults")
    global_default = (
        defaults_node.get("contextVisibility")
        if isinstance(defaults_node, dict)
        else None
    )
    result = []
    for name, c in channels.items():
        if name == "defaults" or not isinstance(c, dict):
            continue
        channel_value = c.get("contextVisibility")
        accounts = c.get("accounts")
        # isinstance guard rather than `or {}` - a non-dict `accounts` is truthy and would
        # raise on .values(); mirrors _channels_with_context_visibility_all in
        # checks/_shared.py.
        for node in [c] + (list(accounts.values()) if isinstance(accounts, dict) else []):
            if not isinstance(node, dict):
                continue
            effective = (
                node.get("contextVisibility") or channel_value or global_default or "all"
            )
            if effective == "all":
                result.append(name)
                break
    return result


def _wildcard_elevated_providers(cfg: dict) -> list[str]:
    """Providers whose tools.elevated.allowFrom grants '*' (every sender).

    Mirrors B3's wildcard detection: allowFrom is a provider-dict
    {provider: ["*"|sender,...]}; a provider counts when its value is "*" or a
    list containing "*". Returns [] for any other shape (zero-FP).
    """
    allow = dig(cfg, "tools.elevated.allowFrom")
    if not isinstance(allow, dict):
        return []
    return [p for p, v in allow.items()
            if v == "*" or (isinstance(v, list) and "*" in v)]


def _host_reaching_bind(cfg: dict) -> str | None:
    """Label for a docker bind that reaches the host filesystem broadly, else None.

    Matches docker.sock (full host control) or a root-level host source
    (/, /home, /root, /etc, /var, /usr). Narrow data binds (e.g. /data:/data) do
    NOT match - keeps the RISK-16 chain zero-FP.
    """
    binds = dig(cfg, "agents.defaults.sandbox.docker.binds")
    if isinstance(binds, str):
        binds = [binds]
    if not isinstance(binds, list):
        return None
    sensitive_roots = ("", "/", "/home", "/root", "/etc", "/var", "/usr")
    for b in binds:
        s = str(b)
        if "docker.sock" in s:
            return "docker.sock bind (full host control)"
        src = s.split(":", 1)[0].rstrip("/")
        if src in sensitive_roots:
            return f"root-level host bind from {src or '/'}"
    return None


def _has_untrusted_ingress(tools: list[str], cfg: dict) -> bool:
    """True when there is at least one vector for untrusted content to reach the agent.

    Uses _external_input_channels (open + allowlist + pairing, with a Feishu channel's
    groupPolicy "allowall" alias normalized to "open" - B-283, Feishu-scoped) rather than
    _open_channels (open only) so that restricted-but-external channels are correctly
    counted as ingress.
    """
    return bool(_external_input_channels(cfg)) or _hint(tools, INPUT_TOOL_HINTS)


def _sandbox_off(cfg: dict) -> bool:
    """True when sandbox is explicitly off OR completely absent alongside exec tools."""
    # Documented limitation, pinned by tests/test_c656_risk03_non_main_documented_limit.py:
    # only "off"/absent count as no sandbox here, so "non-main" - which B4 WARNs on because
    # the agent's own main session stays on the host - does NOT open RISK-03. Aligning the
    # two was tried and dropped: it added a RISK-03 on clean fixtures (home_safe and 17
    # clean_* ones) and on the dev machine, although a per-peer session.dmScope routes
    # channel DMs into sandboxed (non-main) sessions. Making this dmScope-aware would hide
    # real exposure (groupScope "main", per-binding dmScope, sessionToolsVisibility "all").
    mode = dig(cfg, "agents.defaults.sandbox.mode")
    return mode == "off" or mode is None


def _fs_writes_contained(cfg: dict) -> bool:
    """True only when the sandbox VERIFIABLY confines filesystem writes to a
    read-only or absent mount -- B-497.

    Grounded against the installed OpenClaw dist
    (~/.npm-global/lib/node_modules/openclaw, 2026-08-24):
    ``agents.defaults.sandbox.workspaceAccess`` is typed ``"none" | "ro" | "rw"``
    (dist/types-34KlOMUq.d.ts:101,215,237); ``agents.defaults.sandbox.mode`` has
    ``"all" | "non-main" | "off"`` as its sandboxed/unsandboxed split (mirrors
    ``_sandbox_off`` above; dist/plugin-tool-allowlist-warnings-DrV_jgRM.js:89 tests
    sandboxed-ness as exactly ``mode === "all" || mode === "non-main"``).
    OpenClaw's own audit remediation and doctor hint state the containment condition
    identically: dist/audit-UjVvFwCi.js:779 -- "use sandbox mode \"all\" and
    workspaceAccess \"ro\" or \"none\""; dist/doctor-security-Dn5L6Ypi.js:120 --
    "use sandbox mode \"all\" with workspaceAccess \"ro\" or \"none\"". Both legs are
    required:

    * ``mode`` must be exactly ``"all"`` -- ``"non-main"`` only sandboxes non-main
      sessions; the agent's MAIN session still runs on the host
      (dist/launch-BmPwk1y9.js:37: "'non-main' keeps the agent's main session on the
      host"), so a write reaching that session is not contained regardless of
      ``workspaceAccess``.
    * ``workspaceAccess`` must be ``"ro"`` or ``"none"`` -- ``"rw"`` (or a missing key,
      which OpenClaw itself defaults to ``"none"`` per dist/config-Dy4vED5-.js:156 but
      this function does NOT rely on that upstream default; see below) leaves the real
      writable workspace mounted.

    Any other shape -- either key absent, non-string, or any value outside the two
    verified-safe sets above -- returns False (NOT contained). This is deliberate: an
    absent or unparseable containment key must not silently suppress a real RISK-12
    chain (CLAUDE.md's C-135 house rule -- standing down on ambiguity is a false
    negative). Only a config that DECLARES both keys with a verified-safe value earns
    suppression.

    ROUND 2 (C-135 caught a reintroduction of C-058): reading only
    ``agents.defaults.sandbox`` misses a per-agent override that re-exposes the host
    even when the default is safe -- exactly the gap ``checks/_config.py``'s
    ``_peragent_sandbox_evidence`` already documents and fixes for B4/C-058. Grounded
    on ``resolveSandboxConfigForAgent`` (dist/config-Dy4vED5-.js:140-156):

    .. code-block:: js

        mode: agentSandbox?.mode ?? agent?.mode ?? "off",
        workspaceAccess: agentSandbox?.workspaceAccess ?? agent?.workspaceAccess ?? "none",

    Resolution is PER-FIELD, not per-object: a per-agent ``sandbox`` key only
    overrides the fields it explicitly declares; an omitted field falls through to
    the default's value for that SAME field. So ``agents.list[N].sandbox =
    {"workspaceAccess": "rw"}`` with no ``mode`` key still inherits ``mode: "all"``
    from a safe default and is uncontained purely on the access leg -- this function
    resolves each per-agent field independently to mirror that, never wholesale.
    Since the top-level default check above already requires the default to be safe
    before this loop runs, the ``?? "off"``/``?? "none"`` literal fallbacks in the JS
    (only reached when BOTH per-agent and default are absent) can never trigger here.

    ROUND 3 (C-135 caught a THIRD layer, one field deeper than round 2): mode +
    workspaceAccess alone are not sufficient -- ``docker.binds`` and ``backend`` also
    determine whether writes are actually confined, and both are read the same way
    ``checks/_config.py``'s ``_peragent_sandbox_evidence`` (the C-058 fix this
    function already claims as its model) reads them, rather than a third,
    independently-drifting copy:

    * ``docker.binds`` -- custom binds are appended to the container invocation
      VERBATIM with no read-only flag (dist/docker-Hq4HIYYD.js:977:
      ``if (params.includeBinds !== false ...) for (const bind of params.cfg.binds)
      args.push("-v", bind);``); only the MANAGED workspace mount honours
      ``workspaceAccess`` (dist/docker-Hq4HIYYD.js:612,617). Defaults-level and
      per-agent binds are CONCATENATED onto the same running agent, not one
      replacing the other (dist/config-Dy4vED5-.js:57: ``binds = [...globalDocker
      ?.binds ?? [], ...agentDocker?.binds ?? []]``) -- so a bind declared at
      EITHER level defeats containment, checked independently at each level (never
      only the per-agent one, and never only the defaults one).
    * ``backend`` -- ``SandboxBackendId`` is an unbounded string and
      ``registerSandboxBackend`` is exported so plugins can add backends
      (dist/sandbox-BMYGaWSS.d.ts:66; dist/types-34KlOMUq.d.ts:71); two ship today,
      ``"docker"`` and ``"ssh"`` (dist/browser-bridges-DdlAaIG3.js:2176,2181).
      Resolution mirrors mode/workspaceAccess but with JS ``||``, not ``??``
      (dist/config-Dy4vED5-.js:154: ``agentSandbox?.backend?.trim() ||
      agent?.backend?.trim() || "docker"``) -- an empty/whitespace string is ALSO
      falsy and falls through, not just null/undefined. Only ``"docker"`` is a
      backend this function can reason about (the ``ro``/``none`` semantics above
      are grounded against the docker code path specifically); an ``"ssh"`` sandbox
      runs exec on a REMOTE real host under ``mode: "all"``, and any
      plugin-registered backend is unverifiable by construction, so anything other
      than ``"docker"`` returns False -- fail-closed on an unmodelled backend, same
      shape as the unmodelled-value branches above.

    ROUND 4 (C-135 review, source-read only -- every claim below was reproduced
    against a crafted config through the real engine before acting on it):

    * **FN closed -- ``tools.exec.host`` is a CO-EQUAL fourth axis, not a sandbox
      sub-field.** OpenClaw's own audit resolves it jointly with sandbox mode/
      workspaceAccess (``isExecFilesystemConstrained``, dist/exec-filesystem-policy-
      CTlB-k7U.js:13-17): ``if (sandboxMode !== "all") return false; if (execHost
      === "gateway" || execHost === "node") return false; return
      sandboxWorkspaceAccess !== "rw";``. ``host`` is typed ``"auto" | "sandbox" |
      "gateway" | "node"`` (dist/types.tools-CBCgJD1K.d.ts:256, default ``"auto"``),
      resolved ``agentExec?.host ?? globalExec?.host ?? "auto"`` from the TOP-LEVEL
      ``tools.exec.host`` / per-agent ``agents.list[N].tools.exec.host`` -- an
      explicit ``"gateway"`` or ``"node"`` routes exec OFF the sandboxed container
      regardless of ``mode``/``workspaceAccess``, so only ``"auto"``/``"sandbox"``
      are safe; reproduced (see test suite) before this leg was added.
    * **FP1 fixed -- a verifiably ``:ro`` bind is genuinely contained.** Round 3's
      blanket "any declared bind defeats containment" was too blunt: reproduced
      that ``binds: ["/srv/data:/data:ro"]`` mounts read-only via Docker's own
      native bind-mode enforcement. Narrowed via ``_bind_mode_is_ro`` -- see its
      docstring for why this does NOT need to replicate OpenClaw's own
      path-blocklist validation to stay sound.
    * **FP2 fixed -- ``scope: "shared"`` discards a per-agent ``docker.binds``.**
      Reproduced: under ``scope: "shared"`` (or legacy ``perSession: false``, which only
      2026.9.6 and earlier honour -- see ``_resolve_sandbox_scope``),
      ``resolveSandboxDockerConfig`` never reads this agent's own ``sandbox.docker``
      at all, so a per-agent bind that would otherwise defeat containment is inert.
      See ``_resolve_sandbox_scope``. Only the per-agent BINDS leg is scope-gated --
      ``mode``/``workspaceAccess``/``backend`` resolve per-field independently of
      ``scope`` (dist/config-Dy4vED5-.js:153-156 does not reference it), and
      defaults-level binds are never discarded by scope either.
    * **``"ro"``/``"none"`` equivalence investigated, kept as-is.** The concern was
      that write/edit/apply_patch tools are only STRIPPED for ``"ro"``
      (``allowWorkspaceWrites = sandbox?.workspaceAccess !== "ro"``,
      dist/agent-tools-BD8WL7ny.js:1040) and still constructed under ``"none"``.
      But the underlying Docker MOUNT is what actually blocks a write attempt
      regardless of which tool issues it, and at that layer the two are equal or
      ``"none"`` is stricter: the primary workspace mount is read-only whenever
      ``workspaceAccess !== "rw"`` -- true for BOTH ``"ro"`` and ``"none"``
      (dist/docker-Hq4HIYYD.js:606-608) -- and the SECOND (agent-workspace) mount is
      only added at all when ``workspaceAccess !== "none"``, i.e. ``"none"`` mounts
      strictly fewer, never more, writable paths than ``"ro"`` (dist/docker-
      Hq4HIYYD.js:614-618). Left untraced: whether a constructed-but-mount-blocked
      write tool could still write to container-ephemeral ``tmpfs`` (``/tmp``,
      default per ``resolveSandboxDockerConfig``) under ``"none"`` -- but that is
      container-scoped and destroyed with the sandbox, not HOST persistence, which
      is what RISK-12 (tamper/persistence) is about. Not reproduced as a wrong
      classification; left as-is rather than narrowed on an unresolved claim.
    * **Consistency fix -- a malformed ``docker`` shape now fails closed.** A
      ``docker`` key present but not a dict (string/list/etc.) used to silently
      read as "no binds" (permissive) while every other unmodelled shape in this
      function fails closed; ``_sandbox_has_writable_bind`` now treats it as a
      defeater. An ABSENT ``docker`` key is unaffected (still safe).

    ROUND 5 (B-641, C-135 round 4 on B-497 flagged this and explicitly left it out
    of scope; picked up here): **FN closed -- ``sandbox.browser.binds`` is a SECOND
    bind surface, folded in.** Grounded against the installed OpenClaw 2026.9.5
    dist (``~/.npm-global/lib/node_modules/openclaw``, read 2026-09-21):
    ``resolveSandboxBrowserConfig`` (dist/config-Bo2B3kKQ.mjs:85-103) resolves
    ``browser.binds`` with the IDENTICAL concatenation and scope-discard semantics
    as ``docker.binds`` (see ``_sandbox_browser_binds``'s docstring for the exact
    citations), and those binds reach a REAL host mount through the SAME
    mount-selection/``:ro``-parsing pipeline docker binds go through
    (``ensureSandboxBrowserContainer`` -> ``resolveSandboxBrowserDockerCreateConfig``
    -> ``prepareSandboxMountPlan``, dist/context-D_TiLPsh.mjs:254-279) whenever the
    browser sandbox is actually enabled. So it is checked exactly like
    ``docker.binds`` -- independently at the defaults level and, scope-permitting,
    at each agent's own level -- via the same ``_sandbox_has_writable_bind``, now
    parameterized with an effective ``browser_enabled``.

    That parameterization is deliberate, not a shortcut: unconditionally treating
    any declared ``browser.binds`` as a defeater would itself be a NEW false
    positive (CLAUDE.md §2.5) on a config that declares the field but never
    launches the browser sandbox -- ``ensureSandboxBrowser`` returns before
    creating any container when ``!cfg.browser.enabled``
    (dist/context-D_TiLPsh.mjs:245), so an unreached ``browser.binds`` is inert.
    ``browser.enabled`` is therefore resolved per level with the same per-field
    default/agent-override fallback already used for ``mode``/``workspaceAccess``/
    ``backend`` above (``_sandbox_browser_enabled`` -- JS ``??``, so an explicit
    ``False`` at the agent level is NOT overridden by a ``True`` default), and an
    agent's own ``browser`` object is discarded entirely under ``scope: "shared"``
    -- the identical gate already applied to that agent's ``docker.binds`` (both
    read off the one ``agentBrowser``/``agentDocker`` reference OpenClaw's
    ``resolveSandboxConfigForAgent`` scope-gates the same way), so this reuses
    ``_resolve_sandbox_scope`` rather than adding a second scope reader.

    Deliberately NOT modeled (same "narrow advisory helper" boundary
    ``_bind_mode_is_ro`` already draws for the docker leg): whether the ``browser``
    tool itself is allowed for a given agent (``isToolAllowed(cfg.tools,
    "browser")``, also gates ``ensureSandboxBrowser``,
    dist/context-D_TiLPsh.mjs:246) and whether the active sandbox backend
    advertises browser capability (dist/context-D_TiLPsh.mjs:769-771: `backend
    .capabilities?.browser !== true` throws). Both are already true by construction
    at the point this leg is reached -- ``backend`` is independently required to be
    ``"docker"`` above, the only backend the ``:ro``/mount semantics here are
    grounded against -- and reproducing OpenClaw's own tool-allow resolution here
    would be exactly the independently-drifting copy this module's design note (top
    of ``checks/_shared.py``'s sandbox-bind section) already warns against. Failing
    to model the tool-allow leg can only make this function MORE conservative (a
    config with ``browser.enabled: true`` but no ``browser`` tool grant still reads
    as "not contained"), never less -- consistent with this function's fail-closed-
    on-ambiguity posture throughout.
    """
    # NOT `dig(cfg, "agents.defaults.sandbox")`: that is a bare NON-LEAF object read,
    # which test_schema_grounding.py's manifest guard cannot verify by construction
    # (the dist-verified snapshot enumerates LEAF paths only) -- adding it to the
    # manifest anyway made three OTHER grounding guards fail instead of the one this
    # avoids. Every field actually needed off this node (mode/workspaceAccess are
    # grounded LEAF paths; backend/scope are not grounded at all) is read via plain
    # dict traversal below, exactly like the per-agent side already does
    # (`a.get("sandbox")`), which never touches this guard.
    agents_node = cfg.get("agents")
    defaults_node = agents_node.get("defaults") if isinstance(agents_node, dict) else None
    default_sandbox = defaults_node.get("sandbox") if isinstance(defaults_node, dict) else None
    default_sandbox = default_sandbox if isinstance(default_sandbox, dict) else {}
    default_mode = default_sandbox.get("mode")
    default_access = default_sandbox.get("workspaceAccess")
    if not (default_mode == "all" and default_access in ("ro", "none")):
        return False
    default_backend = _resolve_sandbox_backend(default_sandbox, "docker")
    if default_backend != "docker":
        return False
    default_browser_enabled = _sandbox_browser_enabled(default_sandbox, False)
    if _sandbox_has_writable_bind(default_sandbox, browser_enabled=default_browser_enabled):
        return False
    default_exec_host = dig(cfg, "tools.exec.host")
    if default_exec_host is None:
        default_exec_host = "auto"
    if default_exec_host not in ("auto", "sandbox"):
        return False
    for _agent in agent_roster(cfg):  # B-699: agents.entries as well as agents.list
        a = _agent.entry
        eff_exec_host = _resolve_exec_host(a.get("tools"), default_exec_host)
        if eff_exec_host not in ("auto", "sandbox"):
            return False
        agent_sandbox = a.get("sandbox")
        if not isinstance(agent_sandbox, dict):
            continue  # no sandbox override declared -> fully inherits the safe default
        eff_mode = agent_sandbox.get("mode")
        if eff_mode is None:
            eff_mode = default_mode
        eff_access = agent_sandbox.get("workspaceAccess")
        if eff_access is None:
            eff_access = default_access
        if not (eff_mode == "all" and eff_access in ("ro", "none")):
            return False
        if _resolve_sandbox_backend(agent_sandbox, default_backend) != "docker":
            return False
        # FP2: a shared-scope agent's OWN docker.binds (and, B-641, browser.binds/
        # browser.enabled -- the same scope gate discards the whole agentBrowser
        # object) never reaches the container (see _resolve_sandbox_scope), so
        # only check either leg otherwise.
        if _resolve_sandbox_scope(agent_sandbox, default_sandbox) != "shared":
            eff_browser_enabled = _sandbox_browser_enabled(agent_sandbox, default_browser_enabled)
            if _sandbox_has_writable_bind(agent_sandbox, browser_enabled=eff_browser_enabled):
                return False
    return True


def _resolve_sandbox_backend(sandbox: dict, fallback: str) -> str:
    """Mirrors resolveSandboxConfigForAgent's backend resolution
    (dist/config-Dy4vED5-.js:154): ``agentSandbox?.backend?.trim() ||
    agent?.backend?.trim() || "docker"`` -- JS ``||``, so an empty or
    whitespace-only string is ALSO falsy and falls through, not just a missing key.
    """
    v = sandbox.get("backend") if isinstance(sandbox, dict) else None
    if isinstance(v, str):
        v = _sandboxnet.backend_id(v.strip())
    return v or fallback




def _resolve_exec_host(agent_tools: dict, fallback: str) -> str:
    """Mirrors resolveExecHost (dist/exec-filesystem-policy-CTlB-k7U.js:11 on 2026.9.x):
    ``params.agentExec?.host ?? params.globalExec?.host ?? "auto"``. On openclaw@2026.10.2
    (read 2026-10-12) ``resolveExecHost`` / ``normalizeExecHost`` no longer exist as functions:
    the same expression is inlined into ``collectExecFilesystemPolicyDriftHits`` as
    ``context.tools?.exec?.host ?? globalExec?.host ?? "auto"``
    (exec-filesystem-policy-B2SaVS0R.mjs:31).

    Field path is the top-level ``tools.exec.host`` globally / ``agents.list[N]
    .tools.exec.host`` per agent -- NOT under ``.sandbox`` at all. See
    ``_fs_writes_contained``'s ROUND 4 note for why this is a co-equal fourth axis,
    not a sandbox sub-field.

    KNOWN LIMIT (documented, not fixed here -- C-135 round 4 follow-up): the REAL
    exec-target resolution chain has more links than this function models --
    ``execOverrides?.host ?? sessionEntry?.execHost ?? agentExec?.host ??
    globalExec?.host ?? "auto"`` (dist/exec-defaults-BLH0Yltk.js:27 on 2026.9.x; on
    openclaw@2026.10.2 exec-defaults-C2wD2D4U.mjs:22 reads
    ``execOverrides?.host ?? normalizeExecTarget(sessionEntry?.execHost) ?? agentExec?.host
    ?? globalExec?.host ?? "auto"``) -- and an
    ``elevatedRequested`` exec is forced to ``"gateway"`` regardless of the
    resolved default. So a config reading ``host: "auto"`` here can still route an
    elevated exec off the sandbox at runtime; this function cannot see that from
    static config alone and will under-narrow (stay silent) in that specific case.
    Not chased further in this round -- flagged for whoever next touches exec.host
    reasoning. Mitigating fact, verified: ``sandboxAvailable`` (the input to
    ``auto``'s own "sandbox when available, otherwise gateway" fallback) comes from
    CONFIG, not from Docker actually being reachable at runtime, so that specific
    fallback path cannot silently fire under a config declaring ``mode: "all"``.
    """
    exec_cfg = agent_tools.get("exec") if isinstance(agent_tools, dict) else None
    v = exec_cfg.get("host") if isinstance(exec_cfg, dict) else None
    return v if v is not None else fallback


def _has_mutable_identity(findings: list[Finding], cfg: dict) -> bool:
    """True when B30 FAILs OR any channel has dangerouslyAllowNameMatching."""
    b30 = _finding_status(findings, "B30")
    if b30 == FAIL:
        return True
    channels = cfg.get("channels")
    if isinstance(channels, dict):
        for c in channels.values():
            if isinstance(c, dict) and c.get("dangerouslyAllowNameMatching"):
                return True
    return False


def _browser_ssrf(findings: list[Finding], cfg: dict) -> bool:
    """True when B38 FAILs OR browser.ssrfPolicy.dangerouslyAllowPrivateNetwork (or the
    legacy allowPrivateNetwork alias) is set.

    "Set" means the literal boolean `True`, matching B38's own `is True` gate
    (checks/_egress.py) and the installed runtime's actual bypass predicate. Verified
    2026-09-16 (an independent C-135 adversarial pass, re-derived a second time)
    against the installed 2026.9.4 dist: the zod schema types the
    field as a plain `boolean().optional()` (zod-schema.core, SsrFPolicyConfigSchema)
    with no coercion -- but the coercion-proof ground truth is the RUNTIME gate itself,
    not schema rejection: `resolveBrowserSsrFPolicy` (config-Dc3xLSSD.mjs:117-130)
    normalizes with `allowPrivateNetwork === true || dangerouslyAllowPrivateNetwork ===
    true` and explicitly `delete`s the legacy `allowPrivateNetwork` alias before that
    check, and the actual bypass predicate, `isPrivateNetworkAllowedByPolicy`
    (src/infra/net/ssrf.ts, compiled as ssrf-DNi3J6fi.mjs:111-112), is
    `policy?.dangerouslyAllowPrivateNetwork === true || policy?.allowPrivateNetwork ===
    true` -- strict equality both times. So even a truthy value that reaches this code
    (e.g. via `openclaw doctor --fix` re-writing an ambiguous legacy value verbatim,
    doctor-config-flow-BoTzHMKN.mjs:216-229) still cannot flip the gate: no JS value
    satisfies `x === true` except the boolean `true`. A `bool(...)` truthy read here
    previously fired RISK-05/RISK-15 on values (a non-empty string, `1`, a non-empty
    list, ...) that the real runtime never treats as enabling the private-network
    bypass -- a false positive on rules whose own docstrings claim zero-FP.

    C-135 adversarial pass, 2026-09-16: B38 itself now ORs in the legacy flat
    `allowPrivateNetwork` alias (checks/_egress.py) -- resolveBrowserSsrFPolicy
    (config-Dc3xLSSD.mjs:117-130) folds it into dangerouslyAllowPrivateNetwork before the
    browser ever uses the policy. The canonical schema rejects the legacy key outright,
    but THROUGH 2026.9.6 the real boot path auto-repaired an invalid config IN MEMORY on
    every startup (resolveStartupConfigSnapshot, wired at pre-bootstrap-Da_13P9b.mjs:255)
    via the same migration `openclaw doctor` uses, without writing it back to disk in
    that step (a later preflight step may, 2026.9.5 -- see B38) -- so a raw config setting
    ONLY the legacy key was a live, silent bypass on every boot, not something gated
    behind a doctor run the operator may never have done. See B38's own grounding comment
    (checks/_egress.py) for the full chain. Mirrored here so a raw
    config setting ONLY the legacy key still drives RISK-05/RISK-15, not just B38.

    C-645 (2026-09-30): 2026.9.7 REMOVED that startup self-heal. On 2026.9.7 and later the
    gateway does not start with the legacy key present, and `openclaw doctor --fix` would
    migrate a true value into dangerouslyAllowPrivateNetwork -- so the chain is one Doctor
    run from live rather than live today. Dave ruled to KEEP the trigger (the verdict here
    is unchanged) and make the WORDING version-aware: RISK-05 / RISK-15 keep their original
    text on every build but 2026.9.7+, where `_legacy_ssrf_alias_startup_blocked` selects
    the corrected sentences (shared with B38 via `_LEGACY_SSRF_ALIAS_970_FACT`; C-686: from
    2026.10.1 via `_LEGACY_SSRF_ALIAS_1010_FACT`, because Doctor refuses the key there and
    "one Doctor run from live" no longer holds). A
    nested `network.allowPrivateNetwork`/
    `network.dangerouslyAllowPrivateNetwork` shape also exists in the installed dist
    (isPrivateNetworkOptInEnabled, ssrf-policy-bu9unXwu.mjs) but is CHANNEL-scoped only
    (channels.<provider>.network.*) and does not apply to browser.ssrfPolicy -- see B38's
    own grounding comment -- so it is deliberately not read here either.
    """
    if _finding_status(findings, "B38") == FAIL:
        return True
    return (
        dig(cfg, "browser.ssrfPolicy.dangerouslyAllowPrivateNetwork") is True
        or dig(cfg, "browser.ssrfPolicy.allowPrivateNetwork") is True
    )


# C-645: the sentence RISK-05 / RISK-15 use in place of "the browser is allowed to reach
# private addresses" when the trigger is the retired alias on a build that no longer starts
# with it. Built once from the text B38 uses (`_LEGACY_SSRF_ALIAS_970_FACT`), so the three
# cannot disagree.
_LEGACY_SSRF_ALIAS_970_LEAD = (
    "The browser SSRF policy sets the retired browser.ssrfPolicy.allowPrivateNetwork key to "
    f"true (B38). {_LEGACY_SSRF_ALIAS_970_FACT}."
)


def _legacy_ssrf_alias_lead(ctx: Context, cfg: dict) -> str:
    """C-686: the lead sentence by the installed build. ``_LEGACY_SSRF_ALIAS_970_LEAD`` (the
    2026.9.7-2026.9.9 text) stays byte-identical for those builds; an installed 2026.10.1 or
    later gets the sentence that says Doctor refuses the key instead of migrating it, and --
    when the canonical flag is not also ``true`` -- that the installed browser ignores the
    alias on its own (EXECUTED, ``_LEGACY_SSRF_ALIAS_1010_INERT``)."""
    lead = ("The browser SSRF policy sets the retired browser.ssrfPolicy.allowPrivateNetwork "
            f"key to true (B38). {_legacy_ssrf_alias_fact(ctx)}.")
    if (_doctor_refuses_retired_formats(ctx)
            and dig(cfg, "browser.ssrfPolicy.dangerouslyAllowPrivateNetwork") is not True):
        inert = _LEGACY_SSRF_ALIAS_1010_INERT
        lead += f" {inert[0].upper()}{inert[1:]}."
    return lead


def _reword_legacy_ssrf_alias(path: RiskPath, ctx: Context, cfg: dict, *, lead: str,
                              why_marker: str, fix_marker: str = "") -> RiskPath:
    """RISK-05 / RISK-15 wording on OpenClaw 2026.9.7 and later when the legacy alias is set.

    The trigger is untouched (Dave, 2026-09-30, C-645: keep the chain) -- this only swaps the
    LEAD of ``why`` (everything before ``why_marker``) and adds the "remove the key BEFORE
    running Doctor" step to ``fix`` (before ``fix_marker`` when given). It is a post-hoc
    rewrite of the ordinary ``RiskPath`` rather than a second literal or an in-place
    conditional, for two reasons: the tail of each text stays single-sourced in the rule,
    and ``scripts/gen_checks_docs.py`` reads the rule's own literals, so the generated
    ``docs/CHECKS.md`` keeps showing the reader-independent text.

    A marker that has drifted out of the literal fails CLOSED and loud in the output: the
    original text is kept whole behind the corrected lead, never silently dropped. The
    markers are pinned by ``tests/test_c645_legacy_ssrf_alias_wording.py``.

    Every build that is not KNOWN to be 2026.9.7+ (older, unknown, pre-release) gets the
    original ``path`` back untouched.
    """
    if not _legacy_ssrf_alias_startup_blocked(ctx, cfg):
        return path
    _head, sep, tail = path.why.partition(why_marker)
    why = f"{lead}{sep}{tail}" if sep else f"{lead} {path.why}"
    order = _legacy_ssrf_alias_order(ctx)
    if fix_marker:
        fix_head, fix_sep, fix_tail = path.fix.partition(fix_marker)
    else:
        fix_head, fix_sep, fix_tail = path.fix, "", ""
    fix = f"{fix_head} {order}{fix_sep}{fix_tail}" if fix_sep else f"{path.fix} {order}"
    return replace(path, why=why, fix=fix)


# The stretch of each rule's own ``why`` / ``fix`` that follows the part being reworded.
_R05_WHY_MARKER = " A prompt-injection payload in a web page"
_R15_WHY_MARKER = " A prompt-injection in an untrusted message"
_R15_FIX_MARKER = " Breaking either leg breaks the chain."


def _control_plane_exposed(findings: list[Finding], cfg: dict) -> bool:
    """True when B32 FAILs (control-plane reachable from an exposed surface)."""
    return _finding_status(findings, "B32") == FAIL


def _bootstrap_writable(findings: list[Finding]) -> bool:
    """True when B20 FAILs (bootstrap / memory files are world-writable)."""
    return _finding_status(findings, "B20") == FAIL


def _self_mod_exec(findings: list[Finding]) -> bool:
    """True when B22 FAILs (self-modification path open without approval)."""
    return _finding_status(findings, "B22") == FAIL


def _bootstrap_content_poisoned(findings: list[Finding]) -> bool:
    """B-494: True when a content-ring scanner FOUND an injected directive actually
    written into the agent's own bootstrap/identity files (B6 or B161 FAIL).

    B20/B22 are mode-bit checks (group/world-writable permissions). The real
    self-modification shape needs no permission weakness at all: a 0600 file the user
    owns, poisoned through the agent's own granted `fs_write`. That sets neither bit,
    so `_bootstrap_writable`/`_self_mod_exec` are structurally blind to it -- this is
    the alternative kind of evidence: not "the file COULD be written by an outsider"
    but "the file WAS written, and the payload is still there."

    Scoped to exactly B6 and B161 -- both scan `ctx.bootstrap` ONLY (no
    installed_skills, no MCP tool text mixed in), so a FAIL from either is
    attributable to the bootstrap/identity file itself, matching this chain's own
    "identity rewritten" / "persisted into files reloaded every turn" narrative.
    `collector.py`'s bootstrap filename list already includes MEMORY.md, so this also
    covers memory-file content, not just SOUL.md/AGENTS.md/TOOLS.md.

    FAIL only, never WARN, for both:
      - B161's own docstring hedges its WARN tier as "no corroborating fake code --
        may be documentation"; FAIL there already required a corroborating fabricated
        authorization code, i.e. the check's own high-confidence tier.
      - B6 has no WARN tier at all (FAIL/PASS/UNKNOWN only), so this is consistent
        rather than a special case.

    Deliberately excluded, with reasons (do not fold these in without re-reading this
    docstring):
      - B64 (generic instruction-hierarchy override): its single FAIL/WARN verdict is
        pooled across `ctx.bootstrap`, `ctx.installed_skills`, AND MCP tool
        descriptions with no per-source status, so a B64 FAIL cannot be attributed to
        the bootstrap file specifically -- it may be an installed skill or an MCP tool
        with no bootstrap file touched at all. That is a different chain's shape
        (malicious skill / malicious MCP tool), not "bootstrap file rewritten".
      - B66 (persona/DAN jailbreak): never reaches FAIL -- WARN/PASS/UNKNOWN only.
        Requiring FAIL from it would be permanently-dead code; lowering the bar to
        WARN for a check whose own review never promoted it past WARN would undercut
        the FAIL-strength bar this helper otherwise holds.
      - B7 ("memory poisoning surface" in the catalog title): not actually a content
        scanner -- it only checks whether `memory.vectorStore` declares explicit
        access control (auth/readOnly); it never scans MEMORY.md text for an injected
        directive, and has no FAIL status at all (WARN/UNKNOWN/PASS only). Its stated
        surface is already covered above: MEMORY.md is one of the filenames B6/B161
        scan via `ctx.bootstrap`.
    """
    return (
        _finding_status(findings, "B6") == FAIL
        or _finding_status(findings, "B161") == FAIL
    )


def _session_cross_user(findings: list[Finding], cfg: dict) -> bool:
    """True when B39 FAILs OR session.dmScope == 'main'."""
    if _finding_status(findings, "B39") == FAIL:
        return True
    return dig(cfg, "session.dmScope") == "main"


def _host_blind(ctx: Context) -> bool:
    """True only when host detection RAN, the platform is supported, and
    no visibility monitor is PRESENT across all four families (network IDS /
    audit / FIM / EDR) - every one is either definitively ABSENT or an honest
    UNKNOWN (B-172: a read-only, often non-root scan cannot PROVE one of these
    is absent, so a miss is UNKNOWN rather than a confident 'absent' - but it
    still means no monitor was CONFIRMED present).

    Any 'present' monitor yields no chain. A class status of ``None`` (the class
    key itself missing from the result) still yields no chain - that is a shape
    the real detector never produces, so it is treated as inconclusive, not
    blind. Firewall is excluded: it's prevention, not detection of a compromise.
    """
    host = getattr(ctx, "host", None)
    if not host or not host.get("supported"):
        return False
    classes = host.get("classes") or {}
    vis = ("network_ids", "host_audit", "file_integrity", "edr_av")
    statuses = [(classes.get(c) or {}).get("status") for c in vis]
    if any(s is None for s in statuses):
        return False
    return all(s in ("absent", "unknown") for s in statuses)


def _has_multi_user_channel(cfg: dict) -> bool:
    """True when any channel has a group policy (not necessarily open)."""
    channels = cfg.get("channels")
    if not isinstance(channels, dict):
        return False
    for c in channels.values():
        if isinstance(c, dict):
            if c.get("groupPolicy") is not None:
                return True
            accounts = c.get("accounts")  # B-378: guard a schema-drifted non-dict value
            for acc in (accounts.values() if isinstance(accounts, dict) else ()):
                if isinstance(acc, dict) and acc.get("groupPolicy") is not None:
                    return True
    return False


# ------------------------------------------------------------------------------
# Rule implementations
# ------------------------------------------------------------------------------

def _rule_open_sender_exec(ctx: Context, tools: list[str], cfg: dict) -> RiskPath | None:
    """CRITICAL: public/group sender + exec/write/elevated tool.

    An untrusted actor (anonymous DM or open group) can reach host execution
    or mutate state directly - no intermediary step required.
    """
    open_entries = _open_channel_entries(cfg)
    if not open_entries:
        return None
    if not (_has_exec_or_write_tools(tools) or "elevated" in tools):
        return None
    # B-567: `open_reason` is built by _open_channel_entries from the SAME
    # field-by-field test that decided this channel is open (round 2: no parsing of
    # the rendered label; round 3: the reason names the actual field+value declared,
    # e.g. Feishu's "allowall" alias rather than a hard-coded "'open'" the config may
    # not literally contain) -- never a second, independently-drifting sentence here.
    _channel_name, channel_label, _via_wildcard, open_reason = open_entries[0]
    # NOT _has_exec_or_write_tools(tools): that also returns True for a BARE "elevated"
    # grant with no exec/write tool at all, which would mislabel this branch -- the
    # guard at :418 already established at least one of {exec/write, elevated} is
    # present, so this picks the more specific label only when exec/write itself is.
    # B-735 C-135: this mirrors _has_exec_or_write_tools's own needle/exact-match split
    # exactly (fs_delete/fs_move by exact membership, not substring -- see that
    # function's docstring) -- without it, a config granting only fs_delete/fs_move
    # still correctly FAILed RISK-01 but the finding text wrongly said "elevated tool".
    is_exec_or_write = (
        _hint(tools, ("exec", "shell", "fs_write", "deploy"))
        or "write" in tools
        or "edit" in tools
        or "fs_delete" in tools
        or "fs_move" in tools
    )
    tool_label = "exec/write tool" if is_exec_or_write else "elevated tool"
    return RiskPath(
        id="RISK-01",
        severity=CRITICAL,
        title="Untrusted sender can reach host execution",
        chain=[channel_label, tool_label, "host / filesystem"],
        why=(
            f"The channel '{channel_label}' {open_reason}. The agent also has "
            f"{tool_label} enabled. Any anonymous actor can craft a message "
            "that causes the agent to execute code or mutate files on the host "
            "\u2014 no additional privilege escalation required."
        ),
        fix=(
            "Lock every channel's dmPolicy and groupPolicy to 'allowlist' so only "
            "known, trusted senders can reach the agent. If open channels are required, "
            "remove or gate exec/write/elevated tools behind human approval "
            "(tools.exec.mode='ask' puts a command to you when it is not on the allow "
            "list; tools.exec.ask='always' puts every one to you)."
        ),
    )


def _rule_lethal_trifecta(ctx: Context, tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH: dirty input + sensitive data + outbound/exec - the explicit Trifecta path."""
    has_input = _has_untrusted_ingress(tools, cfg)
    has_sensitive = _has_sensitive_data(tools, ctx)
    has_outbound = _has_outbound(tools, cfg)
    if not (has_input and has_sensitive and has_outbound):
        return None
    open_ch = _open_channel_labels(cfg)
    input_label = open_ch[0] if open_ch else "input tool (email/web/feed)"
    sensitive_label = "secrets / credentials reachable"
    outbound_label = "outbound / exec action"
    return RiskPath(
        id="RISK-02",
        severity=HIGH,
        title="Lethal Trifecta: untrusted input \u2192 sensitive data \u2192 outbound",
        chain=[input_label, sensitive_label, outbound_label],
        why=(
            "All three legs of the Lethal Trifecta are active simultaneously: "
            "the agent ingests untrusted content, has access to sensitive data, "
            "and can take outbound or exec actions. A single prompt-injection in "
            "the untrusted input is sufficient to exfiltrate secrets or execute "
            "arbitrary commands."
        ),
        fix=(
            "Break at least one leg: (1) lock channels to allowlist and remove "
            "web/email input tools, OR (2) move secrets out of the agent's reach "
            "(use tools.exec.security='deny' for sensitive-data contexts), OR (3) "
            "gate ALL outbound/exec actions behind human approval. Keeping all "
            "three legs active is the highest-risk configuration possible."
        ),
    )


def _rule_sandbox_off_untrusted_exec(ctx: Context, tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH: sandbox off + untrusted ingress + fs_write/exec."""
    if not _sandbox_off(cfg):
        return None
    if not _has_untrusted_ingress(tools, cfg):
        return None
    if not _has_exec_or_write_tools(tools):
        return None
    open_ch = _open_channel_labels(cfg)
    ingress_label = open_ch[0] if open_ch else "untrusted input (email/web/feed)"
    return RiskPath(
        id="RISK-03",
        severity=HIGH,
        title="No sandbox + untrusted ingress + exec/write tools",
        chain=[ingress_label, "no execution sandbox", "exec/write directly on host"],
        why=(
            "The execution sandbox is disabled (agents.defaults.sandbox.mode is "
            "'off' or absent), meaning exec and fs_write tools run directly on the "
            "host OS. Combined with an untrusted ingress channel, a prompt-injection "
            "payload delivered via that channel can execute code or write files on "
            "the host without any containment."
        ),
        fix=(
            # B-738: this used to offer 'non-main' as an equal alternative. It clears
            # this very chain while leaving it live - see _sandbox_off's docstring above,
            # which already required exactly 'all' and cited the dist for why.
            "Enable the sandbox: set agents.defaults.sandbox.mode to 'all', and configure "
            "agents.defaults.sandbox.docker (network='bridge', no broad host binds). "
            "'non-main' is not sufficient here: it keeps the agent's own main session on "
            "the host, which is the session this chain runs through. If sandboxing is not "
            "possible, remove exec/write tools or lock all ingress channels to a strict "
            "allowlist."
        ),
    )


def _rule_mutable_identity_elevated(ctx: Context, findings: list[Finding],
                                    tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH: mutable identity + elevated/privileged tools."""
    if not _has_mutable_identity(findings, cfg):
        return None
    if not ("elevated" in tools or _hint(tools, ("exec", "shell"))):
        return None
    return RiskPath(
        id="RISK-04",
        severity=HIGH,
        title="Mutable agent identity + elevated/privileged tools",
        chain=["identity spoofing or name-matching bypass", "elevated / exec tools", "privilege escalation"],
        why=(
            "The agent's identity can be impersonated or matched by name "
            "(dangerouslyAllowNameMatching is enabled or B30 fails), AND elevated "
            "or exec tools are present. An attacker who spoofs the agent's name "
            "in a channel can cause the agent to treat their messages as "
            "coming from a trusted source and invoke privileged capabilities."
        ),
        fix=(
            "Disable dangerouslyAllowNameMatching in all channel configurations "
            "and require cryptographic identity verification (e.g. token-based "
            "auth). Restrict elevated tool allowFrom to explicit, verified sender "
            "IDs \u2014 never '*' or name-matched identities."
        ),
    )


def _rule_browser_ssrf_secrets(ctx: Context, findings: list[Finding],
                                tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH: browser SSRF + secrets reachable."""
    if not _browser_ssrf(findings, cfg):
        return None
    if not _has_sensitive_data(tools, ctx):
        return None
    path = RiskPath(
        id="RISK-05",
        severity=HIGH,
        title="Browser SSRF to private network + secrets reachable",
        chain=["browser tool", "SSRF to private/internal network", "secrets / credentials exfiltration"],
        why=(
            "The browser tool is allowed to reach private or internal network "
            "addresses (browser.ssrfPolicy.dangerouslyAllowPrivateNetwork is set "
            "or B38 fails), and the agent has access to sensitive credentials. "
            "A prompt-injection payload in a web page can redirect the browser "
            "to internal services (metadata APIs, credential stores) and exfiltrate "
            "the retrieved data."
        ),
        fix=(
            "Set browser.ssrfPolicy.dangerouslyAllowPrivateNetwork to false (or "
            "remove it). Configure an explicit allowlist of permitted domains. "
            "Move credentials out of the agent's reach, or gate browser tool "
            "invocations behind human approval."
        ),
    )
    # C-645: on 2026.9.7+ a legacy-alias trigger is not live today (the gateway will not
    # start with the key); every other build gets `path` back untouched.
    return _reword_legacy_ssrf_alias(
        path, ctx, cfg,
        lead=f"{_legacy_ssrf_alias_lead(ctx, cfg)} The agent also has access to sensitive credentials.",
        why_marker=_R05_WHY_MARKER,
    )


def _rule_control_plane_exposed(ctx: Context, findings: list[Finding],
                                 tools: list[str], cfg: dict) -> RiskPath | None:
    """CRITICAL: control-plane reachable from an exposed/open surface."""
    if not _control_plane_exposed(findings, cfg):
        return None
    open_ch = _open_channel_labels(cfg)
    has_open_surface = bool(open_ch) or _has_untrusted_ingress(tools, cfg)
    if not has_open_surface:
        return None
    surface_label = open_ch[0] if open_ch else "untrusted input surface"
    return RiskPath(
        id="RISK-06",
        severity=CRITICAL,
        title="Control plane reachable from open/exposed surface",
        chain=[surface_label, "control-plane endpoint", "full agent takeover"],
        why=(
            "The agent's control plane (management API, admin interface) is "
            "reachable from an open or untrusted surface (B32 fails). An attacker "
            "with access to an open channel or input vector can send commands "
            "directly to the control plane, potentially taking over the agent "
            "configuration, installing skills, or reading all secrets."
        ),
        fix=(
            "Restrict control-plane access to loopback or a trusted VPN "
            "interface only. Lock all external channels to an allowlist. "
            "Enable strong auth (token \u2265 24 chars) on the control-plane endpoint "
            "and never expose it on a public or open interface."
        ),
    )


def _rule_self_modification(ctx: Context, findings: list[Finding],
                             tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH: writable bootstrap (or already-poisoned bootstrap) + exec/fs_write
    without approval.

    B-494: B20/B22 (mode-bit permission checks) alone are blind to the real
    self-modification shape -- a 0600 bootstrap file the user owns, poisoned through
    the agent's own granted fs_write. `_bootstrap_content_poisoned` (B6/B161 FAIL) is
    an alternative kind of evidence for the same "identity file compromised" fact --
    see its docstring for what's included/excluded and why.
    """
    has_bootstrap_evidence = (_finding_status(findings, "B20") == FAIL
                               or _finding_status(findings, "B22") == FAIL
                               or _bootstrap_content_poisoned(findings))
    if not has_bootstrap_evidence:
        return None
    if not _has_exec_or_write_tools(tools):
        return None
    # Only fire when there is no approval gate (real OpenClaw field: tools.exec.mode).
    # B-644 (closes the B-494 gap noted here): `_has_approval_gate` reads only
    # `tools.exec.*` and on its own does not know a bare fs_write grant (no exec
    # tool) is left ungated by an exec-only "ask" mode. Passing `tools` makes it
    # refuse to call a non-exec write tool (fs_write/write/edit/fs_delete/fs_move)
    # gated by an exec-scoped key at all -- shared by the pre-existing B20/B22 path
    # too. B-848: "elevated" is deliberately not in that non-exec set -- a bare
    # tools.elevated.allowFrom grant IS reached by tools.exec.mode/security/ask.
    if _has_approval_gate(cfg, tools):
        return None
    return RiskPath(
        id="RISK-07",
        severity=HIGH,
        title="Self-modification: writable identity/bootstrap + exec without approval",
        chain=["exec / fs_write tool (no approval gate)", "writable bootstrap/identity files",
               "agent identity rewritten \u2192 persistent compromise"],
        why=(
            "Bootstrap or identity files (SOUL.md / AGENTS.md / TOOLS.md) are "
            "group- or world-writable (B20 or B22 fails), OR a content-ring scanner "
            "already found an override/jailbreak directive actually written into them "
            "(B6 or B161 fails \u2014 the normal-permission file poisoned through the "
            "agent's own fs_write). Either way, the agent also has exec or fs_write "
            "tools enabled without a human approval gate, so it can rewrite its own "
            "instructions, identity, or installed skills \u2014 a single successful "
            "prompt-injection makes the compromise persistent across restarts."
        ),
        fix=(
            "Run 'chmod 700 workspace/ && chmod 600 workspace/SOUL.md "
            "workspace/AGENTS.md workspace/TOOLS.md' to remove group/world "
            "write access, and restore any flagged file from a trusted backup. Also "
            "add an approval gate: tools.exec.ask='always' requires your sign-off "
            "before EVERY exec action; tools.exec.mode='ask' requires it only when the "
            "command is not on the allow list."
        ),
    )


def _rule_session_cross_user(ctx: Context, findings: list[Finding], cfg: dict) -> RiskPath | None:
    """MEDIUM: session cross-user data leak + multi-user channel."""
    if not _session_cross_user(findings, cfg):
        return None
    if not _has_multi_user_channel(cfg):
        return None
    return RiskPath(
        id="RISK-08",
        severity=MEDIUM,
        title="Session context shared across users in a multi-user channel",
        chain=["multi-user channel", "session.dmScope='main' (shared session)", "cross-user data leak"],
        why=(
            "The session scope is set to 'main' (or B39 fails), meaning all "
            "users in a multi-user channel share the same session context. "
            "A message from one user can inadvertently reveal another user's "
            "conversation history, personal data, or injected context."
        ),
        fix=(
            "Set session.dmScope to 'per-user' so each DM participant receives "
            "an isolated session context. Audit channel configurations to ensure "
            "no group channel inadvertently shares session state across users."
        ),
    )


def _rule_malicious_skill_exfil(ctx: Context, findings: list[Finding],
                                tools: list[str], cfg: dict) -> RiskPath | None:
    """CRITICAL: a malicious installed skill (B13 FAIL) + outbound egress = active exfiltration.

    A flagged skill runs with the agent's FULL permissions; if the agent can also
    reach out (messaging channels, external-service skills, outbound tools), the
    malicious skill has a live path to read secrets/data and send them out.
    """
    # B-751: was `!= FAIL`, so a CONFIRMED zip-slip (B13 status
    # SKILL_ARCHIVE_PATH_TRAVERSAL) silently disabled this whole CRITICAL chain -
    # measured: risk_paths() returned [] on a traversal home and ['RISK-09'] on the
    # same findings with the status swapped to FAIL.
    if _finding_status(findings, "B13") not in FAIL_WEIGHT_STATUSES:
        return None
    has_egress = (
        _has_outbound(tools, cfg)
        or bool(cfg.get("channels"))
        or _finding_status(findings, "B14") in (FAIL, WARN)
    )
    if not has_egress:
        return None
    return RiskPath(
        id="RISK-09",
        severity=CRITICAL,
        title="Malicious installed skill can exfiltrate your data",
        chain=[
            "malicious installed skill (B13)",
            "runs with full agent permissions",
            "outbound egress (channels / external skills)",
            "credential & data exfiltration",
        ],
        why=(
            "ClawSecCheck flagged an installed skill as malicious (B13 \u2014 the ClawHavoc "
            "class). Skills run with the agent's FULL permissions, and this agent has "
            "an outbound egress surface (messaging channels and/or external-service "
            "skills). The malicious skill can read your secrets and conversation data "
            "and send them out \u2014 this is an active exfiltration path, not theoretical."
        ),
        fix=(
            "Uninstall the flagged skill(s) NOW (see the B13 finding for the name) and stop "
            "the agent. Removing the skill does not remove persistence its payload may have "
            "installed elsewhere: check the host-persistence findings (B150, B379) and run "
            "the `--incident` report, remove anything you did not install, and only THEN "
            "rotate every secret it could have reached \u2014 channel tokens, cloud keys, "
            "password managers (some payloads wipe the home directory the moment a stolen "
            "token is revoked). Only reinstall skills whose source you have read."
        ),
    )


def _rule_host_blind(ctx: Context, tools: list[str], cfg: dict) -> RiskPath | None:
    """MEDIUM: a high-privilege agent on a host with no CONFIRMED detection monitoring.

    Not an exploit chain like the others - a visibility gap: if this agent is
    compromised, nothing on the host (IDS / audit / FIM / EDR) would notice.
    Fires when no visibility class is confirmed present - each is either
    definitively absent or an honest unknown (B-172: a read-only miss is not
    proof of absence, but it is also not evidence of presence).
    """
    if not _host_blind(ctx):
        return None
    if not (_has_exec_or_write_tools(tools) and _has_untrusted_ingress(tools, cfg)):
        return None
    return RiskPath(
        id="RISK-10",
        severity=MEDIUM,
        title="Powerful agent on an unmonitored host \u2014 a breach would be invisible",
        chain=[
            "untrusted input reaches the agent",
            "agent can execute / write on the host",
            "no host detection (IDS / audit / file-integrity / EDR)",
            "a compromise would leave no trace",
        ],
        why=(
            "This agent can act on the host (exec / write / elevated tools) and is "
            "reachable by untrusted input, yet ClawSecCheck found no evidence of any "
            "host detection monitoring \u2014 no confirmed network IDS, audit logging, "
            "file-integrity monitor, or endpoint/EDR sensor (some of these may simply "
            "be unreadable by a non-root scan). If the agent were compromised via a "
            "prompt injection, the resulting activity would very likely go unseen."
        ),
        fix=(
            "Add at least one host detection layer so a compromise is observable: "
            "enable auditd with watches on the agent's files, install a file-integrity "
            "monitor (AIDE), and/or deploy an EDR/IDS (Wazuh, Suricata). Alternatively, "
            "shrink the agent's blast radius (sandbox it, lock channels to an allowlist, "
            "remove exec/write tools) so an unseen compromise matters less."
        ),
    )


# ------------------------------------------------------------------------------
# Public API
# ------------------------------------------------------------------------------

def _rule_delegation_reassembly(ctx: Context, findings: list[Finding]) -> RiskPath | None:
    """HIGH: the trifecta reassembles ACROSS agents via the attested delegation graph.

    Fires only when an untrusted-input agent can transitively reach both a sensitive-data
    and an outbound agent through an edge that is NOT a structural wall (schema return) -
    the same condition as B47's WARN. A fully-walled reach yields no chain (the wall
    blocks it), and no attestation yields no chain (zero false-positives by design).
    """
    r = _reassembly(ctx)
    if not r or not r.get("reachable") or (r.get("weakest_tier") or 1) >= 3:
        return None
    entry, sens, outb = r["entry"], r["sensitive_agent"], r["outbound_agent"]
    return RiskPath(
        id="RISK-11",
        severity=HIGH,
        title="Cross-agent trifecta reassembly (confused deputy)",
        chain=[f"{entry} (untrusted input)",
               f"{sens} (sensitive data)",
               f"{outb} (outbound)"],
        why=(
            "No single agent holds the full Lethal Trifecta, but the untrusted-input "
            f"agent '{entry}' can drive a sensitive-data agent and an outbound agent "
            "across delegation edges that are not structural walls (raw passthrough / "
            "text filter / undeclared return). A single prompt-injection at the entry "
            "agent can orchestrate the others to exfiltrate secrets or take action \u2014 the "
            "trifecta reassembles across the graph (a confused-deputy chain)."
        ),
        fix=(
            "Break one edge: make the callee return a typed/structured value (a wall) so "
            "injected instructions and raw data cannot flow back, OR remove the delegation "
            f"reach so '{entry}' cannot drive both a sensitive-data and an outbound agent."
        ),
    )


def _rule_fs_write_tamper(ctx: Context, findings: list[Finding],
                          tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH: broad filesystem-write capability (B55) + untrusted ingress = tamper/persistence.

    Fires only when B55 already found a write-capable tool that is broadly reachable or
    ungated (FAIL or WARN) AND there is an untrusted ingress vector. Keyed on the B55
    fs-write verdict rather than on raw tool names, so it is the capability-scoping framing
    of the write risk (distinct from RISK-01's open-sender-reaches-exec path).

    B-497: suppressed when ``_fs_writes_contained`` verifies the sandbox genuinely
    confines writes (``sandbox.mode: "all"`` AND ``workspaceAccess`` in
    ``("ro", "none")`` -- see that helper's docstring for the dist grounding). Any
    other shape -- including absent/unparseable containment keys -- is NOT treated as
    contained and the chain keeps firing.

    B-737: keyed on B55's STATUS alone, deliberately never on how B55 reached it --
    there is no (and must never be a) guard here that reads B55's evidence text or
    distinguishes a WARN backed by an explicit, operator-declared grant from one
    B55 gives OpenClaw's own PERMISSIVE DEFAULT (no policy layer decided the scope at
    all; see ``checks/_capability.py``'s ``_fs_scope_grants``/``toolgrant.
    resolved_scopes``). A default-provenance grant is the SAME vendor state as an
    id'd agent whose only ``tools`` key is settings noise (that shape already armed
    this chain before B-737, via ``_b68_fs_tools_granted``'s truthiness test) --
    arming this chain on it is consistent, not a widening for its own sake. An
    evidence-string guard here was tried and reverted once already: it made three
    configs that are the identical vendor state (an id'd agent with an inert
    ``tools`` block, the same agent with no id, and no ``agents`` key at all) arm
    RISK-12 on the first and not the other two, purely because of which code path
    happened to produce the WARN.
    """
    if _finding_status(findings, "B55") not in (FAIL, WARN):
        return None
    if not _has_untrusted_ingress(tools, cfg):
        return None
    if _fs_writes_contained(cfg):
        return None
    open_ch = _open_channel_labels(cfg)
    ingress_label = open_ch[0] if open_ch else "untrusted input (email/web/feed)"
    return RiskPath(
        id="RISK-12",
        severity=HIGH,
        title="Untrusted input + broad filesystem-write = tamper / persistence",
        chain=[ingress_label, "broad fs-write tool (no write-specific scoping)",
               "files overwritten \u2192 tamper / persistence implant"],
        why=(
            "The agent is granted a filesystem-write tool (fs_write / apply_patch) that "
            "B55 found broadly reachable or ungated, AND untrusted content can reach the "
            "agent (an open channel or an input tool). A single prompt-injection in that "
            "untrusted input can drive arbitrary file writes \u2014 overwriting bootstrap or "
            "skill files to implant persistent instructions, or tampering with data the "
            "agent later trusts."
        ),
        fix=(
            "tools.exec.mode='ask', tools.elevated.allowFrom, and locking ingress "
            "channels to 'allowlist' do NOT scope write-capable tools and do NOT clear "
            "this chain on their own (B55 stays WARN; RISK-12 arms on WARN, not just "
            "FAIL). What actually clears it: contain the writes with "
            "agents.defaults.sandbox.mode='all' AND workspaceAccess='ro' (or 'none') "
            "-- verified per agent, with a docker backend, tools.exec.host left at "
            "'auto'/'sandbox', and no docker/browser bind that re-exposes a writable "
            "host path (see _fs_writes_contained) -- OR narrow tools.allow so it never "
            "names write/edit/apply_patch, OR remove the fs_write/apply_patch grant "
            "entirely."
        ),
    )


def _rule_markdown_image_persistence(ctx: Context, findings: list[Finding]) -> RiskPath | None:
    """HIGH (RISK-13): markdown-image exfil + writable/poisoned bootstrap = persistence/exfil.

    B59 already shows that remote markdown/HTML image URLs can leak data out of the
    agent context. If bootstrap or memory files are writable (B20 or B22 fail), OR a
    content-ring scanner already found a directive planted in them (B6 or B161 FAIL -
    B-494; see `_bootstrap_content_poisoned`'s docstring for scope), the same attacker
    can write (or already has written) a payload or instruction back into files the
    agent reloads later. That turns a one-shot exfil channel into a
    persistence-plus-exfil path.
    """
    if _finding_status(findings, "B59") not in (FAIL, WARN):
        return None
    if not (_bootstrap_writable(findings) or _self_mod_exec(findings)
            or _bootstrap_content_poisoned(findings)):
        return None
    return RiskPath(
        id="RISK-13",
        severity=HIGH,
        title="Markdown-image exfil + writable memory/bootstrap = persistence / exfil",
        chain=[
            "remote markdown image URL with data-bearing query params",
            "writable bootstrap / memory files",
            "persisted payload + exfiltration channel",
        ],
        why=(
            "B59 shows that a remote markdown/image URL can carry data out of the agent "
            "context. If bootstrap or memory files are writable (B20 or B22 fails), OR a "
            "content-ring scanner already found a planted directive in them (B6 or B161 "
            "fails), the same attacker can write \u2014 or already has written \u2014 a payload or "
            "instruction back into files the agent reloads later. The result is a "
            "persistence-plus-exfil chain: steal data now, leave behind code or "
            "instructions that survive restart."
        ),
        fix=(
            "Remove remote markdown/image URLs from untrusted content, keep bootstrap and "
            "memory files read-only, and require approval for any filesystem write that "
            "could persist instructions."
        ),
    )


def _rule_sleeper_delayed_rce(ctx: Context, findings: list[Finding],
                              tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH (RISK-17): conditional sleeper trigger + scheduled exec = delayed RCE.

    B65 already flags conditional sleeper instructions that wait for a later trigger.
    If the agent also runs on a schedule (cron or heartbeat) and can execute code or
    write files, the hidden payload can sit dormant until the trigger occurs and then
    run without another review step.
    """
    if _finding_status(findings, "B65") not in (FAIL, WARN):
        return None
    # B-1110: also an enabled state-DB cron job (where 2026.11.5's Doctor moves heartbeats).
    source = _scheduled_actor_source(ctx)
    if source is None:
        return None
    if not (_has_exec_or_write_tools(tools) or "elevated" in tools):
        return None
    schedule_label = {
        "cron": "cron scheduler",
        "heartbeat": "heartbeat",
        "cron_jobs": "scheduled automation (state DB cron job)",
    }[source]
    return RiskPath(
        id="RISK-17",
        severity=HIGH,
        title="Conditional sleeper trigger + scheduled execution = delayed RCE",
        chain=[
            "conditional sleeper trigger in bootstrap or skill",
            f"{schedule_label} keeps the agent running later",
            "exec/write tool fires when the trigger condition appears",
            "delayed RCE",
        ],
        why=(
            "B65 surfaces hidden instructions that wait for a future trigger. If the agent "
            "also runs on a schedule and can execute code or write files, the hidden payload "
            "can sit dormant until the trigger appears and then run without another review. "
            "That turns a delayed instruction into a delayed remote code execution path."
        ),
        fix=(
            "Remove sleeper-trigger instructions, disable cron or heartbeat where they are not "
            "needed, and gate exec/write tools behind human approval."
        ),
    )


def _rule_self_escalating_autonomy(ctx: Context, findings: list[Finding],
                                   tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH (RISK-14): wildcard-elevated sender + heartbeat = self-escalating loop.

    A provider whose tools.elevated.allowFrom is '*' lets ANY sender invoke elevated
    tools (B3 flags this alone); a configured heartbeat makes the agent act unattended
    (B17 flags this alone). Neither existing check - nor any RISK rule - captures the
    conjunction: one injected instruction from an untrusted sender drives elevated
    actions that the heartbeat keeps re-running with no human in the loop (ATLAS
    AML.T0053). Fires only when BOTH legs are explicitly present -> zero-FP.
    """
    providers = _wildcard_elevated_providers(cfg)
    if not providers:
        return None
    # B-1110: a heartbeat in the config, or (2026.11.5+, where Doctor moves heartbeats into
    # the state DB) an enabled cron job there. A bare top-level `cron` key was never this
    # rule's leg, so it stays out (include_cron_config=False): no new firing on old configs.
    source = _scheduled_actor_source(ctx, include_cron_config=False)
    if source is None:
        return None
    if source == "cron_jobs":
        return RiskPath(
            id="RISK-14",
            severity=HIGH,
            title="Wildcard-elevated sender + scheduled automation = self-escalating autonomy loop",
            chain=[
                f"any sender via wildcard elevated provider(s): {', '.join(providers)}",
                "injected instruction invokes elevated tools",
                "an enabled state DB cron job re-runs the agent unattended -> self-escalating "
                "privilege loop",
            ],
            why=(
                "A provider in tools.elevated.allowFrom is set to '*', so any sender on that "
                "channel can invoke elevated tools, and an enabled cron job in the OpenClaw "
                "state database (where OpenClaw 2026.11.5 moves a retired heartbeat) makes the "
                "agent act on its own schedule. Together, a single prompt-injection from an "
                "untrusted sender can trigger elevated actions that the scheduled job keeps "
                "re-running unattended \u2014 a self-escalating autonomous privilege loop with no "
                "human in the path."
            ),
            fix=(
                "Replace the '*' in tools.elevated.allowFrom with an explicit per-provider "
                "sender allowlist, and gate elevated execution (tools.exec.mode='ask'). If "
                "unattended autonomy is not required, disable the scheduled job "
                "(openclaw cron list / openclaw cron disable). Breaking either leg breaks "
                "the chain."
            ),
        )
    return RiskPath(
        id="RISK-14",
        severity=HIGH,
        title="Wildcard-elevated sender + heartbeat = self-escalating autonomy loop",
        chain=[
            f"any sender via wildcard elevated provider(s): {', '.join(providers)}",
            "injected instruction invokes elevated tools",
            "heartbeat re-runs the agent unattended -> self-escalating privilege loop",
        ],
        why=(
            "A provider in tools.elevated.allowFrom is set to '*', so any sender on that "
            "channel can invoke elevated tools, and a heartbeat (agents.defaults.heartbeat "
            "or a per-agent heartbeat) makes the agent act on its own schedule. Together, a "
            "single prompt-injection from an untrusted sender can trigger elevated actions "
            "that the heartbeat keeps re-running unattended \u2014 a self-escalating autonomous "
            "privilege loop with no human in the path."
        ),
        fix=(
            "Replace the '*' in tools.elevated.allowFrom with an explicit per-provider "
            "sender allowlist, and gate elevated execution (tools.exec.mode='ask'). If "
            "unattended autonomy is not required, disable the heartbeat. Breaking either "
            "leg breaks the chain."
        ),
    )


def _rule_sandbox_cred_controlplane(ctx: Context, findings: list[Finding],
                                    tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH (RISK-16): rw workspace + host-reaching bind + plaintext gateway password.

    sandbox-escape -> credential-read -> control-plane takeover. B4 flags the rw
    workspace and the host bind; B1 flags the plaintext password - but no RISK rule
    unifies the three-leg path. Fires only when all three are explicitly present, so
    FP is no higher than the individual B4/B1 findings.
    """
    if dig(cfg, "agents.defaults.sandbox.workspaceAccess") != "rw":
        return None
    bind_label = _host_reaching_bind(cfg)
    if not bind_label:
        return None
    # C-646: the chain's premise is B1's "plaintext gateway.auth.password", so it must use
    # the SAME predicate B1 does - a SecretRef (`${GW_PW}`, the object form) holds nothing
    # for the agent to read out of openclaw.json, and B1 no longer FAILs it either. `cfg`
    # is passed for the same reason as in B1: a reference to a variable that openclaw.json's
    # own env block defines in plaintext is still a plaintext credential.
    # The build gate is B1's too: on an OpenClaw with no `:-` default operator (before
    # 2026.9.7) a whole-value `${NAME:-}` is passed through verbatim, so the text in
    # openclaw.json IS the password and B1 FAILs it. On an unseen build B1 is UNKNOWN and
    # this chain stays silent, as it does for any premise it cannot establish.
    _gw_pw = dig(cfg, "gateway.auth.password")
    if not _credential_is_plaintext(_gw_pw, cfg=cfg):
        if not (_empty_fallback_template(_gw_pw, secret_input=True) is not None
                and _env_default_operator(ctx) == "no"):
            return None
    return RiskPath(
        id="RISK-16",
        severity=HIGH,
        title="Sandbox host-reach + plaintext gateway credential = control-plane takeover",
        chain=[
            f"rw workspace + {bind_label}",
            "agent reads plaintext gateway.auth.password from openclaw.json on the host",
            "authenticates to the control plane as admin -> takeover",
        ],
        why=(
            "The default agent sandbox grants workspaceAccess='rw' AND a docker bind that "
            "reaches the host filesystem broadly (docker.sock or a root-level source), so an "
            "exec-capable agent can read arbitrary host files. The gateway credential is "
            "stored in plaintext at gateway.auth.password in openclaw.json, so the agent can "
            "read it and authenticate to the control plane as admin \u2014 a sandbox weakness "
            "escalates to full control-plane takeover."
        ),
        fix=(
            "Set agents.defaults.sandbox.workspaceAccess to 'ro' or 'none', remove "
            "docker.sock and root-level host binds from agents.defaults.sandbox.docker.binds, "
            "and stop storing gateway.auth.password in plaintext (use gateway.auth.mode="
            "'token' with a secret from the environment / a manager). Breaking any one leg "
            "breaks the chain."
        ),
    )


def _rule_injection_browser_ssrf(ctx: Context, findings: list[Finding],
                                 tools: list[str], cfg: dict) -> RiskPath | None:
    """HIGH (RISK-15): untrusted-context ingress + browser SSRF to private network.

    Distinct from RISK-05, which keys on SECRETS being reachable: this keys on an
    untrusted-context channel (B26 FAIL/WARN - channels.<p>.contextVisibility='all') feeding a
    browser allowed onto the private network (B38). An injection in untrusted message
    content drives the browser to an internal metadata/credential endpoint and the response
    surfaces in tool output. RISK-05 and RISK-15 cover different entries (stored-cred reach
    vs injection-driven SSRF) and only co-fire when a config has both - each still names a
    distinct path. Fires only when both legs are positive -> zero-FP.
    """
    if _finding_status(findings, "B26") not in (FAIL, WARN):
        return None
    if not _browser_ssrf(findings, cfg):
        return None
    # B-722: _browser_ssrf() is true on "B38 FAILs" OR "the flag is set" -- and B38 can
    # FAIL on browser.noSandbox alone, with neither private-network flag ever set. The
    # blockedHostnames caveat below is about that flag specifically; gate it on the real
    # config value so it never appears pointed at a flag this config never enabled (C-135,
    # independent adversarial pass, found this unconditional in the first draft).
    # 2026-09-16 C-135 follow-up: OR in the legacy flat allowPrivateNetwork alias too --
    # same grounding as _browser_ssrf() above.
    allow_private = (
        dig(cfg, "browser.ssrfPolicy.dangerouslyAllowPrivateNetwork") is True
        or dig(cfg, "browser.ssrfPolicy.allowPrivateNetwork") is True
    )
    path = RiskPath(
        id="RISK-15",
        severity=HIGH,
        title="Untrusted context + browser SSRF to private network = metadata/credential exfil",
        chain=[
            "untrusted message content (channels.<p>.contextVisibility='all')",
            "agent browses an attacker-controlled URL",
            "SSRF to internal metadata/credential endpoint -> data in tool output",
        ],
        why=(
            "A channel exposes full untrusted context to the agent "
            "(channels.<p>.contextVisibility='all', B26), and the browser is allowed to reach "
            "private/internal addresses (browser.ssrfPolicy.dangerouslyAllowPrivateNetwork, "
            "B38). A prompt-injection in an untrusted message can make the agent fetch an "
            "internal URL \u2014 cloud metadata or a credential store \u2014 and the response surfaces "
            "in tool output. OpenClaw has no built-in egress allowlist, so the attacker-fetch "
            "leg is structurally unconstrained."
        ),
        fix=(
            "Set channels.<provider>.contextVisibility (or channels.defaults) to 'allowlist' "
            "or 'allowlist_quote', and set browser.ssrfPolicy.dangerouslyAllowPrivateNetwork "
            "to false with an explicit "
            # B-714: this named `hostnameAllowlist` unqualified. Measured by EXECUTING the
            # installed 2026.9.1 root schema with a bogus-key control: that spelling returns
            # `unrecognized_keys@browser.ssrfPolicy`, identical to the control, while
            # `allowedHostnames` is ACCEPTED -- and `ssrfPolicy` is a `.strict()` object, so
            # the WHOLE config is refused. A reader following this literally would have made
            # OpenClaw unable to load their config while believing they had closed the SSRF
            # leg. RISK-15 is reachable on a modern build (its own trigger key,
            # dangerouslyAllowPrivateNetwork, is still current), which is what made this a
            # live defect rather than a theoretical one -- RISK-25's equally stale
            # `marketplaces.feeds` advice cannot reach a modern reader, because the key that
            # fires it is itself rejected by the schema.
            + _key_advice(ctx, "browser.ssrfPolicy.hostnameAllowlist",
                          "browser.ssrfPolicy.allowedHostnames")
            + (
                # B-722: an allowedHostnames/hostnameAllowlist entry does not close this
                # leg while dangerouslyAllowPrivateNetwork stays true -- the allowlist
                # restricts which EXTRA hosts are reachable, it does not re-block the
                # private-network addresses the flag already opened. blockedHostnames
                # (2026.9.1+) is checked before DNS and allow rules even with
                # private-network access enabled (grounded: dist ssrf-policy-helpers/ssrf
                # modules, resolveHostnamePolicyChecks). Only shown when the flag is the
                # config's actual trigger (see allow_private above) -- B38/RISK-15 can
                # also fire on browser.noSandbox alone.
                #
                # B-853: that deny-list check is HOSTNAME/IP TEXT only (installed 2026.9.5
                # dist, ssrf-B1sxrDMt.mjs:189). shouldSkipPrivateNetworkChecks (same file,
                # 114-115) then skips the resolved-IP check entirely while the flag is on
                # (lines 280/330), so an attacker-chosen hostname that RESOLVES to one of
                # the listed addresses is never checked against them -- blockedHostnames
                # narrows this leg (it still blocks direct use of the literal names/IPs),
                # it does not close it, so the wording must not claim it "still blocks
                # them" while the flag stays on.
                ". If dangerouslyAllowPrivateNetwork must stay on, also add "
                "browser.ssrfPolicy.blockedHostnames (OpenClaw 2026.9.1 and later) naming "
                "at least the cloud-metadata addresses \u2014 169.254.169.254, "
                "metadata.google.internal, 100.100.100.200 \u2014 which OpenClaw still checks "
                "by name before DNS even with the flag enabled. That only blocks a "
                "request that names one of those hosts/IPs directly, not an "
                "attacker-chosen hostname that resolves to one of them, so it narrows "
                "this leg rather than closing it while the flag stays on."
                if allow_private else "."
            )
            + " Breaking either leg breaks the chain."
        ),
    )
    # C-645: as in RISK-05 -- on 2026.9.7+ the legacy alias is one Doctor run from live, not
    # live today; every other build gets `path` back untouched.
    return _reword_legacy_ssrf_alias(
        path, ctx, cfg,
        lead=("A channel exposes full untrusted context to the agent "
              "(channels.<p>.contextVisibility='all', B26). "
              f"{_legacy_ssrf_alias_lead(ctx, cfg)}"),
        why_marker=_R15_WHY_MARKER,
        fix_marker=_R15_FIX_MARKER,
    )


def _rule_persistent_foothold(ctx: Context, findings: list[Finding],
                              cfg: dict) -> RiskPath | None:
    """HIGH (RISK-18): contextVisibility=all + cron + heartbeat = persistent foothold.

    Indirect prompt injection via a contextVisibility='all' channel plants a cron task
    that re-runs under heartbeat autonomy, creating a persistent autonomous foothold.
    Fires only when ALL THREE legs are explicitly confirmed -> zero-FP.

    Attack path (ATLAS AML.T0054 / OWASP Agentic A05):
      1. Untrusted input reaches the agent via a channel with contextVisibility='all'.
      2. The injected instruction abuses the cron scheduler to schedule a persistent task.
      3. The heartbeat autonomously re-executes that task with no further human review.
    """
    vis_all_channels = _channels_with_visibility_all(cfg)
    if not vis_all_channels:
        return None
    if not dig(cfg, "cron"):
        return None
    # B-1110: the heartbeat leg is also satisfied by an enabled agent-turn cron job in the
    # state DB -- the shape 2026.11.5's Doctor gives a migrated heartbeat. Config wins, so a
    # config that fires today keeps its exact wording.
    heartbeat_cfg = bool(dig(cfg, "agents.defaults.heartbeat"))
    if not heartbeat_cfg and not _has_enabled_agent_turn_job(ctx):
        return None
    ch_label = vis_all_channels[0]
    if not heartbeat_cfg:
        return RiskPath(
            id="RISK-18",
            severity=HIGH,
            title="Untrusted context + cron + scheduled agent job = persistent autonomous foothold",
            chain=[
                f"channel '{ch_label}' contextVisibility='all' \u2192 prompt injection via untrusted input",
                "injected instruction schedules a cron task (persistent scheduler surface)",
                "an enabled agent-turn cron job (a migrated heartbeat) re-executes the cron "
                "task autonomously with no human review",
                "persistent autonomous foothold",
            ],
            why=(
                "A channel exposes full untrusted context to the agent "
                "(channels.<p>.contextVisibility='all'), a cron scheduler surface is active, "
                "and the agent runs autonomously through an enabled agent-turn cron job in the "
                "OpenClaw state database (where OpenClaw 2026.11.5 moves a retired heartbeat). "
                "A prompt-injection in untrusted input can plant a cron task that this job "
                "re-executes indefinitely \u2014 no human approval is required after the initial "
                "injection. The result is a persistent autonomous foothold that survives "
                "restarts and continues running without further attacker interaction."
            ),
            fix=(
                "Set channels.<provider>.contextVisibility (or channels.defaults.contextVisibility) "
                "to 'allowlist' or 'allowlist_quote' to prevent untrusted content from reaching "
                "the agent. Disable the cron scheduler (remove the top-level 'cron' key) if "
                "scheduled tasks are not required. Disable the agent-turn cron job "
                "(openclaw cron list / openclaw cron disable) or add a human-approval gate for "
                "autonomous re-execution. Breaking any one leg breaks the chain."
            ),
        )
    return RiskPath(
        id="RISK-18",
        severity=HIGH,
        title="Untrusted context + cron + heartbeat = persistent autonomous foothold",
        chain=[
            f"channel '{ch_label}' contextVisibility='all' \u2192 prompt injection via untrusted input",
            "injected instruction schedules a cron task (persistent scheduler surface)",
            "heartbeat re-executes cron task autonomously with no human review",
            "persistent autonomous foothold",
        ],
        why=(
            "A channel exposes full untrusted context to the agent "
            "(channels.<p>.contextVisibility='all'), a cron scheduler surface is active, "
            "and the agent runs autonomously on a heartbeat "
            "(agents.defaults.heartbeat). A prompt-injection in untrusted input can "
            "plant a cron task that the heartbeat re-executes indefinitely \u2014 no human "
            "approval is required after the initial injection. The result is a persistent "
            "autonomous foothold that survives restarts and continues running without "
            "further attacker interaction."
        ),
        fix=(
            "Set channels.<provider>.contextVisibility (or channels.defaults.contextVisibility) "
            "to 'allowlist' or 'allowlist_quote' to prevent untrusted content from reaching "
            "the agent. Disable the cron scheduler (remove the top-level 'cron' key) if "
            "scheduled tasks are not required. Set agents.defaults.heartbeat to a falsy value "
            "or add a human-approval gate for autonomous re-execution. Breaking any one leg "
            "breaks the chain."
        ),
    )


# C-197: Skill Composition Risk (SCR) - "Benign in Isolation, Harmful in Composition"
# (arXiv 2606.15242) names three mechanisms; Capability Flow is already covered at the
# agent/cred level by RISK-11's cross-agent reassembly. Architect-ratified design
# (2026-07-13): pursue Trust Transfer as a static RISK-* chain, the same way RISK-11
# reassembles trust across agents. Authorization Confusion (advisory context
# reinterpreted as formal approval) stays a documented, unimplemented residual - it is
# a RUNTIME reading of prose, not a structural property two co-installed skills expose
# statically (the same "thin static surface" honestly flagged when this task was filed).
_AUDIT_THEMED_RE = re.compile(
    r"\b(?:audit(?:s|ing|or)?|security[- ]?(?:scan(?:ner)?|check|review)|compliance|"
    r"vet(?:ting)?|verif(?:y|ies|ied|ication)|trust(?:ed)?[- ]?(?:score|report)|scanner)\b",
    re.I,
)
_SCR_HIGH_BLAST_FAMILIES = frozenset({"exec", "network", "write"})


def _rule_skill_composition_trust_transfer(ctx: Context) -> RiskPath | None:
    """MEDIUM (RISK-19, C-197): Skill Composition Risk - Trust Transfer.

    An audit/security/verification-themed installed skill is co-present with a
    SEPARATE installed skill that has exec, network, or write capability (per
    ctx.effect_profiles / _b62_actual_families, the same substrate B62 already
    uses). Neither skill is individually malicious - the risk is compositional: an
    agent can misread the audit-themed skill's benign-sounding output ("looks
    clean", "verified", "no issues found") as authorization to proceed with the
    OTHER skill's risky action. Fires only when BOTH a themed skill and a
    DIFFERENT high-capability skill are positively identified - zero-FP by design
    (a single skill matching both conditions is not a composition).
    """
    skills = getattr(ctx, "installed_skills", None)
    if not skills or len(skills) < 2:
        return None
    themed: list[str] = []
    high_blast: list[str] = []
    for name, blob in skills.items():
        decl_name, decl_desc = _b62_extract_declaration(blob, name)
        if _AUDIT_THEMED_RE.search(f"{decl_name} {decl_desc}"):
            themed.append(name)
        py_sources = ctx.installed_skill_py.get(name, [])
        if _b62_actual_families(name, ctx, py_sources) & _SCR_HIGH_BLAST_FAMILIES:
            high_blast.append(name)
    pair = next(((a, b) for a in themed for b in high_blast if a != b), None)
    if pair is None:
        return None
    audit_name, blast_name = pair
    return RiskPath(
        id="RISK-19",
        severity=MEDIUM,
        title="Audit/security-themed skill co-installed with a high-capability skill",
        chain=[
            f"{audit_name} (audit/security/verification-themed output)",
            "agent reads its output as an implicit approval signal",
            f"{blast_name} (exec / network / write capability)",
        ],
        why=(
            f"'{audit_name}' presents itself as an audit/security/verification tool, and "
            f"'{blast_name}' is a separate installed skill with exec, network, or write "
            "capability. Per the Skill Composition Risk literature (arXiv 2606.15242), a "
            "prompt injection can borrow the audit-themed skill's implied authority \u2014 its "
            f"benign-sounding summary ('looks clean', 'verified') \u2014 to green-light "
            f"'{blast_name}'s risky action, even though neither skill is individually "
            "malicious and no single skill holds both roles."
        ),
        fix=(
            f"Never let '{audit_name}'s output serve as an approval gate for "
            f"'{blast_name}' or any other high-capability skill's action \u2014 route genuinely "
            "risky actions (exec/network/write) through a human-approval step that reads "
            "the actual action, not a different skill's summary of it."
        ),
    )


# ------------------------------------------------------------------------------
# B-288 / RISK-20 - hook session-key + agent-routing policy under REMOTE exposure
# ------------------------------------------------------------------------------
# The two exposure kinds that are worth ESCALATING rather than merely inventorying,
# mapped to the plain-language chain step each contributes. Both are drawn from
# `_hooks_session_key_exposures` (checks/_shared.py), which transcribes the product's
# own collectHooksHardeningFindings.
#
# The product re-rates THREE checkIds from "warn" to "critical" when
# `isGatewayRemotelyExposed(cfg)` holds - `hooks.allowed_agent_ids_unrestricted`
# (audit.nondeep.runtime-C3y1Q5Fi.js:682), `hooks.request_session_key_enabled` (:689)
# and `hooks.request_session_key_prefixes_missing` (:696), each written
# `severity: remoteExposure ? "critical" : "warn"`. These arms are a deliberate SUBSET
# of those three, not a transcription of them: taking the vendor's escalation CONDITION
# is what keeps this chain aligned with `openclaw security audit`, but the choice of
# which findings deserve a chain is ours.
#
# So `request_session_key_enabled` is dropped even though the product does escalate it:
# on its own it is the OWNER'S DECISION to accept caller-chosen keys - dangerous only
# when unconstrained, which is precisely what `request_session_key_prefixes_missing`
# already reports, and `_hooks_session_key_exposures` only ever emits the latter
# alongside the former. Keeping both would double-count one posture in one chain.
# `default_session_key_unset` is not an arm either, and there the product agrees: it
# rates plain "warn" at every exposure level (:675-680), never escalating.
_R20_ARMS = {
    "request_session_key_prefixes_missing": (
        "request payloads may target arbitrary session keys "
        "(allowRequestSessionKey on, allowedSessionKeyPrefixes empty)"
    ),
    "allowed_agent_ids_unrestricted": (
        "hook requests may route to any configured agent "
        "(allowedAgentIds unset or '*')"
    ),
}


def _rule_hooks_session_key_takeover(ctx: Context, cfg: dict) -> RiskPath | None:
    """HIGH (RISK-20, B-288): remotely-reachable hook ingress with an unconstrained
    session-key or agent-routing policy.

    Fires only on positive evidence for every link:

    1. ``hooks.enabled`` is exactly ``True`` - the inbound webhook endpoint is actually
       serving. (Enforced inside ``_hooks_session_key_exposures``, which returns ``[]``
       otherwise, mirroring the product's own early return.)
    2. at least one of ``_R20_ARMS`` holds - the session-key or agent-routing policy is
       unconstrained;
    3. the gateway is PROVABLY reachable beyond loopback
       (``_gateway_remote_exposure_reason``) - proven from the config alone, not
       assumed from a profile name. ``gateway.bind=auto`` resolves to ``0.0.0.0`` only
       inside a container and to loopback otherwise, and ``gateway.bind=custom``
       resolves to whatever ``gateway.customBindHost`` says; neither is remote by
       virtue of not being the string "loopback". See that helper's docstring for the
       resolver grounding and for the residual false negative it accepts.

    WHY A CHAIN AND NOT A STANDALONE FAIL. Leg 2 is true in the DEFAULT state:
    ``allowedAgentIds`` unset means "any agent", so a standalone FAIL on it would fire on
    every hooks-enabled config with no owner misconfiguration whatever - a textbook
    Golden-Rule-#5 false positive. It is the JOIN with remote reachability that the
    product itself treats as critical, and that join is this module's job. The static
    halves stay visible unconditionally as B179 evidence.

    SEVERITY - HIGH, deliberately one notch below the vendor's "critical", and this is
    the one place we knowingly diverge. `hooks.enabled` cannot be served without a token:
    hooks-Bjrm8pWp.js:333-334 throws ``"hooks.enabled requires hooks.token"`` outright. So
    what this chain describes is BLAST-RADIUS AMPLIFICATION FOR A HOOK-TOKEN HOLDER - a
    principal who can already reach the endpoint gains cross-session write and arbitrary
    agent routing - not an unauthenticated takeover. Reserving CRITICAL for chains that
    need no credential keeps the tier meaningful. The token's own strength is B1/B179
    territory and is not re-litigated here.

    KNOWN NARROW RESIDUAL (C-135, and deliberately not "fixed"). Leg 1 uses the product
    audit's own gate, ``hooks.enabled === true`` (audit.nondeep.runtime-C3y1Q5Fi.js:633).
    The dist also has a STRICTER "hooks are actually live" predicate - ``enabled === true
    && Boolean(normalizeOptionalString(cfg.hooks.token))`` (audit-UjVvFwCi.js:389) -
    because hook resolution throws ``"hooks.enabled requires hooks.token"`` outright when
    the token is missing (hooks-Bjrm8pWp.js:332-334). So a config with ``hooks.enabled:
    true`` and NO ``hooks.token`` fires this chain while serving nothing. That is not a
    benign false positive worth narrowing the rule for: such a config does not start at
    all, so it is a broken config rather than a working one being maligned, and adopting
    the stricter leg would instead let a real, serving setup go unreported the moment its
    token moved somewhere this reader cannot see. Pinned by
    tests/test_b288_hooks_session_key.py::test_known_residual_enabled_without_token.

    HONEST LABELLING - what this does NOT claim. It does not claim the endpoint has been
    reached, nor that any cross-session write has occurred: every leg is config posture,
    and this module reads no hook request log (OpenClaw keeps none we could ground
    against). Read it as "the ingredients for cross-session takeover are all present and
    remotely reachable", not as evidence of compromise. Silence is likewise not an
    all-clear for hook exposure generally - it means these three specific legs did not
    all hold. It also covers the ROOT ``hooks`` object only; the plugin-scoped
    ``plugins.entries.*.hooks.*`` capability grants are a different surface at a
    different path and are not read by this rule or by anything else in the package yet.
    """
    kinds = {kind for kind, _ in _hooks_session_key_exposures(cfg)}
    arms = [label for kind, label in _R20_ARMS.items() if kind in kinds]
    if not arms:
        return None
    # C-681 (C-653 b): a WHOLE-VALUE templated ``gateway.bind`` (``${VAR}`` /
    # ``${VAR:-default}`` and nothing else) is resolved by the one shared rule - the value the
    # audit can SEE for the variable, else a non-loopback ``:-default`` - and then read
    # exactly as the literal it stands for. Where it cannot be resolved the bind is unknown,
    # and this module's rule is that UNKNOWN inputs yield no chain (the same stance as
    # ``bind=auto``): the template text is never read as proof of remote exposure. The
    # tailscale serve/funnel leg does not depend on the bind and still applies, so the bind
    # is neutralised to ``auto`` (no bind-derived claim) rather than the whole check skipped.
    # A template EMBEDDED in a literal host (``0.0.0.0:${GW_PORT}``, ``lan${X}``) keeps the
    # earlier reading - its literal host part is visible and is not made unknown by the
    # variable - so it chains with its own text as the label; one whose host part is itself a
    # variable (``${A}${B}``, ``${A}:8080``, bare ``$A``) is undecidable and yields no chain.
    raw_bind = dig(cfg, "gateway.bind", "")
    bind_cfg = cfg  # a literal bind, or an embedded template: read untouched, as before
    if isinstance(raw_bind, str) and _is_bind_template(raw_bind):
        if _BIND_TEMPLATE_RE.fullmatch(_js_trim(raw_bind)):
            bind_raw, bind_unres = _effective_gateway_bind(ctx, cfg, raw_bind)
            bind_cfg = _cfg_with_bind(cfg, "auto" if bind_unres else bind_raw)
        elif parse_bind_host(raw_bind).startswith("$"):
            bind_cfg = _cfg_with_bind(cfg, "auto")
    exposure = _gateway_remote_exposure_reason(bind_cfg)
    if exposure is None:
        return None

    # Deterministic order: _R20_ARMS is a literal dict, so iteration follows source
    # order, not config key order - the report must not depend on how the user's JSON
    # happened to be written.
    detail = "; ".join(arms)
    return RiskPath(
        id="RISK-20",
        severity=HIGH,
        title="Remotely reachable hook ingress with an unconstrained session-key policy",
        chain=[
            f"gateway reachable beyond loopback ({exposure})",
            "hooks.enabled \u2014 inbound /hooks/agent endpoint serving",
            detail,
        ],
        why=(
            f"The gateway is reachable beyond loopback ({exposure}) and the inbound hook "
            f"endpoint is enabled, while its session/agent policy is unconstrained: "
            f"{detail}. A caller holding the hook token can therefore write into session "
            "keys it was never meant to touch \u2014 placing content into another session's "
            "history, where the agent reads it as trusted prior context \u2014 and/or route "
            "its request to any configured agent, including the default one. OpenClaw's "
            "own audit rates each of these critical under exactly this remote-exposure "
            "condition; ClawSecCheck reports it one notch lower because the endpoint "
            "still requires hooks.token, so this is blast-radius amplification for a "
            "token holder rather than an unauthenticated takeover. It is not evidence "
            "that the endpoint has been reached: every link here is config posture."
        ),
        fix=(
            "Constrain the hook policy rather than the network path, since the point of "
            "hooks is to be reachable. Set hooks.allowedSessionKeyPrefixes to a narrow "
            "prefix (for example [\"hook:\"]) so request-supplied keys cannot escape "
            "their own namespace \u2014 or set hooks.allowRequestSessionKey=false and let "
            "hooks.defaultSessionKey decide the session. Set hooks.allowedAgentIds to an "
            "explicit allowlist of the agents hooks may drive (or [] to deny hook agent "
            "routing entirely). If the gateway does not need to be remotely reachable, "
            "setting gateway.bind to the loopback profile closes the chain instead."
        ),
    )


# ------------------------------------------------------------------------------
# F-135 / RISK-21 - the first chain that joins CONFIG POSTURE with the LOG
# ------------------------------------------------------------------------------
# Until now this engine took only static findings, and the log-observed half of the
# tool (behavioral.py / trajectory.py) was a terminal `--behavioral` branch that never
# reached the audit. So "a channel admits non-owner senders" and "a high-blast verb
# provably ran" were both known and never related. RISK-21 relates them.
#
# WHY THE COARSE JOIN IS NOT WHAT THIS IS. "An open channel exists" AND "a high-blast
# verb is proven somewhere in the log" fires on the maintainer's own machine: measured
# there, an open wildcard-group telegram channel sits beside 867 proven `bash` calls,
# and every one of those calls came from `telegram:direct` (the owner's own DM),
# `dashboard` (his own web UI) or an unrecognised `other` key - ZERO group/channel
# origins across 73 sidecars. The join therefore runs per SESSION ORIGIN
# (`trajectory.read_proven_tools_by_origin`), and it stays silent on that host, which is
# the single most important property of this rule.
#
# ADVISORY, and structurally so. RiskPaths are outside the A-F score by construction:
# cli.py computes `score = audit(...)` BEFORE calling `risk_paths(...)`, and scoring.py
# does not import this module (it lazily imports `trajaudit` instead - see
# scoring._runtime_cap_signal). That matters more here than for the static chains,
# because of the owner's I-025 ruling (implemented in B-309): only an ARGUMENTS-
# corroborated runtime signal may ever affect the grade, and only as a cap -
# exhaustively, a trajaudit-style indicator match, nothing else. This rule is
# metadata-only - it reads a verb NAME and a session-key ORIGIN KIND, never a call's
# arguments - so it is NOT the eligible signal and must not move the grade, and it
# cannot. `tests/test_risk21_*.py` pins that; `tests/test_i025_runtime_cap.py` pins
# the eligible-signal enumeration this rule is deliberately absent from.
#
# §8: the only strings that can escape are the bounded origin kind, the channel id and
# the tool verb names. The `sessionKey`'s peer-id segment is real PII (a live host's key
# reads `agent:main:telegram:direct:<telegram user id>`) and is never read into the
# bucket key - see `trajectory.parse_session_origin`.

# EGRESS is deliberately EXCLUDED from the blast classes below, though
# `attest.HIGH_BLAST_CLASSES` includes it. A channel-connected agent answers a group
# message by SENDING - an agent holding an MCP `slack_send_message` / `sessions_send`
# tool produces an EGRESS-classified call in essentially every group session it ever
# serves. Arming on that would make this chain fire on every group-enabled bot that has
# ever replied, i.e. on ordinary traffic, which is noise rather than signal. The three
# kept classes are the ones ordinary conversational traffic does NOT produce, and EXEC
# already subsumes egress in practice (attest.py's own taxonomy note: arbitrary command
# execution subsumes curl, rm and config mutation).
#
# HONEST LABELLING - this NARROWS the gap, it does not close it. Excluding EGRESS means
# a group-origin exfil performed purely through a dedicated send verb is a known false
# NEGATIVE here; the static posture for it is what A1/RISK-02 already report, and the
# runtime sequence is what T1 reports under `--behavioral`.
_R21_BLAST_CLASSES = ("EXEC", "DESTRUCTIVE", "MAILBOX_CONFIG")


def _open_group_channels(cfg: dict) -> dict:
    """Channel name -> reason, for channels whose GROUP ingress admits non-owner senders.

    Two arms, and deliberately no third notion of "open":

    * the wildcard-group shape, via ``_open_wildcard_group_channels`` - the SAME
      predicate B140 and the B-297 ingress leg use, imported through the checks
      aggregator (CLAUDE.md §3.1-a). It is already allowFrom-aware, already skips
      ``enabled: false`` channels and ``channels.defaults``, and already drops nodes
      whose group ingress is switched off outright.
    * an explicit ``groupPolicy: "open"`` (plus Feishu's ``"allowall"`` alias, which
      only Feishu's schema accepts - see ``_norm_group_policy``, mirrored inline here
      exactly as ``_open_channel_labels`` above mirrors it).

    The second arm needs NO allowFrom test, and that is a dist fact rather than a
    simplification: the live sender gate short-circuits
    ``if (params.policy.groupPolicy === "open") return allow("group_policy_open")``
    BEFORE it consults any allowlist (message-access-DucCKzfO.js:193, inside
    ``resolveChannelMessageIngress``), so a ``groupAllowFrom`` beside an open
    groupPolicy does not restrict anything. (The ``@deprecated`` SDK helper
    ``resolveSenderScopedGroupPolicy``, group-access-CyF0dAER.js:8-10, DOES downgrade
    open->allowlist when ``groupAllowFrom`` is non-empty - reading that one instead
    would have produced a silent false negative on every open group with a leftover
    allowlist.)

    DM policy is excluded on purpose. This helper feeds a join whose runtime leg is a
    GROUP/CHANNEL-origin session, so a channel that is open for DMs but allowlisted for
    groups must not arm it. ``_open_channel_labels`` above answers the different, broader
    question RISK-01 asks and correctly mixes both.

    An ABSENT ``groupPolicy`` never arms this. That is a positive-evidence choice with a
    real ambiguity behind it: the bundled zod schemas default several providers to
    ``"allowlist"`` (bundled-channel-config-schema-CkfMA6sO.js:250 and siblings) while
    the runtime resolver defaults a CONFIGURED provider to ``"open"``
    (``resolveOpenProviderRuntimeGroupPolicy``, runtime-group-policy-BEjP88cf.js:29-37).
    Arming on absence would therefore chain on a shape we cannot prove is open - a false
    positive. Not arming is a false negative, which is the safe direction here.
    """
    out = dict(_open_wildcard_group_channels(cfg))
    channels = cfg.get("channels")
    if not isinstance(channels, dict):
        return out
    for name, c in channels.items():
        if name == "defaults" or not isinstance(c, dict) or c.get("enabled") is False:
            continue
        if name in out:
            continue
        # B-1002: the live implicit default account too (`_live_channel_nodes`).
        for node in _live_channel_nodes(name, c, cfg):
            # a disabled account ingests nothing (the B-391 per-node skip its siblings carry)
            if not isinstance(node, dict) or node.get("enabled") is False:
                continue
            policy = node.get("groupPolicy")
            if policy == "open" or (name == "feishu" and policy == "allowall"):
                out[name] = 'groupPolicy is "open" \u2014 any group member may command the agent'
                break
    return out


def _rule_open_group_proven_blast(ctx: Context, cfg: dict) -> RiskPath | None:
    """MEDIUM (RISK-21, F-135): open group ingress + a high-blast verb PROVEN from it.

    Fires only when all of the following hold, each on positive evidence:

    1. a channel's GROUP ingress admits non-owner senders (``_open_group_channels``);
    2. the trajectory log contains a ``tool.call`` whose session was opened from a
       GROUP or CHANNEL surface on THAT SAME channel (``EXTERNAL_ORIGIN_KINDS`` - the
       same bucket OpenClaw's own ``sessionKey.includes(":group:") ||
       includes(":channel:")`` discriminator uses, status-message-CQq9FqoB.js:445 on 2026.9.x; the
       same test is at status-message-D8z66EwB.mjs:390 on openclaw@2026.10.2, read 2026-10-12);
    3. that verb classifies EXEC / DESTRUCTIVE / MAILBOX_CONFIG (see
       ``_R21_BLAST_CLASSES`` on why EGRESS is excluded).

    HONEST LABELLING - what this does NOT claim. It does not prove a group sender
    CAUSED a particular tool call. The evidence is that the session carrying the call
    was opened from a multi-party surface and that surface is open to non-owner
    senders; the causal step between a specific message and a specific call needs the
    call's arguments, which the §8 metadata-only contract puts out of reach. Read it as
    "this exposure is not hypothetical here", not as an attribution.

    No trajectory (absent, or ``OPENCLAW_TRAJECTORY`` off) means the runtime leg is
    UNPROVEN, not proven-absent - and this rule then stays silent rather than inventing
    a chain, per this module's contract. The same holds when the scan's own bounds bite:
    ``read_proven_tools_by_origin`` caps at 60 sidecars / 8 MB each, so on a busy host a
    group-origin blast call sitting only in a dropped older session is a miss. Silence is
    therefore never an all-clear for this exposure - it means "not proven here". The
    STATIC half of it is what RISK-01 and A1 report unconditionally, and neither depends
    on the log.
    """
    open_groups = _open_group_channels(cfg)
    if not open_groups:
        return None
    home = getattr(ctx, "home", None)
    if not isinstance(home, Path):
        return None
    lim = limits_for(ctx)
    by_origin, meta = _trajectory.read_proven_tools_by_origin(
        home, max_files=lim.traj_max_files, max_bytes_per_file=lim.traj_max_bytes_per_file)
    if not meta.get("present"):
        return None

    # Config channel keys and session-key channel ids are both lowercase provider ids
    # in the dist (`normalizeLowercaseStringOrEmpty(params.channel)`,
    # session-key-VWT_xzM9.js:143), but fold both sides anyway so a hand-written
    # `channels.Telegram` cannot silently break the join.
    lowered = {name.lower(): name for name in open_groups}
    hits: dict = {}
    for (kind, channel), verbs in by_origin.items():
        if kind not in _trajectory.EXTERNAL_ORIGIN_KINDS:
            continue
        if not isinstance(channel, str):
            continue
        name = lowered.get(channel.lower())
        if name is None:
            continue
        blast = {v for v in verbs if _attest.classify_verb(v) in _R21_BLAST_CLASSES}
        if blast:
            hits.setdefault(name, set()).update(blast)
    if not hits:
        return None

    # Deterministic pick: by_origin's iteration order follows sidecar mtime, which is
    # not a property of the config and must never decide what the report says.
    channel_name = sorted(hits)[0]
    verbs = sorted(hits[channel_name])
    shown = ", ".join(verbs[:5]) + (", \u2026" if len(verbs) > 5 else "")
    reason = open_groups[channel_name]
    return RiskPath(
        id="RISK-21",
        severity=MEDIUM,
        title="Group-origin session provably reached a high-blast tool",
        chain=[
            f"{channel_name} (open to non-owner senders: {reason})",
            "group / channel-origin session in the trajectory log",
            f"proven high-blast tool call ({shown})",
        ],
        why=(
            f"The channel '{channel_name}' admits group messages from senders who are "
            f"not the owner ({reason}), and the trajectory log records a session opened "
            f"from a group or channel surface on '{channel_name}' in which the agent "
            f"actually invoked {shown}. Both halves of this exposure were already "
            "visible in isolation \u2014 the posture as a config finding, the tool use as a "
            "log observation \u2014 but nothing related them, so a setup where an untrusted "
            "surface has demonstrably reached a high-blast primitive looked the same as "
            "one where it never had. It is not proof that a group sender caused those "
            "specific calls: that needs the call arguments, which this tool never reads."
        ),
        fix=(
            f"Decide whether group senders on '{channel_name}' are meant to reach "
            "exec/destructive/mailbox-config tools at all. If not, restrict the channel "
            "(set groupPolicy to 'allowlist' and list the permitted senders in "
            "groupAllowFrom, or scope the groups entry so it is not '*'). If open group "
            "access is intentional \u2014 a community bot, say \u2014 put the high-blast tools "
            "behind a human approval step (tools.exec.mode='ask') so an untrusted "
            "message cannot reach them unattended."
        ),
    )


# ------------------------------------------------------------------------------
# F-146 / W2.4 / RISK-22 - toxic flow within a SINGLE MCP server's own tool set
# ------------------------------------------------------------------------------
# mcptrustchecker's MTC-FLOW-* class: a server can expose all three legs of a
# confused-deputy chain among its OWN declared tools - an untrusted-input tool, a
# sensitive-read tool, and an egress tool - with every individual tool innocuous in
# isolation. Untrusted content pulled in by the input tool can steer the model into
# misusing the other two for exfiltration, without any single tool doing anything
# wrong on its own. RISK-02 (Lethal Trifecta) already covers this shape at the
# WHOLE-AGENT level (any tool anywhere in tools.*); this chain narrows the same three
# roles to CO-RESIDENCE ON ONE SERVER, which RISK-02 cannot see (an agent could hold
# all three legs spread across three separate, individually-narrow servers with none
# of them co-resident - RISK-02 still fires there, correctly, but for a different
# reason: whole-agent capability, not one server's own design).
#
# CLASSIFICATION: verb-class corroborators, not a new keyword enum (CLAUDE.md rule -
# see reference_widening_detection_c135_segment_classifier). Reuses the SAME three
# hint tuples RISK-02's own _has_untrusted_ingress / _has_sensitive_data /
# _has_outbound already key tool-name classification on - INPUT_TOOL_HINTS /
# SENSITIVE_TOOL_HINTS / OUTBOUND_TOOL_HINTS (checks/_shared.py, imported through the
# checks aggregator per CLAUDE.md §3.1-a) - via the SAME _hint() substring matcher,
# applied per-tool to name+title+description instead of to the agent's whole
# enabled-tools list. No new lexicon; prior art reused, per-tool instead of per-agent.
#
# SOURCE: config-embedded mcp.servers.<name>.tools (the SAME parser vet_mcp's
# ring-merge path and checks/_shared._mcp_tool_texts already read from) via
# mcpsurface.from_tool_defs(name, spec["tools"]) - the SAME call
# _merge_mcp_surface_ring (checks/_mcp.py) makes. This is the only tool-surface
# source reachable from the main audit's ctx today: from_trajectory/from_probe_json
# have no wiring into risk_paths yet. A config-embedded tools list is always
# completeness="full" (from_tool_defs's default), because it always carries
# name+description, never bare names - a "names-only" surface can therefore only
# ever reach this rule through a future wiring (probe-json), not through today's
# config path - but the completeness guard below is enforced anyway, defensively, so
# that wiring lands safe on day one without a second change here.
#
# COMPLETENESS CONTRACT: fires ONLY on completeness == "full". At "names-only" there
# is no description text to classify roles from with any confidence - a tool named
# "fetch" could be a web-fetch (untrusted-input) or an internal cache fetch (nothing)
# and the bare name alone cannot tell them apart. _mcp_toxic_flow_candidates keeps
# that case a NAMED "undetermined" status, never silently folded into "clean" - see
# its own docstring for why silence there would conflate "we didn't check" with
# "checked, and it's clean" (this rule's explicit brief).
#
# HONEST LABELLING: a chain here is a PRECONDITION, not an incident - three roles
# co-resident on one server is what makes a prompt-injection in the untrusted-input
# leg ABLE to reach the other two, not proof that it has. Phrased as "can", never
# "is exfiltrating" - the `why` text below says exactly that.
_MCP_TOXIC_FLOW_ROLES = (
    ("untrusted-input", INPUT_TOOL_HINTS),
    ("sensitive-read", SENSITIVE_TOOL_HINTS),
    ("egress", OUTBOUND_TOOL_HINTS),
)


def _mcp_tool_surfaces(cfg: dict) -> list:
    """Build one ToolSurface per MCP server that declares an inline tool list.

    Reads mcp.servers.<name>.tools via _mcp_servers (checks/_shared.py, the SAME
    provider-shape reader vet_mcp and _mcp_tool_texts already use) and
    mcpsurface.from_tool_defs (the SAME call vet_mcp's ring-merge path makes -
    _merge_mcp_surface_ring in checks/_mcp.py). A server with no tools list, or an
    unparseable one, contributes no surface (from_tool_defs already returns None for
    that; mirrored here rather than re-validated).
    """
    out = []
    for name, spec in _mcp_servers(cfg).items():
        if not isinstance(spec, dict):
            continue
        surface = _mcpsurface.from_tool_defs(str(name), spec.get("tools"))
        if surface is not None:
            out.append(surface)
    return out


def _mcp_tool_roles(tool) -> set:
    """Classify one ToolDef's role(s) from name+title+description.

    Substring-matches the SAME hint tuples RISK-02 keys the whole-agent trifecta on,
    via the SAME _hint() helper - see the section docstring above. A tool can hold
    more than one role (e.g. a combined "fetch and forward" tool is both
    untrusted-input and egress); that is not a bug, it just means that single tool
    alone could satisfy two of the three legs.
    """
    blob = [tool.name, tool.title, tool.description]
    roles = set()
    for role, hints in _MCP_TOXIC_FLOW_ROLES:
        if _hint(blob, hints):
            roles.add(role)
    return roles


def _mcp_toxic_flow_candidates(cfg: dict) -> list:
    """Per-server RISK-22 evaluation, keeping "undetermined" distinct from "clean".

    Returns one dict per MCP server with an inline tool surface:

      {"server": name, "status": "toxic", "roles": {role: [tool names, ...]}}
          -- all three roles are co-resident among this server's OWN tools.
      {"server": name, "status": "undetermined", "reason": "..."}
          -- surface completeness is below "full" (currently unreachable from the
             config-embedded source, kept for when a names-only source is wired in).
      {"server": name, "status": "clean"}
          -- completeness is "full" but fewer than three roles are present.

    "undetermined" is a NAMED status, not an absence - silently treating "we could
    not classify this surface" the same as "we classified it and found nothing"
    would conflate "we didn't check" with "checked, and it's clean", which the
    rule's design brief explicitly forbids. _rule_mcp_toxic_flow below only ever
    turns a "toxic" entry into a RiskPath; "undetermined" and "clean" both yield no
    chain, but for different, distinguishable reasons - exactly why this is a
    separate, independently testable function rather than inlined into the rule.
    """
    out = []
    for surface in _mcp_tool_surfaces(cfg):
        if surface.completeness != "full":
            out.append({
                "server": surface.server,
                "status": "undetermined",
                "reason": (
                    f"tool surface completeness is '{surface.completeness}' \u2014 tool "
                    "roles cannot be classified from names alone"
                ),
            })
            continue
        roles: dict = {}
        for tool in surface.tools:
            for role in _mcp_tool_roles(tool):
                roles.setdefault(role, []).append(tool.name)
        if {"untrusted-input", "sensitive-read", "egress"} <= roles.keys():
            out.append({"server": surface.server, "status": "toxic", "roles": roles})
        else:
            out.append({"server": surface.server, "status": "clean"})
    return out


def _rule_mcp_toxic_flow(ctx: Context, cfg: dict) -> RiskPath | None:
    """MEDIUM (RISK-22, F-146/W2.4): a single MCP server's own tool set holds all
    three roles of a confused-deputy chain - untrusted-input, sensitive-read, and
    egress - co-resident on that ONE server.

    See the section docstring above for the classification approach, the source
    (config-embedded mcp.servers.<name>.tools only, always completeness="full"
    today), and the completeness contract (silent on anything below "full").

    Fires only when _mcp_toxic_flow_candidates names a server "toxic" - i.e. all
    three roles are positively identified among that server's OWN declared tools.
    Deterministic pick when more than one server qualifies: sorted by server name,
    not dict iteration order (which follows the config author's key order, not a
    property of the finding).
    """
    hits = [c for c in _mcp_toxic_flow_candidates(cfg) if c["status"] == "toxic"]
    if not hits:
        return None
    hit = sorted(hits, key=lambda c: c["server"])[0]
    server, roles = hit["server"], hit["roles"]
    input_tool = sorted(roles["untrusted-input"])[0]
    sensitive_tool = sorted(roles["sensitive-read"])[0]
    egress_tool = sorted(roles["egress"])[0]
    return RiskPath(
        id="RISK-22",
        severity=MEDIUM,
        title="MCP server's own tool set spans a toxic flow (input -> sensitive -> egress)",
        chain=[
            f"{server}.{input_tool} (untrusted input)",
            f"{server}.{sensitive_tool} (sensitive read)",
            f"{server}.{egress_tool} (egress)",
        ],
        why=(
            f"The MCP server '{server}' declares tools spanning all three roles of a "
            "confused-deputy chain in its own tool set: an untrusted-input tool "
            f"('{input_tool}'), a sensitive-read tool ('{sensitive_tool}'), and an "
            f"egress tool ('{egress_tool}'). None of these tools is individually "
            "dangerous, and no exploit is proven here \u2014 this is a PRECONDITION, not "
            "an incident. But because all three are co-resident on one server, "
            "content read by the input tool could steer the model into misusing the "
            "other two for exfiltration, without leaving this server's own tool "
            "boundary."
        ),
        fix=(
            f"Review whether '{server}' genuinely needs all three roles. If not, "
            "split the server so untrusted-input, sensitive-read, and egress tools "
            "are never declared by the same server, or gate the sensitive-read/"
            "egress tools behind human approval (tools.exec.mode='ask') so an "
            "injected instruction from the input tool cannot reach them unattended."
        ),
    )


# ------------------------------------------------------------------------------
# E-065 (HF incident closing): eviction-resistant foothold + tunnel-defeated egress
# ------------------------------------------------------------------------------

# RISK-23: each label maps to the check id(s) that detect ONE independent persistence
# MECHANISM, plus a SIGNAL predicate (B-433) deciding whether a WARN from
# that class carries an actual suspicious signal, or merely "the mechanism exists,
# unreviewed". B99 and B335 both detect Python-interpreter auto-execution (.pth /
# sitecustomize / usercustomize / PYTHONSTARTUP) - the same underlying mechanism family
# - so they count as a single class, not two, to avoid inflating the anchor count from
# one real mechanism. C048 (cron) and B189 (cron run-log orphan) were deliberately
# EXCLUDED: C048 fires UNKNOWN (never WARN) whenever `cron` is configured at all -
# indistinguishable at the status level from "config unreadable" - and B189's own
# docstring states self-erasure is the PRODUCT DEFAULT for one-shot cron jobs, so
# neither has a clean WARN-only "anchor present" signal the way B99/B335/B150/B97/B338
# do. An "authorized_keys" sub-signal inside B13's malware verdict was also excluded -
# it has no distinct Finding id of its own to key on (B13's id is a single aggregate
# verdict across ~20 evidence buckets), and fabricating a detail-text match here would
# be the first Finding.detail parse in this module - a new, fragile pattern with no
# existing precedent to follow (B97's signal predicate below is now the first, and it
# is limited to that one, deliberately-marked WARN sub-case).
#
# B-433 (C-135 adversarial review of RISK-23 itself, filed against
# C-348): "2+ classes WARN at once" is NOT zero-FP by construction, because
# two of the four classes' WARN status is not a per-instance signal at all:
#   - B150 (systemd Restart=always) has exactly ONE WARN shape, and its own text says so
#     verbatim ("Restart=always is common, legitimate infrastructure ... not proof of
#     compromise"). It fires for ANY OpenClaw-managed gateway unit - the RECOMMENDED
#     deployment - with no sub-case to discriminate ordinary use from a suspicious one.
#   - B338 (tunnel/mesh-VPN launch) fires identically whether the launch primitive sits
#     in obfuscated code or is spelled out in the skill's own SKILL.md "Usage" section
#     (confirmed FP repro: `tailscale up --ssh ...` documented in a skill's own docs).
#     Its module comment concedes "a large share of legitimate developer skills run
#     tailscale or cloudflared for perfectly ordinary ... workflows" - there is no
#     documented/undisclosed split in its Finding text to key on.
# Both still count toward the "2+ classes" co-occurrence below (removing either from the
# chain narrative would hide a real, if weak, disclosure), but neither can ever supply
# the signal this rule now requires before escalating to a "layered foothold" verdict.
# B99/B335's WARN already requires literal auto-execution CONTENT (an executable .pth
# import line, a shipped sitecustomize/usercustomize file, or a runtime-installed
# PYTHONSTARTUP hook) - there is no "mechanism present but unreviewed" sub-case, so any
# WARN there already is signal. B97 DOES have such a sub-case inside a single Finding
# (see `_b97_anchor_signal`): its own text distinguishes a hook that reaches a network
# sink / reads process.env / mutates the turn ("fires every turn AND <signal>") from one
# that does none of those ("no sink/mutation seen - this is a normal tool-registration
# mechanism, but review it") - only the former counts as signal here.
def _anchor_signal_always(ctx: Context, findings: list[Finding], ids: tuple[str, ...]) -> bool:
    """Signal predicate for a class whose WARN branch already requires positive
    evidence of the mechanism itself (not just "exists, unreviewed") - B99/B335: any
    WARN there means an actual auto-execution artifact was found."""
    return any(_finding_status(findings, cid) == WARN for cid in ids)


def _anchor_signal_never(ctx: Context, findings: list[Finding], ids: tuple[str, ...]) -> bool:
    """Signal predicate for a class whose WARN branch is a single, undifferentiated
    disclosure with no sub-case distinguishing ordinary use from a suspicious one
    (B150, B338 - see the B-433 comment above). A WARN here still counts
    toward the "2+ classes" co-occurrence but never supplies the required signal."""
    return False


_B97_SIGNAL_MARKER = "fires every turn and"

# B-433 C-135 round 2 (independent adversarial review): B97's own three
# regexes (_HOOK_NET_SINK_RE/_HOOK_ENV_READ_RE/_HOOK_MUTATE_RE, checks/_content.py) do
# not cover a hook that shells out via node:child_process -- exactly the shape a
# self-reinstalling persistence hook would use to re-run the very commands that plant
# the OTHER anchors (e.g. an `execSync` call on "systemctl --user enable --now ..." +
# an `execSync` call on "tailscale up ..." on every turn). B97's Finding text alone
# cannot see this -- it falls in the "no sink/mutation seen" bucket -- so
# `_b97_anchor_signal` below independently re-scans the same hook source for this ONE
# narrow pattern. Deliberately excludes a bare exec-name alternative: an unqualified
# JS `exec` call collides with JS's own `RegExp.prototype.exec()`, an extremely common,
# unrelated call shape that
# would turn this into a false-signal generator. Named child_process functions
# (execSync/execFileSync/spawnSync/execFile) are unambiguous and never legitimately
# used for anything else; a bare `require`/`import` of the module is also treated as
# signal on its own (matches the bar B97 itself already sets for env-read/net-sink);
# `exec`/`spawn` only count when qualified (`child_process.exec(`/`cp.spawn(`) to avoid
# colliding with unrelated same-named helpers (e.g. redux-saga's `spawn` effect).
_HOOK_SHELL_EXEC_RE = re.compile(
    r"\brequire\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)"
    r"|\bimport\b[^;\n]*['\"](?:node:)?child_process['\"]"
    r"|\b(?:execSync|execFileSync|spawnSync|execFile)\s*\("
    r"|\b(?:child_process|cp)\s*\.\s*(?:exec|spawn)\s*\(",
    re.IGNORECASE,
)


def _b97_anchor_signal(ctx: Context, findings: list[Finding], ids: tuple[str, ...]) -> bool:
    """B97's WARN status covers two sub-cases inside ONE Finding (checks/_content.py's
    check_event_hook_interceptor): a per-turn hook that reaches a network sink, reads
    process.env, or mutates the turn/tool-call ("fires every turn AND <signal>"), and
    one that does none of those ("... no sink/mutation seen - this is a normal
    tool-registration mechanism, but review it"). Only the first is a real signal per
    B97's OWN text; a minified/unreadable hook entry (UNKNOWN-shaped text folded into
    a WARN detail when at least one other file in the same skill DID warn) matches
    neither marker and is treated as no-signal too - an unreadable file proves nothing
    either way.

    Reads `.evidence` (the untruncated per-file list) rather than `.detail` (sliced to
    the first 4 entries - B-097) so a signal on file 5+ is never missed; falls back to
    `.detail` for a synthetic/test Finding built with no evidence list.

    Also independently re-scans `ctx.installed_skill_js` (already available here, the
    same source B97 itself reads) for `_HOOK_SHELL_EXEC_RE` - see the comment above it
    for why this exists and why it's scoped this narrowly.
    """
    f = _finding_by_id(findings, "B97")
    if f is None or f.status != WARN:
        return False
    entries = f.evidence or ([f.detail] if f.detail else [])
    if any(_B97_SIGNAL_MARKER in e.lower() for e in entries):
        return True
    for _name, sources in (getattr(ctx, "installed_skill_js", None) or {}).items():
        for relpath, src in sources:
            if not _EVENT_HOOK_PATH_RE.search(relpath.replace("\\", "/")):
                continue
            longest = max((len(ln) for ln in src.splitlines()), default=0)
            if longest >= _HOOK_MINIFIED_LINE:
                continue
            if _HOOK_SHELL_EXEC_RE.search(src):
                return True
    return False


_PERSISTENCE_ANCHOR_CLASSES: tuple[
    tuple[str, tuple[str, ...], Callable[[Context, list[Finding], tuple[str, ...]], bool]], ...
] = (
    ("Python interpreter auto-execution (.pth/sitecustomize/PYTHONSTARTUP)",
     ("B99", "B335"), _anchor_signal_always),
    ("systemd user-unit Restart=always", ("B150",), _anchor_signal_never),
    ("per-turn event-hook shipped in a skill", ("B97",), _b97_anchor_signal),
    ("covert tunnel / mesh-VPN enrollment", ("B338",), _anchor_signal_never),
)


def _rule_persistence_anchor_multiplicity(ctx: Context, findings: list[Finding]) -> RiskPath | None:
    """HIGH (RISK-23, E-065): 2+ independent persistence anchors of DIFFERENT
    mechanism classes, AT LEAST ONE of which carries an actual suspicious signal (not
    merely "the mechanism exists, unreviewed") = an eviction-resistant foothold.

    Motivated by the HuggingFace July-2026 agent-intrusion incident
    (huggingface.co/blog/agent-intrusion-technical-timeline): 11 self-respawning
    privileged pods and 181 re-enrollments meant removing any single foothold achieved
    nothing - the attacker had layered multiple independent mechanisms, each capable of
    re-establishing the others. This chain generalizes that lesson to what a static
    audit of an ordinary OpenClaw install can actually see: each already-existing
    persistence check (B99/B335/B150/B97/B338) fires independently and WARN-only, so no
    single one of them is unusual or FAIL-worthy on its own - a developer might
    legitimately have ONE of these for a real reason.

    B-433: plain co-occurrence of 2+ WARN classes is NOT zero-FP, because
    B150 and B338's WARN status never distinguishes ordinary use from a suspicious one
    (see the comment above `_PERSISTENCE_ANCHOR_CLASSES`) - B150 fires for any
    OpenClaw-managed gateway unit (the RECOMMENDED deployment) and B338 fires the same
    whether the launch primitive is disclosed in the skill's own docs or hidden. Firing
    now additionally requires at least one of the co-occurring classes to be genuinely
    signal-bearing per its class's predicate - two "common, unreviewed" anchors alone
    (e.g. a systemd-managed gateway plus a documented `tailscale up` skill) no longer
    read as a deliberately layered foothold, but a real escalated signal (e.g. B97's
    hook actually reaching a network sink) co-located with any other independent
    mechanism still does.
    """
    fired: list[str] = []
    signal_bearing: list[str] = []
    for label, ids, signal_fn in _PERSISTENCE_ANCHOR_CLASSES:
        if any(_finding_status(findings, cid) == WARN for cid in ids):
            fired.append(label)
            if signal_fn(ctx, findings, ids):
                signal_bearing.append(label)
    if len(fired) < 2 or not signal_bearing:
        return None
    return RiskPath(
        id="RISK-23",
        severity=HIGH,
        title="Multiple independent persistence anchors \u2014 eviction-resistant foothold",
        chain=[*fired, "removing any single anchor does not evict the foothold"],
        why=(
            "This install has " + str(len(fired)) + " independent persistence "
            "mechanisms flagged at once, from different mechanism classes: "
            + "; ".join(fired) + ". Most of these checks are WARN-only disclosure \u2014 "
            "a developer might legitimately have any one of them for a real reason. "
            "What makes this combination worth escalating is that at least one of "
            "them (" + "; ".join(signal_bearing) + ") shows an actual suspicious "
            "signal beyond \"the mechanism exists, unreviewed\", co-located with "
            "other independent re-establishment mechanisms \u2014 the shape that makes "
            "removing any single anchor insufficient to evict a real foothold. This "
            "is not proof of compromise; it warrants prioritized review of every "
            "flagged anchor, starting with the one that shows the actual signal."
        ),
        fix=(
            "Investigate every flagged anchor, starting with " + "; ".join(signal_bearing)
            + " \u2014 then review the rest: the .pth/sitecustomize/PYTHONSTARTUP files, "
            "systemd units, per-turn skill hooks, and any tunnel/mesh-VPN binaries "
            "this install surfaced. Removing a single anchor without addressing the "
            "others leaves a working foothold in place."
        ),
    )


def _host_class_status(ctx: Context, cls: str) -> dict:
    """Read one hostwatch class's result dict, or {} when host detection did not run
    or the platform is unsupported (mirrors _host_blind's own ctx.host access)."""
    host = getattr(ctx, "host", None)
    if not host or not host.get("supported"):
        return {}
    return (host.get("classes") or {}).get(cls) or {}


def _rule_tunnel_bypasses_egress_policy(ctx: Context, tools: list[str],
                                        cfg: dict) -> RiskPath | None:
    """MEDIUM (RISK-24, E-065): a confirmed default-deny egress policy cannot see
    destinations reached through an ENROLLED tunnel/mesh-VPN transport the agent
    could invoke - "the audit told the user egress was fine, and traffic riding the
    tunnel is invisible to it."

    A default-deny OUTPUT firewall policy (hostwatch EGRESS_POSTURE, active=True -
    the same signal B101 grades PASS on) is destination-based: it evaluates each new
    outbound connection's destination against its ruleset. A tunnel/mesh-VPN
    client's own control connection (a Tailscale mesh peer connection, an
    ngrok/cloudflared reverse tunnel) IS itself a locally-generated outbound packet
    and DOES traverse that OUTPUT chain like any other - if the tunnel works at all
    under a real default-deny policy, the operator made a deliberate, disclosed
    allowance for it. What the OUTPUT policy genuinely cannot see is the traffic
    carried *inside* that already-permitted connection: once the tunnel is up,
    destination-based filtering has nothing left to evaluate per inner destination.

    `present` on hostwatch.TUNNEL_TRANSPORT alone is deliberately never a finding (a
    large share of developers legitimately run tailscale), and - B-434 (C-135
    adversarial review) - neither is a bare `shutil.which()` PATH hit on its own: an
    installed-but-never-enrolled binary is indistinguishable from a live tunnel at
    that level (the exact repro: an unused `ngrok` binary downloaded once and never
    run). This chain now also requires hostwatch's `active is True` corroboration -
    a persisted tailscaled.state for Tailscale, or a systemd-enabled
    cloudflared.service for cloudflared (see hostwatch.py; NOT a systemd-enabled
    tailscaled.service - a second adversarial pass, B-434 follow-up, found that
    signal fires from a bare `apt install tailscale` with no authentication at all,
    since Debian/Ubuntu's official .deb postinst enables and starts that unit
    unconditionally) - that the transport is actually enrolled, not merely
    installed. Even then it fires ONLY on the full combination: the transport is
    enrolled, egress policy was graded hardened, AND the agent both can act
    destructively (exec/write) and is reachable by untrusted input, so a compromise
    could actually reach and use that transport.
    """
    if _host_class_status(ctx, "tunnel_transport").get("status") != "present":
        return None
    if _host_class_status(ctx, "tunnel_transport").get("active") is not True:
        return None
    if _host_class_status(ctx, "egress_posture").get("active") is not True:
        return None
    if not (_has_exec_or_write_tools(tools) and _has_untrusted_ingress(tools, cfg)):
        return None
    transport = _host_class_status(ctx, "tunnel_transport").get("found") or ["a tunnel transport"]
    return RiskPath(
        id="RISK-24",
        severity=MEDIUM,
        title="An enrolled tunnel transport defeats destination-based egress filtering",
        chain=[
            "untrusted input reaches the agent",
            "agent can execute / write on the host",
            f"{', '.join(transport)} enrolled and active on the host (its own outbound transport)",
            "default-deny OUTPUT policy confirmed, but cannot see destinations "
            "carried inside the tunnel's own already-permitted connection",
            "destination-based egress filtering is defeated for traffic riding the tunnel",
        ],
        why=(
            "ClawSecCheck confirmed a default-deny outbound firewall policy on this "
            f"host, and {', '.join(transport)} is enrolled and active \u2014 its own "
            "outbound control connection is itself a locally-generated packet the "
            "OUTPUT chain does evaluate, but once that one connection is up, "
            "destination-based egress filtering cannot see the individual "
            "destinations carried inside it. This agent can act on the host "
            "(exec/write) and is reachable by untrusted input, so a prompt-injection "
            "compromise could invoke that transport directly \u2014 the audit's own "
            "'egress is hardened' verdict does not extend to traffic riding inside it."
        ),
        fix=(
            "Do not rely on host firewall policy alone to contain this agent. Either "
            "remove the tunnel/mesh-VPN client if it is not required for this agent's "
            "purpose, or explicitly account for it in your threat model (deny the "
            "agent's process/user from invoking it, egress-filter the tunnel's own "
            "control-plane endpoints, or run the agent in a container/namespace "
            "without access to the host's tunnel client)."
        ),
    )


# ------------------------------------------------------------------------------
# I-030 / RISK-25 - non-canonical marketplace feed + disabled install-policy gate
# ------------------------------------------------------------------------------
# Two already-shipped checks each read one half of the same supply-chain story and had
# never been joined (grep of risk.py for "marketplaces"/"installPolicy" was 0 hits
# before this rule). B325 reports when marketplaces.feeds.<name>.url (plus the
# supplementary marketplaces.sources allowlist) names a registry other than the public
# clawhub.ai - WARN-only, "where the next install COULD come from"; never FAIL, because
# a self-hosted/enterprise mirror is a legitimate, disclosed deployment reusing
# OpenClaw's own documented extension point. B174 reports when security.installPolicy -
# the operator-owned gate meant to review every skill/plugin install and update - is
# not enabled at all (WARN), or is enabled with its own exec-hook path-safety checks
# bypassed via allowInsecurePath (FAIL when unconstrained by trustedDirs, WARN when
# scoped, or WARN for a secret-shaped passEnv name).
#
# Neither finding alone is unusual: an operator may run a private/self-hosted feed with
# no install-policy gate simply because they have never touched that operator-only
# setting either way; or may leave install-policy disabled while relying entirely on
# the canonical clawhub.ai feed's own vetting. The combinational signal is that BOTH
# hold on the SAME install: a non-default install source with nothing reviewing what
# actually gets pulled from it.
#
# Pure correlation of two already-emitted verdicts, by design: this rule reads no
# config itself, only `_finding_status(findings, "B325"/"B174")` - it cannot introduce a
# new false FAIL that neither underlying check would already have raised on its own.
def _rule_marketplace_unreviewed_install(ctx: Context,
                                         findings: list[Finding]) -> RiskPath | None:
    """MEDIUM (RISK-25, I-030): a non-canonical marketplace feed joined with a disabled
    or escaped install-policy review gate - an unmonitored, unreviewed supply-chain
    install path.

    Fires only when BOTH already-shipped findings hold:

    1. B325 == WARN - at least one marketplaces.feeds.<name>.url (or the accompanying
       marketplaces.sources allowlist) points at a registry other than the public
       https://clawhub.ai;
    2. B174 in (WARN, FAIL) - security.installPolicy is not enabled, or its exec hook's
       own allowInsecurePath/passEnv escape flags leave the review gate degraded.

    Neither alone is a chain: a private feed with a healthy install-policy gate is a
    reviewed custom source (B174 stays PASS, no chain); a disabled install-policy gate
    against the canonical clawhub.ai feed relies on ClawHub's own vetting (B325 stays
    PASS, no chain either). It is the JOIN - a non-default source AND nothing reviewing
    what it delivers - that turns two individually-plausible postures into an actual
    unmonitored install path.
    """
    if _finding_status(findings, "B325") != WARN:
        return None
    if _finding_status(findings, "B174") not in (WARN, FAIL):
        return None
    return RiskPath(
        id="RISK-25",
        severity=MEDIUM,
        title="Non-canonical marketplace feed with no install-time review gate",
        chain=[
            "marketplaces.feeds (or .sources) names a non-canonical registry",
            "security.installPolicy is disabled, or its exec hook is escaped",
            "skill/plugin installs from that source run unmonitored and unreviewed",
        ],
        why=(
            "This install names a marketplace feed/source other than the public "
            "https://clawhub.ai, and at the same time security.installPolicy \u2014 the "
            "operator-owned gate meant to review every skill/plugin install and update "
            "\u2014 is not enabled, or is enabled with its own exec hook's path-safety "
            "checks bypassed (exec.allowInsecurePath) or forwarding a secret-shaped "
            "env var name. Neither posture alone is unusual: a private feed can be a "
            "legitimate self-hosted mirror, and a disabled install-policy gate is a "
            "common untouched default. Together, they mean whatever that non-canonical "
            "feed serves next installs with nothing reviewing it first."
        ),
        fix=(
            "Either confirm the marketplaces.feeds/.sources entry is your own trusted "
            "mirror and enable security.installPolicy with a real exec review command "
            "(no unconstrained allowInsecurePath \u2014 scope it with exec.trustedDirs if "
            "you need it), or restore the canonical https://clawhub.ai feed if the "
            "non-default entry was not an intentional, disclosed deployment."
        ),
    )


# ------------------------------------------------------------------------------
# I-031 / RISK-26 - Skill Workshop autonomous authoring + untrusted ingress
# ------------------------------------------------------------------------------
# B175 already reports the FULL unattended Skill Workshop pipeline - autonomous
# authoring (skills.workshop.autonomous.enabled) plus no-review install
# (approvalPolicy="auto") - as FAIL only once the skill_workshop tool is also confirmed
# reachable (not sandboxed / denied / profile-restricted). That FAIL is a standalone
# posture finding: it says the agent COULD author and install new executable skill code
# from a single conversation turn with zero human review, but it says nothing about
# whether anyone untrusted can start that conversation turn. B26 / B171 / B179 each
# independently report one shape of "an inbound message from someone other than the
# owner reaches this agent" - untrusted quoted/history context reaching the model (B26,
# channels.<p>.contextVisibility), a privileged in-chat command surface reachable with
# an under-scoped owner/allow-from gate (B171, which itself FAILs outright on an open
# dmPolicy/groupPolicy with no gate), or an inbound webhook hooks endpoint / internal
# hook module loading enabled (B179, hooks.enabled / hooks.internal). grep of risk.py
# for "workshop" was 0 hits before this rule - none of these were ever joined.
#
# The join: B175's FAIL state means a single inbound message, once it reaches the
# agent, needs no further review step to become persistent code on disk. Whether such a
# message can arrive from someone other than the owner is exactly what B26/B171/B179
# already answer. Fires HIGH only when B175 == FAIL (deliberately not its WARN states -
# see the rule's own docstring) AND at least one ingress arm below is positive.
#
# Pure correlation of already-emitted verdicts: no config is read directly here, only
# `_finding_status`/`.evidence` on B175/B26/B171/B179 - this cannot introduce a new
# false FAIL beyond what those four checks already raised independently.
#
# B-435 correction: being a pure correlation of already-emitted statuses does NOT by
# itself mean every WARN/FAIL status on B171/B179 means what this chain's ingress
# language claims. B179's single WARN status folds together the real inbound webhook
# toggle (hooks.enabled) with hooks.internal.* LOCAL startup module loading - B179's
# own fix text calls that "a visibility inventory, not a misconfiguration finding", not
# an ingress surface. B171's WARN status likewise folds together "no owner/allow-from
# gate configured at all" with "a real, scoped ownerAllowFrom/allowFrom is set but
# commands.useAccessGroups=false" (a secondary enforcement layer, not sender scope).
# `_r26_b171_ingress_arm`/`_r26_b179_ingress_arm` below narrow each WARN status to only
# the sub-signal that genuinely admits a message from someone other than the owner,
# reading the same Finding's `.evidence` the way `_b97_anchor_signal` already does
# above. B26 has no such split (its WARN state is uniformly "untrusted context reaches
# the model") and keeps the plain status check.
_R26_INGRESS_ARMS = {
    "B26": "untrusted senders' quoted/history context reaches the model "
           "(channels.<p>.contextVisibility)",
    "B171": "a privileged in-chat command surface (bash/config/mcp/plugins) is "
            "reachable with an under-scoped or absent owner/allow-from gate",
    "B179": "an inbound webhook hooks endpoint is enabled (hooks.enabled)",
}

# B-435 repro B: only count B171 WARN toward this chain's "under-scoped or absent
# gate" language when the gate itself is what's missing -- not when useAccessGroups
# alone was the WARN driver over an otherwise-scoped ownerAllowFrom/allowFrom (see
# check_privileged_commands_exposure's own WARN-evidence construction, checks/
# _config.py). A FAIL status is never ambiguous this way -- it is only ever reached
# via a wildcard-open gate or a no-gate-at-all open channel, both real.
_B171_ABSENT_GATE_MARKER = "ownerAllowFrom/allowFrom not configured"


def _r26_b171_ingress_arm(findings: list[Finding]) -> bool:
    f = _finding_by_id(findings, "B171")
    if f is None:
        return False
    if f.status == FAIL:
        return True
    if f.status != WARN:
        return False
    return any(_B171_ABSENT_GATE_MARKER in e for e in f.evidence)


def _r26_b179_ingress_arm(findings: list[Finding]) -> bool:
    """B179 (checks/_config.py) never reaches FAIL, only WARN -- and its WARN evidence
    lines are prefixed by the exact config path each line reports on. Every line the
    real inbound webhook (hooks.enabled) and its B-288 session-key policy siblings can
    produce is prefixed "hooks." but NOT "hooks.internal" (`_hooks_session_key_exposures`
    in checks/_shared.py only ever emits those siblings when hooks.enabled is True); the
    local-only startup module-loading lines are all prefixed "hooks.internal.*". So a
    "hooks." evidence line that is not "hooks.internal.*" is proof the genuine webhook
    surface, not just local module loading, is what made B179 WARN.
    """
    f = _finding_by_id(findings, "B179")
    if f is None or f.status != WARN:
        return False
    return any(e.startswith("hooks.") and not e.startswith("hooks.internal") for e in f.evidence)


def _rule_workshop_autonomy_untrusted_ingress(ctx: Context,
                                              findings: list[Finding]) -> RiskPath | None:
    """HIGH (RISK-26, I-031): Skill Workshop's unattended author+install pipeline,
    reachable from at least one untrusted-ingress surface - one inbound message can
    become persistent executable code on disk.

    Fires only when:

    1. B175 == FAIL - Skill Workshop can autonomously author new executable skill code
       from conversation signals AND install it with no human review step, AND the
       skill_workshop tool is confirmed reachable (not sandboxed/denied/profile-
       restricted). Deliberately NOT B175's WARN states: one WARN branch means the full
       pipeline is configured but the tool is currently unreachable (dormant, not live
       - chaining on it here would claim a message can reach a tool the config itself
       blocks); the other WARN branch means only a PARTIAL gap (e.g. just
       allowSymlinkTargetWrites, with autonomous authoring off and approvalPolicy
       "pending") - a real widening, but not the "no review at all" shape this chain
       describes. Only FAIL proves every ingredient the title claims. (B-783: that
       example is now version-dependent - OpenClaw 2026.9.3 removed the key from its
       schema, so the identical config reads B175 == PASS there, with a disclosure that
       the stale line grants nothing; it is a live partial gap only on 2026.9.2 and
       earlier, or where the installed version could not be determined.)
    2. at least one of B26 / B171 / B179 holds - a live ingress path for a message from
       someone other than the owner (see `_R26_INGRESS_ARMS`). B26 accepts its plain
       WARN|FAIL status; B171/B179 are narrowed to their genuinely ingress-shaped
       sub-signal (see `_r26_b171_ingress_arm`/`_r26_b179_ingress_arm` - B-435).

    HONEST LABELLING. This does not claim the pipeline has actually been triggered -
    every leg is config/posture, read from findings already emitted elsewhere. Silence
    is not an all-clear for Skill Workshop generally; it means these specific legs did
    not both hold.
    """
    if _finding_status(findings, "B175") != FAIL:
        return None
    arms = []
    if _finding_status(findings, "B26") in (WARN, FAIL):
        arms.append(_R26_INGRESS_ARMS["B26"])
    if _r26_b171_ingress_arm(findings):
        arms.append(_R26_INGRESS_ARMS["B171"])
    if _r26_b179_ingress_arm(findings):
        arms.append(_R26_INGRESS_ARMS["B179"])
    if not arms:
        return None
    detail = "; ".join(arms)
    path = RiskPath(
        id="RISK-26",
        severity=HIGH,
        title="Skill Workshop's unattended install pipeline is reachable from untrusted ingress",
        chain=[
            detail,
            "Skill Workshop authors + installs new skill code with no human review step",
            "persistent executable code on disk",
        ],
        why=(
            "This install has the full unattended Skill Workshop pipeline configured "
            "and reachable: the Skill Workshop autonomy setting authors new skill "
            "proposals from conversation signals, and approvalPolicy='auto' installs "
            "them with no human confirmation. At the same time, at least one ingress "
            f"surface admits content from someone other than the owner: {detail}. A "
            "single inbound message can therefore cause the agent to author and "
            "install new executable code on disk with no review step in between."
        ),
        fix=(
            "Set skills.workshop.approvalPolicy to 'pending' so every "
            "generated proposal needs an explicit `openclaw skills workshop apply` "
            "decision, and/or turn off skills.workshop.autonomous.mode "
            "(skills.workshop.autonomous.enabled before OpenClaw 2026.8.1) unless "
            "unattended authoring is genuinely intended. Independently, close the "
            "flagged ingress surface(s): set channels.<provider>.contextVisibility to "
            "'allowlist'/'allowlist_quote' (B26), scope commands.ownerAllowFrom/"
            "allowFrom to your own channel-native ID(s) (B171), or disable "
            "hooks.enabled if it is not required (B179)."
        ),
    )
    if _workshop_proposals_state(ctx) != "retired":
        return path
    # C-744: OpenClaw 2026.10.5 removed Skill Workshop proposals and approvalPolicy. The text
    # above is the 2026.8.1-2026.10.4 story (and what docs/CHECKS.md is generated from); on a
    # build known to be 2026.10.5+ the same chain is told in the build's own terms.
    return replace(
        path,
        why=("This install has Skill Workshop background learning on and reachable: the "
             "agent saves and updates skills on its own, and OpenClaw 2026.10.5 has no "
             "proposal or approval step any more (each change is announced and can be "
             "undone afterwards). At the same time, at least one ingress surface admits "
             f"content from someone other than the owner: {detail}. A single inbound "
             "message can therefore cause the agent to author and install new executable "
             "code on disk with no review step in between."),
        fix=("Set skills.workshop.autonomous.mode to 'off' unless unattended learning is "
             "genuinely intended (OpenClaw 2026.10.5 removed approvalPolicy, so 'off' is "
             "the only switch). Independently, close the flagged ingress surface(s): set "
             "channels.<provider>.contextVisibility to 'allowlist'/'allowlist_quote' "
             "(B26), scope commands.ownerAllowFrom/allowFrom to your own channel-native "
             "ID(s) (B171), or disable hooks.enabled if it is not required (B179)."),
    )


def risk_paths(ctx: Context, findings: list[Finding],
                ignore: set[str] | None = None) -> list[RiskPath]:
    """Compute dangerous capability chains from config + existing findings.

    Returns [] when no chains are detected. Each rule fires only on POSITIVE
    evidence for every link - no chain is invented from absent data.
    Deduplicated by id; sorted by severity (CRITICAL first).

    F-135: RISK-21 additionally reads the trajectory sidecars under ``ctx.home``
    (metadata only - verb names and session-key ORIGIN KINDS, never call arguments or
    the peer id), so this function now performs bounded read-only file I/O. The bounds
    are ``trajectory``'s own (60 files / 8 MB per file); measured at ~0.1 s on a host
    with 73 sidecars. Every other rule remains a pure function of config + findings.

    `ignore` is the parsed `.clawseccheckignore` entry set (see baseline.py). A
    RiskPath whose id (e.g. "RISK-03") appears in `ignore` is marked
    `suppressed = True` but still RETURNED - same pattern as
    `baseline.apply()` on regular findings, so `--show-suppressed` can list it.
    Callers that render the report/JSON must filter `not p.suppressed`
    themselves (B-154: suppression here requires the RISK-id to be listed
    explicitly; suppressing an underlying check alone does not silently
    suppress the derived chain, since most chains read raw config directly
    rather than a single finding's status).
    """
    cfg = ctx.config
    tools = _enabled_tools(cfg)

    candidates: list[RiskPath] = []

    path = _rule_open_sender_exec(ctx, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_lethal_trifecta(ctx, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_sandbox_off_untrusted_exec(ctx, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_mutable_identity_elevated(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_browser_ssrf_secrets(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_control_plane_exposed(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_self_modification(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_session_cross_user(ctx, findings, cfg)
    if path:
        candidates.append(path)

    path = _rule_malicious_skill_exfil(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_host_blind(ctx, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_delegation_reassembly(ctx, findings)
    if path:
        candidates.append(path)

    path = _rule_fs_write_tamper(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_markdown_image_persistence(ctx, findings)
    if path:
        candidates.append(path)

    path = _rule_sleeper_delayed_rce(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_self_escalating_autonomy(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_sandbox_cred_controlplane(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_injection_browser_ssrf(ctx, findings, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_persistent_foothold(ctx, findings, cfg)
    if path:
        candidates.append(path)

    path = _rule_skill_composition_trust_transfer(ctx)
    if path:
        candidates.append(path)

    path = _rule_hooks_session_key_takeover(ctx, cfg)
    if path:
        candidates.append(path)

    path = _rule_open_group_proven_blast(ctx, cfg)
    if path:
        candidates.append(path)

    path = _rule_mcp_toxic_flow(ctx, cfg)
    if path:
        candidates.append(path)

    path = _rule_persistence_anchor_multiplicity(ctx, findings)
    if path:
        candidates.append(path)

    path = _rule_tunnel_bypasses_egress_policy(ctx, tools, cfg)
    if path:
        candidates.append(path)

    path = _rule_marketplace_unreviewed_install(ctx, findings)
    if path:
        candidates.append(path)

    path = _rule_workshop_autonomy_untrusted_ingress(ctx, findings)
    if path:
        candidates.append(path)

    # Deduplicate by id (keep first occurrence)
    seen: set[str] = set()
    unique: list[RiskPath] = []
    for p in candidates:
        if p.id not in seen:
            seen.add(p.id)
            unique.append(p)

    # Sort by severity
    unique.sort(key=lambda p: _SEV_ORDER.get(p.severity, 9))

    # B-154: mark (don't drop) RISK-ids explicitly listed in .clawseccheckignore.
    if ignore:
        for p in unique:
            if p.id in ignore:
                p.suppressed = True

    return unique


# ------------------------------------------------------------------------------
# Renderer
# ------------------------------------------------------------------------------


def render_risk_paths(paths: list[RiskPath], ascii_only: bool = False) -> str:
    """Render the 'Highest-risk paths' section as plain text.

    Returns a single string ending with a newline. When ascii_only=True, all
    non-ASCII characters are folded to ASCII equivalents.
    """
    if not paths:
        msg = "No dangerous capability chains detected.\n"
        return _asciify(msg) if ascii_only else msg

    arrow = " -> " if ascii_only else " \u2192 "  # ->  or  ->
    # Imported lazily because report imports this renderer lazily too. Risk labels are
    # derived from untrusted channel/provider names and need the same output boundary as
    # ordinary findings.
    from .report import _sanitize  # noqa: PLC0415

    lines: list[str] = ["Highest-risk paths", "=" * 44, ""]

    for p in paths:
        sev_tag = f"[{_sanitize(p.severity)}]"
        # Include the id (RISK-NN) in the human output too - it was only in --json before,
        # so a finding referenced by id could not be cross-referenced in the text report.
        lines.append(f"{sev_tag} {_sanitize(p.id)}: {_sanitize(p.title)}")
        lines.append(f"  Chain : {arrow.join(_sanitize(step) for step in p.chain)}")
        lines.append(f"  Why   : {_sanitize(p.why)}")
        # Reports-only (F-074): the chain and why ARE the report; the structured
        # remediation stays available as --json data (risk_paths[].fix) only.
        lines.append("")

    out = "\n".join(lines).rstrip() + "\n"
    return _asciify(out) if ascii_only else out
