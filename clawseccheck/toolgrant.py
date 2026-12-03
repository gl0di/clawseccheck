"""``granted(cfg, tool, scope) -> bool`` - is TOOL granted to SCOPE by OpenClaw's own
runtime tool-policy resolver?

A full, faithful port of ``resolveConfiguredToolPolicies`` + ``isToolAllowedByPolicies``
(the ``agent-tools.policy-*`` and ``tool-policy-match-*`` dist bundles - content-hashed names
that rotate every release, so they are cited by symbol; ``tests/_toolgrantoracle.py`` locates
them by declaration; grounded on the installed **openclaw@2026.9.5**, 2026-09-19), not the
narrower FS-only model ``checks/_capability.py``'s ``_tool_policy_view`` +
``_agent_profile_widenings`` carry. That pair answers "does an fs tool leak" for four
specific checks and deliberately approximates two things this module does not:

* it SUPPRESSES the global ``tools.allow``/``alsoAllow`` layer whenever ``tools.profile``
  is set (``_tool_policy_view``'s own docstring, part (a)) - sound for that narrower
  question, but the real resolver never does this: ``pickSandboxToolPolicy(cfg.tools)`` is
  pushed onto the AND-ed ``policies[]`` list UNCONDITIONALLY, alongside the profile policy,
  whether or not a profile is set (line 103-104 below). This module does not suppress it.
* it reads a per-agent ``tools.profile`` widening as a bolt-on correction
  (``_agent_profile_widenings``) rather than as part of one resolution order. Here it falls
  out of the real order directly: ``profile = agentTools?.profile ?? cfg.tools?.profile`` -
  an agent's own profile REPLACES the global one (``??`` coalesce), while everything else
  (the raw global ``tools.allow``/``deny`` policy AND the raw agent ``tools.allow``/``deny``
  policy) is a SEPARATE, independently AND-ed layer that can only narrow. That asymmetry -
  one layer that coalesces, everything else that intersects - is the whole defect this
  module exists to close: a global ``tools.profile: "minimal"`` plus a per-agent
  ``tools.alsoAllow: ["write"]`` genuinely widens that agent's write grant, and neither
  ``B55`` nor ``B68`` could see it (measured - see ``tests/test_toolscope_per_scope_grants.py``).

RESOLUTION ORDER (``resolveConfiguredToolPolicies``, reproduced here for the citation)::

    profile = agentTools?.profile ?? cfg.tools?.profile
    profileAlsoAllow = agentTools?.alsoAllow ?? cfg.tools?.alsoAllow   # independent coalesce
    profilePolicy = mergeAlsoAllowPolicy(resolveToolProfilePolicy(profile), profileAlsoAllow)
    policies = [profilePolicy, pickSandboxToolPolicy(cfg.tools), pickSandboxToolPolicy(agentTools)]
    # (extraPolicies / sandboxMode=="all" push two more layers this module does not model -
    #  see "NOT MODELLED" below)
    granted = policies.every(p => isToolAllowedByPolicyName(tool, p))   # deny wins, then allow

``agentTools`` itself is resolved the way ``resolveEffectiveToolPolicy`` resolves it (its
``agentTools`` derivation, three lines): the matching roster entry's own ``tools`` block
(``collector.agent_roster``, which already reads both the 2026.8.1 ``agents.entries`` record
and legacy ``agents.list`` - B-699), falling back to ``agents.defaults.tools`` **only when
the config declares no roster at all** (``hasAgentRosterProperty`` - checked by whether
``agents.entries``/``agents.list`` is a KEY the config owns, not by whether the roster is
non-empty). Verified by executing the real function, not by reading it: two things this port
might otherwise have gotten wrong from reading alone -

* the fallback applies to the SCOPE param equally whether it names the default agent
  ("main") or any other id, and equally to the ``GLOBAL_SCOPE`` query (no explicit agent at
  all) - it is gated on "does a roster exist", not on which id was asked. ``agents.defaults.
  tools`` is a real, live scope precisely when there is no roster to read instead (the S1
  battery's ``toolscope_case8`` - 2026.9.1 says ``write=True`` there; ``toolpolicy.py:47-49``'s
  own comment calling this "deliberately NOT a scope" is right for the READ-CONFINEMENT
  predicate it guards but wrong as a general claim - do not port that comment here);
* the moment a roster IS declared (even an empty one), that fallback stops firing entirely -
  ``agents.defaults.tools`` is then dead weight (``toolscope_case9``).

GROUNDED TABLES. ``CORE_TOOL_PROFILES`` / ``CORE_TOOL_GROUPS`` below are not hand-transcribed
off ``CORE_TOOL_DEFINITIONS`` (the ``tool-catalog`` bundle) - they are the two tables that
module ITSELF builds (the ``CORE_TOOL_PROFILES`` object literal; ``CORE_TOOL_GROUPS`` via
``buildCoreToolGroupMap()``, spread into ``TOOL_GROUPS`` by ``tool-policy-shared``), dumped by
executing them against the installed dist so a mis-transcription of ~55 tool ids across 12
groups cannot happen. Re-grind by re-running the dump on upgrade, not by re-reading the
source: ``python3.12 tests/_toolgrantoracle.py --tables``.

The upgrade check is now WHOLE-TABLE and executed, not spot-checked. It used to assert five
tool ids and ``group:fs`` against a literal, which stayed green through 2026.9.5 while the
tables were wrong about ``gateway``, ``plugins``, ``ls``, ``openclaw`` and ``pdf``
(``tests/test_toolgrant_dist_grounding.py``). It now compares every profile, every group and
the alias map with a fresh execution of the vendor, and sweeps ``granted()`` against the vendor
over every tool name the catalog mentions. Re-ground history: 2026.9.2 (2026-09-06) identical
to the 2026.9.1 literals; 2026.9.5 (2026-09-19) moved three profiles and four groups - see the
comments on the two tables - and changed NO verdict for the six-tool family
``{read, write, edit, apply_patch, exec, automations}`` (0 of 3,354 previously pinned cells;
0 of 4,266 across the regenerated corpus and synthetic configs). That is why the drift was
invisible: ``checks/_capability.py`` (B55/B68) asks only about the four fs tools. The other
caller, the ``alsoAllow`` candidate filter in ``checks/_shared.py``, asks about whatever
names a user wrote, so it alone can see the moved tables - for ``gateway``, ``plugins``,
``ls``, ``openclaw`` and ``pdf`` reached through a group-level allow/deny. None of the 8
``alsoAllow`` entries in the fixture corpus changes its answer.

ALIAS TABLE - FOUR ENTRIES ON openclaw@2026.10.10, THREE BEFORE IT, GROUNDED, NOT TWO.
``checks/_shared.py``'s ``_TOOL_NAME_ALIASES`` and ``toolpolicy.py``'s copy of the same table
both carry only ``{"bash": "exec", "apply-patch": "apply_patch"}``. The real
``TOOL_NAME_ALIASES`` (the ``tool-policy-shared`` bundle) has a third: ``"cron": "automations"``
- a "permanently accepted alias ... same contract as bash -> exec" per the dist's own comment
(``automations-tool-name-*``). Neither existing copy is wrong for what it covers
(bash/apply-patch), but a guard comparing them to EACH OTHER (a peer) would stay green while
both are missing the same third entry - the "anchor a guard on the producer" lesson. This
module's own table is grounded against the dist directly in
``tests/test_toolgrant_dist_grounding.py``, not against either sibling copy.

``tool_call -> dispatch_action`` is the fourth, and it is BUILD-GATED.
openclaw@2026.10.10 renamed the Tool Search catalog's call-through control tool: the
``tool-search`` bundle's ``TOOL_CALL_RAW_TOOL_NAME`` is ``"tool_call"`` on 2026.10.9 and
``"dispatch_action"`` on 2026.10.10, and the same release added the alias plus a second,
non-table rule in ``createToolPolicyMatcher`` (``legacyDispatcher``): when the asked name
normalizes to ``dispatch_action``, the LITERAL ``"tool_call"`` is also matched against the
deny and allow patterns. That is how a glob that reaches only the old spelling still
reaches the renamed tool - executed on 2026.10.10: ``allow: ["tool_*"]`` grants
``dispatch_action`` and ``deny: ["tool_*"]`` denies it, neither of which the alias alone
explains (the alias folds a policy ENTRY, and ``"tool_*"`` is not the key ``"tool_call"``).
Before 2026.10.10 neither rule exists and ``tool_call`` is an ordinary tool id, so
``granted()`` and ``_normalize_tool_name()`` take an optional ``version``
(``(year, month, patch, ...)``): below ``_TOOL_CALL_ALIAS_SINCE`` both rules are off; ``None``
means the newest grounded build, the same default ``retiredformats.find_retired`` uses. No
caller in ``clawseccheck/`` passes it today, and none asks about either name except the
user-written ``alsoAllow`` candidate filter in ``checks/_shared.py``, where the two answers
differ only for a config naming both spellings across allow and deny on an older build. The
sibling copies stay at two entries on purpose: ``toolpolicy.py`` folds names only to decide
whether the fixed tool ``read`` matches, and ``checks/_shared.py``'s ``_canon_tool`` compares
against fixed fs/exec sets; neither set contains ``automations`` or ``dispatch_action``, so a
third or fourth entry cannot change their answer.

``read`` IMPLIES ``skills_read`` (openclaw@2026.10.1, C-683; same bundle and function): a policy
whose allow list names ``read`` - directly, through ``group:fs`` or a glob - grants
``skills_read`` too, unless that policy's DENY list matches ``read``. Unlike the write rule it
reads the deny list, and it runs after the ordinary allow match, so an explicit ``skills_read``
entry is granted even beside ``deny: [read]``. It does not reach ``skills_search`` and does not
depend on ``writeAllowsApplyPatch``. Pinned in ``tests/test_c683_toolgrant_skills_tools.py``.

``write`` IMPLIES ``apply_patch`` (the ``tool-policy-match`` bundle,
``createToolPolicyMatcher``'s ``writeAllowsApplyPatch`` parameter, default ``true``): a
policy whose allow list names ``write`` but not ``apply_patch`` still lets ``apply_patch``
through THAT policy. It is evaluated per policy, inside the AND - a policy that denies
``apply_patch`` explicitly, or restricts allow to something that names neither, still blocks
it. ``checks/_capability.py``'s ``_tool_policy_view`` docstring marks this "NOT modelled,
deliberately"; this module models it because it is a real, unconditional part of the
resolver, not an approximation choice.

NOT MODELLED, deliberately, because each is a SEPARATE axis from "is TOOL granted" and
narrowing this module's own consumer question would need a vetted model of its own (the
same "don't invent a positive" discipline ``toolpolicy.py``'s ``unconfined_write_scopes``
docstring explains):

* ``sandboxMode`` / ``resolveSandboxToolPolicyForAgent`` - the sandbox-containment layer the
  real resolver only pushes when a caller passes ``sandboxMode === "all"``. This module never
  passes it (equivalent to always calling with ``sandboxMode`` absent), so it answers the
  DECLARED policy question, the same split ``toolpolicy.py`` already keeps between "is a tool
  granted" and "is the session sandbox-contained" (its own ``_sandbox_confines``).
* ``extraPolicies`` - per-provider (``byProvider``) and per-channel/group
  (``toolsBySender`` / plugin group policy) layers a caller can inject; none of this module's
  two inputs (global ``cfg.tools``, one resolved ``agentTools``) supply them, so they are
  simply absent from the AND, never approximated.
* the shipped-name expansions in ``expandShippedCoreToolPolicyNames`` (``tool-policy`` bundle,
  ``SHIPPED_PLUGIN_POLICY_FAMILY_CORE_TOOLS`` / ``SHIPPED_CORE_POLICY_RENAMES``): ``canvas`` ->
  ``[canvas, show_widget]`` and ``update_plan`` -> ``progress_card``. They run in the tool-
  CONSTRUCTION pipeline, after the resolver this module ports, so ``isToolAllowedByPolicies``
  never sees them - measured by execution on 2026.9.5: ``allow: ["canvas"]`` does not grant
  ``show_widget`` at this layer (``tests/test_toolgrant_dist_grounding.py``). No check asks
  about either target by name (only the ``alsoAllow`` filter could, with a user-written
  entry); a consumer that starts to would need this modelled and its own differential (the
  alias map above is unaffected - that is a different table).
* glob patterns other than a bare ``*`` interior wildcard are handled (``_matches`` below is
  the same compiled-regex approach ``toolpolicy.py::_matches`` already carries, grounded
  against ``glob-pattern-DFVWJ-hh.mjs`` - openclaw@2026.9.3) - this is modelled, not
  skipped; listed here only to say explicitly that it is NOT one of the omissions.

An EMPTY config follows the vendor: ``{}`` carries no policy layer, so every tool is
granted (executed: ``resolveConfiguredToolPolicies`` + ``isToolAllowedByPolicies`` answer
``True`` for ``{}``, exactly as for a non-empty config with no ``tools`` block), and
``resolved_scopes({})`` is the single GLOBAL default scope. Only a ``cfg`` that is not a
``dict`` at all answers ``False`` / ``[]`` / ``None``. This leaf cannot tell a real empty
``openclaw.json`` from a config the collector never found or could not parse - both reach
it as ``{}`` - so "never read" is decided by the callers that hold the ``Context``
(``ctx.config_found`` / ``ctx.config_parse_error``), which keep their UNKNOWN for it: see
``checks/_capability.py``'s ``_config_was_read``. The battery pins ``{}`` as a synthetic row.

Verified against the vendor: ``tests/test_toolgrant_battery.py`` replays assertions captured
by EXECUTING ``resolveConfiguredToolPolicies``/``isToolAllowedByPolicies`` - the six-tool
family one case per ``(fixture, scope, tool)`` over every plain-JSON, non-empty
``fixtures/*/openclaw.json`` (3,648 cases, including the nine ``fixtures/toolscope_case*`` edge
fixtures), and ``gateway``/``plugins``/``ls``/``openclaw``/``pdf`` plus 96 synthetic configs
(every group, profile, alias spelling and roster shape) in aggregate - pinned offline as data
(``tests/data/toolgrant_battery.json``) so the suite needs neither node nor the installed dist
to run. ``tests/_toolgrantoracle.py`` is the committed generator (``--write`` / ``--check``).
"""

from __future__ import annotations

import re

from .collector import agent_roster, dig

class _GlobalScope:
    """The type of ``GLOBAL_SCOPE`` - a private sentinel, not a string, so the global scope
    is UNSPELLABLE by any config value or copy-pasted literal (C-561).

    Before this, ``GLOBAL_SCOPE`` was the plain string ``"global"``, which is also a legal
    agent id: ``granted(cfg, tool, "global")`` for a roster row spelled ``global`` collided
    with the global-scope query itself (F-186), and a caller holding that roster id had to
    remember a keyword (``agent=True``) to disambiguate. A caller who forgot it got the
    WRONG scope silently - no exception, no log line, just a resolved policy for the wrong
    entity, with nothing short of a differential battery able to catch it.

    A ``_GlobalScope`` instance has no ``__eq__`` of its own, so equality falls back to
    identity - it is never equal to any string a config or a caller could produce.
    Disambiguation is therefore structural, not a caller-supplied flag: ``scope is
    GLOBAL_SCOPE`` means "the global scope"; any other value - including the string
    ``"global"`` - means "look this id up in the agent roster", which is the CORRECT
    reading for an agent actually named ``global`` (the vendor gives that id no special
    meaning; it resolves exactly like one named ``w``). The ``agent: bool`` keyword
    ``granted()`` used to carry is gone: there is no longer a flag to forget.

    The one new way to get this backwards is the mirror image of the old bug: passing the
    STRING ``"global"`` where the SENTINEL was meant (asking about the true global scope by
    its old spelling instead of importing this constant). ``tests/
    test_toolgrant_caller_audit.py`` AST-walks every call to ``granted`` in ``clawseccheck/``
    and fails on exactly that literal, so a future caller cannot reintroduce either
    direction of the collision without a test naming the offending line.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "GLOBAL_SCOPE"


GLOBAL_SCOPE = _GlobalScope()

# TOOL_NAME_ALIASES (the tool-policy-shared bundle; a Map since 2026.9.2, its three pairs
# unchanged through openclaw@2026.10.9; openclaw@2026.10.10 adds "tool_call" ->
# "dispatch_action", compared whole against the EXECUTED Map on 2026-11-04). See the module
# docstring's "ALIAS TABLE" section for why this is not a copy of checks/_shared.py's/
# toolpolicy.py's two-entry tables, and why the fourth pair is build-gated. Grounded directly
# against the dist in tests/test_toolgrant_dist_grounding.py, never against either sibling copy.
_TOOL_NAME_ALIASES = {
    "bash": "exec",
    "apply-patch": "apply_patch",
    "tool_call": "dispatch_action",
    "cron": "automations",
}
# The first build whose resolver folds "tool_call" to "dispatch_action" and runs the matcher's
# legacyDispatcher rule (both absent from the 2026.10.9 dist, both present in 2026.10.10).
_TOOL_CALL_ALIAS_SINCE = (2026, 10, 10)
_DISPATCHER = "dispatch_action"
_LEGACY_DISPATCHER = "tool_call"


def _dispatcher_rules_apply(version) -> bool:
    """Does the build *version* fold ``tool_call`` and run ``legacyDispatcher``? ``None`` (or a
    malformed value) means the newest grounded build, where both rules exist."""
    if not isinstance(version, tuple) or len(version) < 3:
        return True
    head = version[:3]
    if not all(isinstance(part, int) and not isinstance(part, bool) for part in head):
        return True
    return head >= _TOOL_CALL_ALIAS_SINCE

# CORE_TOOL_GROUPS - the object the vendor's ``expandToolGroups`` actually consults
# (``TOOL_GROUPS = { ...CORE_TOOL_GROUPS }`` in tool-policy-shared, built by
# ``buildCoreToolGroupMap()`` in tool-catalog): "group:openclaw" plus one "group:<section>"
# per CORE_TOOL_SECTION_ORDER entry. Dumped by EXECUTING the installed dist, not transcribed -
# grounded against openclaw@2026.9.7 on 2026-09-30 (tests/_toolgrantoracle.py --tables), and
# compared WHOLE against a fresh execution by tests/test_toolgrant_dist_grounding.py. Versus
# 2026.9.2: group:fs gained "ls"; group:automation gained "plugins" and "openclaw";
# group:media gained "pdf"; group:openclaw gained "plugins", "openclaw" and "pdf".
# Versus 2026.9.5: group:openclaw and group:ui gained "theme" (a UI appearance tool).
# Versus 2026.9.6: three new catalog tools, each in group:openclaw plus one section group -
# "decision_evaluate" (group:agents, FIRST), "personal_instructions" (group:memory, last) and
# "presence" (group:sessions, FIRST). A fourth catalog tool, "transcripts", is in NO group and
# NO profile (tool-catalog lists it with profiles: [] and includeInSectionGroup: false), so
# it is absent from these tables and no named profile except "full" (allow "*") grants it.
# Re-grounded against openclaw@2026.10.1 (C-683); the only change from the tables above is two
# new catalog tools,
# "skills_search" and "skills_read" (sectionId agents, profiles ["coding"],
# includeInOpenClawGroup), each in group:agents and group:openclaw, after "skill_workshop".
# Re-grounded against openclaw@2026.11.5 (C-803; tables read by execution 2026-11-18): one new
# catalog tool, "sessions_create" (group:sessions and group:openclaw, right after "sessions";
# profiles coding and messaging), and one removal - "heartbeat_respond" is no longer in the
# catalog, so it left group:openclaw and group:automation (nothing in clawseccheck/ names it).
# This module is build-agnostic - it holds the newest grounded tables and carries no build
# window - so a config judged for an older install answers with these; that can only change
# the answer for the new names (skills_search, skills_read, sessions_create) and for
# heartbeat_respond, which a <=2026.11.4 "group:automation" grant no longer names; nothing in
# clawseccheck/ asks about any of them by name except the user-written alsoAllow candidate filter.
# Re-grounded against openclaw@2026.11.12 (C-811; tables read by execution 2026-11-30, the same on
# the 2026.11.11 tarball): one new catalog tool, "skill_library", split out of "skill_workshop"
# (Doctor extends policies that named skill_workshop, meta.migrations.skillLibraryToolSplit). It
# joined group:agents, group:openclaw and the coding profile, each right after "skill_workshop";
# no other table changed. Build-agnostic as above: on a <=2026.11.7 install these tables name a
# tool that build does not have, which changes no answer for any tool that build does have.
# Re-grounded against openclaw@2026.12.1 (tables read by execution 2026-12-02): one new catalog
# tool, "session_project" (moves the conversation into a project), right after "github_publish"
# in group:openclaw, group:sessions and the coding profile, and right after "sessions_spawn" in
# the messaging profile; no other table changed. Build-agnostic as above.
_CORE_TOOL_GROUPS = {
    "group:openclaw": [
        "decision_evaluate", "code_execution", "secrets", "web_search", "web_fetch", "x_search",
        "memory_search", "memory_get", "personal_instructions", "presence", "sessions",
        "sessions_create", "sessions_list", "sessions_history", "sessions_search", "conversations_list",
        "conversations_send", "conversations_turn", "sessions_send", "sessions_spawn",
        "github_identity_status", "github_publish", "session_project", "agents_wait",
        "sessions_yield", "subagents", "session_status", "suggest_task", "dismiss_task", "browser",
        "screen", "theme", "dashboard", "terminal", "portal", "show_widget", "message",
        "automations", "gateway", "plugins", "openclaw", "nodes", "computer", "mobile_ui",
        "agents_list", "get_goal", "create_goal", "update_goal", "progress_card", "ask_user",
        "skill_workshop", "skill_library", "skills_search", "skills_read", "view_image",
        "image_generate", "music_generate", "video_generate", "tts", "pdf",
    ],
    "group:fs": ["ls", "read", "write", "edit", "apply_patch"],
    "group:runtime": ["exec", "process", "code_execution", "secrets"],
    "group:web": ["web_search", "web_fetch", "x_search"],
    "group:memory": ["memory_search", "memory_get", "personal_instructions"],
    "group:sessions": [
        "presence", "sessions", "sessions_create", "sessions_list", "sessions_history",
        "sessions_search", "conversations_list", "conversations_send", "conversations_turn", "sessions_send",
        "sessions_spawn", "github_identity_status", "github_publish", "session_project",
        "agents_wait", "sessions_yield", "subagents", "session_status", "suggest_task",
        "dismiss_task",
    ],
    "group:ui": [
        "browser", "screen", "theme", "dashboard", "terminal", "portal", "canvas", "show_widget",
    ],
    "group:messaging": ["message"],
    "group:automation": ["automations", "gateway", "plugins", "openclaw"],
    "group:nodes": ["nodes", "computer", "mobile_ui"],
    "group:agents": [
        "decision_evaluate", "agents_list", "get_goal", "create_goal", "update_goal",
        "progress_card", "ask_user", "skill_workshop", "skill_library", "skills_search",
        "skills_read",
    ],
    "group:media": [
        "view_image", "image_generate", "music_generate", "video_generate", "tts", "pdf",
    ],
}

# CORE_TOOL_PROFILES - the literal object in tool-catalog, read through
# ``resolveCoreToolProfilePolicy(profile)`` for each key (an exact, case-sensitive object
# index). "full" is allow-all; the other three are the exact tool-id lists the runtime grants.
# Grounded against openclaw@2026.9.7 on 2026-09-30 by execution, and compared WHOLE against a
# fresh execution by tests/test_toolgrant_dist_grounding.py. Versus 2026.9.2: "gateway" joined
# minimal, coding AND messaging (the agent-facing gateway tool is now a default grant, which
# is why a "coding" agent can reach ``gateway``/``plugins`` without any allow entry);
# "plugins" joined coding; "ls" joined coding (already so on 2026.9.4). Versus 2026.9.5:
# "theme" joined coding and messaging. Versus 2026.9.6: "presence" joined minimal (first),
# and "decision_evaluate" (first), "personal_instructions" and "presence" joined coding and
# messaging - so a default "coding" or "messaging" agent is granted the new tools without any
# allow entry, and a "minimal" one is granted "presence". Re-grounded on 2026.10.1: "skills_search" and
# "skills_read" joined coding (after "skill_workshop"); no other profile gained them.
_CORE_TOOL_PROFILES = {
    "minimal": ["presence", "session_status", "gateway"],
    "coding": [
        "decision_evaluate", "ls", "read", "write", "edit", "apply_patch", "exec", "process",
        "code_execution", "secrets", "web_search", "web_fetch", "x_search", "memory_search",
        "memory_get", "personal_instructions", "presence", "sessions", "sessions_create",
        "sessions_list", "sessions_history", "sessions_search", "conversations_list", "conversations_send",
        "conversations_turn", "sessions_send", "sessions_spawn", "github_identity_status",
        "github_publish", "session_project", "agents_wait", "sessions_yield", "subagents",
        "session_status",
        "suggest_task", "dismiss_task", "screen", "theme", "dashboard", "terminal",
        "portal", "automations", "gateway", "plugins", "get_goal", "create_goal", "update_goal",
        "progress_card", "ask_user", "skill_workshop", "skill_library", "skills_search",
        "skills_read", "view_image", "image_generate", "music_generate", "video_generate",
        "bundle-mcp",
    ],
    "messaging": [
        "decision_evaluate", "secrets", "personal_instructions", "presence", "sessions",
        "sessions_create", "sessions_list", "sessions_history", "sessions_search", "conversations_list",
        "conversations_send", "conversations_turn", "sessions_send", "sessions_spawn",
        "session_project", "sessions_yield", "subagents", "session_status", "theme", "message",
        "gateway",
        "ask_user", "bundle-mcp",
    ],
    "full": ["*"],
}

_DEFAULT_AGENT_ID = "main"
# normalizeAgentId (dist agent-id-GA8mwdTG.mjs, openclaw@2026.9.3 - the bundle graph
# reshuffled around it, but the function body is byte-identical to the old
# agent-id-CeT3w4ap.js). Two-branch, unlike toolpolicy.py's own
# single-branch approximation: an id that ALREADY matches VALID_ID_RE is returned merely
# lowercased (a trailing/leading dash survives, e.g. "a-" -> "a-"); only an id that fails
# the pattern goes through the invalid-char-fold + dash-strip + 64-char-truncate slow path.
# Differentially verified over an edge table (including "a-", "-a", "_x", "---", a 70-char
# id) in tests/test_toolgrant_dist_grounding.py - the two branches disagree on "a-" alone.
_VALID_AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$", re.IGNORECASE)
_INVALID_AGENT_ID_CHARS_RE = re.compile(r"[^a-z0-9_-]+")
_AGENT_ID_MAX_LEN = 64


def _normalize_agent_id(value) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if _VALID_AGENT_ID_RE.match(text):
        return text.lower()
    folded = _INVALID_AGENT_ID_CHARS_RE.sub("-", text.lower()).strip("-")[:_AGENT_ID_MAX_LEN]
    return folded or _DEFAULT_AGENT_ID


def _normalize_tool_name(name, version=None) -> str:
    """normalizeToolPolicyName: trim + lowercase (non-strings fold to ""), then alias. The
    ``tool_call`` alias applies only on builds that have it (``_dispatcher_rules_apply``)."""
    text = name.strip().lower() if isinstance(name, str) else ""
    if text == _LEGACY_DISPATCHER and not _dispatcher_rules_apply(version):
        return text
    return _TOOL_NAME_ALIASES.get(text, text)


def _expand_groups(entries, version=None) -> list:
    """expandToolGroups: normalize each entry, expand a known group id to its members, dedup."""
    out: list = []
    for raw in entries or []:
        value = _normalize_tool_name(raw, version)
        if not value:
            continue
        members = _CORE_TOOL_GROUPS.get(value)
        for item in (members if members else (value,)):
            if item not in out:
                out.append(item)
    return out


def _matches(name: str, patterns) -> bool:
    """compileGlobPatterns + matchesAnyGlobPattern for one already-normalized tool name."""
    for pattern in patterns:
        if pattern == "*":
            return True
        if "*" not in pattern:
            if name == pattern:
                return True
            continue
        rx = ".*".join(re.escape(part) for part in pattern.split("*"))
        if re.fullmatch(rx, name):
            return True
    return False


def _policy_allows(name: str, policy, version=None) -> bool:
    """isToolAllowedByPolicyName + createToolPolicyMatcher: deny wins, then allow (empty
    allow == allow everything), then two implications: read=>skills_read (openclaw@2026.10.1,
    C-683; also needs ``read`` itself not denied) and write=>apply_patch.

    From openclaw@2026.10.10 the matcher's ``legacyDispatcher`` rule
    also tests the literal ``"tool_call"`` against deny and allow when ``name`` is
    ``dispatch_action``, so a pattern written for the old spelling (``tool_*``) still reaches
    the renamed tool. ``name`` is already normalized, so this fires for both spellings."""
    if not policy:
        return True
    legacy = name == _DISPATCHER and _dispatcher_rules_apply(version)
    deny = _expand_groups(policy.get("deny"), version)
    if _matches(name, deny) or (legacy and _matches(_LEGACY_DISPATCHER, deny)):
        return False
    allow = _expand_groups(policy.get("allow"), version)
    if not allow:
        return True
    if _matches(name, allow) or (legacy and _matches(_LEGACY_DISPATCHER, allow)):
        return True
    if name == "skills_read" and _matches("read", allow) and not _matches("read", deny):
        return True
    if name == "apply_patch" and _matches("write", allow):
        return True
    return False


def _union_allow(base, extra):
    """unionAllow (the sandbox-tool-policy bundle, re-read against openclaw@2026.9.5 on
    2026-09-19; behaviour covered by the battery): alsoAllow-only (or onto an empty allow)
    injects an implicit "*"; alsoAllow onto a real non-empty allow just unions in."""
    if not isinstance(extra, list) or not extra:
        return base
    if not isinstance(base, list) or not base:
        return ["*"] + list(extra)
    return list(base) + list(extra)


def _pick_policy(tools):
    """pickSandboxToolPolicy: the raw allow/alsoAllow/deny layer for one tools block."""
    if not isinstance(tools, dict):
        return None
    allow_raw = tools.get("allow")
    also_raw = tools.get("alsoAllow")
    if isinstance(allow_raw, list):
        allow = _union_allow(allow_raw, also_raw if isinstance(also_raw, list) else None)
    elif isinstance(also_raw, list) and also_raw:
        allow = _union_allow(None, also_raw)
    else:
        allow = None
    deny_raw = tools.get("deny")
    deny = deny_raw if isinstance(deny_raw, list) else None
    if allow is None and deny is None:
        return None
    return {"allow": allow, "deny": deny}


def _explicit_also_allow(tools):
    """resolveExplicitProfileAlsoAllow: tools.alsoAllow, only when it is really a list."""
    if isinstance(tools, dict) and isinstance(tools.get("alsoAllow"), list):
        return tools["alsoAllow"]
    return None


def _profile_policy(profile):
    """resolveToolProfilePolicy -> resolveCoreToolProfilePolicy: an EXACT, case-sensitive
    key lookup - "Coding"/" coding " match nothing, same as tools.profile everywhere else."""
    if not isinstance(profile, str) or not profile:
        return None
    resolved = _CORE_TOOL_PROFILES.get(profile)
    if resolved is None:
        return None
    return {"allow": list(resolved), "deny": None}


def _merge_also_allow(policy, also_allow):
    """mergeAlsoAllowPolicy: extend a profile policy's allow with alsoAllow, in place of a
    fresh policy object. A no-op when there is no profile policy or nothing to merge."""
    if not policy or not policy.get("allow") or not isinstance(also_allow, list) or not also_allow:
        return policy
    return {**policy, "allow": list(policy["allow"]) + list(also_allow)}


def _has_agent_roster(cfg: dict) -> bool:
    """hasAgentRosterProperty: does the config declare EITHER roster shape at all (even an
    empty/null one) -- as opposed to "resolves to a non-empty roster", which is a different
    and stronger question collector.agent_roster answers instead."""
    agents = cfg.get("agents")
    return isinstance(agents, dict) and ("entries" in agents or "list" in agents)


def _agent_entry_tools(cfg: dict, agent_id: str):
    """The matching roster entry's own ``tools`` block, or None if no entry resolves to
    this normalized id. Reuses collector.agent_roster (B-699: both roster shapes)."""
    target = _normalize_agent_id(agent_id)
    for agent in agent_roster(cfg):
        if _normalize_agent_id(agent.id) == target:
            return agent.entry.get("tools") if isinstance(agent.entry, dict) else None
    return None


def _agent_tools(cfg: dict, scope):
    """resolveEffectiveToolPolicy's agentTools derivation (the `agentTools` lines of
    agent-tools.policy-*.mjs, as of openclaw@2026.9.5): the
    resolved roster entry's tools, or -- ONLY when the config declares no roster at all,
    for ANY scope including GLOBAL_SCOPE -- agents.defaults.tools.

    ``scope`` is either the ``GLOBAL_SCOPE`` sentinel (``scope is GLOBAL_SCOPE``) or a
    declared agent id - any other value, including the string ``"global"``, a legal id the
    vendor treats like any other. The identity check is what makes the scope unspellable:
    no string a config can hold is ever ``is`` the sentinel object, so this branch can no
    longer be told the wrong answer by a caller forgetting a flag (there is none to forget)."""
    tools = None
    if scope is not GLOBAL_SCOPE:
        tools = _agent_entry_tools(cfg, scope)
    if tools is None and not _has_agent_roster(cfg):
        tools = dig(cfg, "agents.defaults.tools")
    return tools


def _resolved_profile(agent_tools, global_tools):
    """``agentTools?.profile ?? cfg.tools?.profile`` -- the ``tools.profile`` value that
    actually feeds resolution for one scope, split out of ``_policies`` (B-941)
    so ``_unresolved_profile`` below can ask about it without re-deriving the coalesce
    order. Never AND-ed with the global one -- an agent's own profile REPLACES it, exactly
    as ``_policies`` (and the module docstring's RESOLUTION ORDER) already document."""
    profile = agent_tools.get("profile") if isinstance(agent_tools, dict) else None
    if profile is None:
        profile = global_tools.get("profile") if isinstance(global_tools, dict) else None
    return profile


def _unresolved_profile(cfg: dict, scope=GLOBAL_SCOPE) -> bool:
    """True when the ``tools.profile`` value feeding ``scope``'s resolution
    (``_resolved_profile``) is PRESENT but not a real, resolvable profile -- ``_profile_
    policy`` returns ``None`` for it (wrong case, an unhashable list/dict, or simply not
    one of the four known names). A real OpenClaw could never load such a config
    (``ToolProfileSchema`` is a string enum), so this is the malformed-input class, not an
    ordinary "no profile set" (which is ``profile is None`` and returns ``False`` here).

    B-941: exists for ``checks/_capability.py``'s G1
    (``_b68_fs_tools_granted``) to tell THIS specific reason ``_policies(cfg, scope)`` can
    come back empty -- an unrecognised profile silently dropping out of the AND-ed list,
    the same way an absent one would -- apart from every OTHER reason it can be empty (a
    real config whose only ``tools`` key is an opaque ``byProvider``/``toolsBySender``
    layer this module cannot read at all, or genuinely nothing declared for that scope).
    Those other shapes are NOT this function's job -- conflating them would silently
    widen what "unresolved profile" means, a different malformed-input claim than the
    one this function makes. The ``byProvider``/``toolsBySender`` shape is a SEPARATE
    concern, handled by G1 consulting ``resolved_scopes(...).opaque`` directly instead
    (B-938) -- see ``tests/test_b737_permissive_default_scope.py::
    test_r3_named_byprovider_only_is_unknown_opaque``."""
    profile = _resolved_profile(_agent_tools(cfg, scope), cfg.get("tools"))
    return profile is not None and _profile_policy(profile) is None


def _policies(cfg: dict, scope=GLOBAL_SCOPE) -> list:
    """The exact ``[profilePolicy, globalPolicy, agentPolicy]`` list
    ``resolveConfiguredToolPolicies`` builds and ANDs together - split out of ``granted()``
    (B-737) so ``policy_layers()`` can ask which of these three layers actually constrains
    anything, without a second, driftable copy of the resolution order. ``granted()``'s
    answers are unchanged: it is now ``all(_policy_allows(name, p) for p in _policies(...))``,
    the same computation as before, just named.

    Caller's responsibility: ``cfg`` must already be a ``dict`` (``granted()`` and
    ``policy_layers()`` both guard this before calling in)."""
    agent_tools = _agent_tools(cfg, scope)
    global_tools = cfg.get("tools")

    profile = _resolved_profile(agent_tools, global_tools)

    also_allow = _explicit_also_allow(agent_tools)
    if also_allow is None:
        also_allow = _explicit_also_allow(global_tools)

    policies = []
    profile_policy = _merge_also_allow(_profile_policy(profile), also_allow)
    if profile_policy:
        policies.append(profile_policy)
    global_policy = _pick_policy(global_tools)
    if global_policy:
        policies.append(global_policy)
    agent_policy = _pick_policy(agent_tools)
    if agent_policy:
        policies.append(agent_policy)
    return policies


def granted(cfg: dict, tool: str, scope=GLOBAL_SCOPE, version=None) -> bool:
    """Is ``tool`` granted at ``scope`` (``GLOBAL_SCOPE``, or a declared agent id) by ``cfg``?

    The port of ``resolveConfiguredToolPolicies`` + ``isToolAllowedByPolicies`` - see the
    module docstring for the resolution order, the grounded tables, and what is
    deliberately not modelled (sandboxMode, extraPolicies).

    ``scope`` disambiguates by TYPE, not by a caller-supplied flag (C-561):
    pass the ``GLOBAL_SCOPE`` sentinel for the global scope, or any string (a roster id)
    otherwise - including the string ``"global"``, which the vendor treats as an ordinary
    agent id, never the global scope (executed: an agent with that id resolves exactly like
    one named ``w``). See ``GLOBAL_SCOPE``'s own docstring (the ``_GlobalScope`` class) for
    why this replaced an earlier ``agent: bool`` keyword a caller could forget to pass.

    ``version`` is the numeric build the answer is for (``(year, month, patch, ...)``);
    ``None`` means the newest grounded build. It changes only the ``tool_call`` /
    ``dispatch_action`` rules (see the module docstring's "ALIAS TABLE" section).
    """
    if not isinstance(cfg, dict):
        return False
    name = _normalize_tool_name(tool, version)
    return all(_policy_allows(name, policy, version) for policy in _policies(cfg, scope))


# Layers `resolved_scopes()`/`checks/_capability.py` cannot resolve and that CAN restrict.
# Their presence is treated as possible narrowing -- the quiet direction: it can cost a
# finding (an UNKNOWN in place of a WARN), never invent one. Moved here from `toolpolicy.py`
# by B-737 so there is one source of truth; `toolpolicy._OPAQUE_NARROWING_KEYS` is now an
# alias of this tuple, not a second copy that can drift out of sync with it (the drift that
# broke round 3 of B-737: `toolpolicy` already treated `byProvider`/`toolsBySender` as
# possible narrowing, but the checks-layer "declared" vocabulary being fixed here did not).
OPAQUE_NARROWING_KEYS = ("byProvider", "toolsBySender")

# The three list-valued policy keys `_pick_policy`/`_policy_allows` read. Used by
# `_block_well_formed` to reject a config whose `allow`/`alsoAllow`/`deny` is present but not
# actually a list (`"write"`, `{}`, ...) -- a shape `granted()` itself tolerates silently (via
# `isinstance(..., list)` guards that just drop it), but one `resolved_scopes()` must not
# treat as "no policy" the same way it treats a genuinely absent key.
_POLICY_LIST_KEYS = ("allow", "alsoAllow", "deny")


def policy_layers(cfg: dict, scope=GLOBAL_SCOPE) -> list:
    """The layers of ``_policies(cfg, scope)`` where a real, non-empty ``allow`` or ``deny``
    value constrains anything -- B-737's provenance test, over the SAME three-layer
    resolution order ``granted()`` ANDs together, never a fourth vocabulary of its own.

    An ``allow: []`` or a ``deny: []`` is a no-op in ``_policy_allows`` (an empty allow means
    "allow everything"; an empty deny denies nothing), so it is not counted as a layer here
    either -- the semantic test is "would the vendor answer differently with this layer
    removed?", not "is a key present". A profile policy built from ``alsoAllow`` alone (no
    ``profile`` set) still counts when its merged allow list is non-empty.

    Provenance is exactly "default" (``resolved_scopes``) when this list comes back empty:
    the vendor would resolve identically with every operator-written tool-policy input
    stripped out, so the grant this scope carries is OpenClaw's own permissive default, not
    anything the operator declared.
    """
    if not isinstance(cfg, dict):
        return []
    return [
        policy for policy in _policies(cfg, scope)
        if _expand_groups(policy.get("allow")) or _expand_groups(policy.get("deny"))
    ]


def _block_well_formed(tools) -> bool:
    """Is ``tools`` (a global, per-agent, or ``agents.defaults`` tools block) a shape
    ``resolved_scopes()`` can reason about at all? A schema-valid config can never fail this
    (``ToolProfileSchema`` is an enum and ``allow``/``alsoAllow``/``deny`` are arrays), so a
    failure here means the value is unparseable by the vendor too -- the quiet UNKNOWN
    direction, not a guess at what the operator meant."""
    if not isinstance(tools, dict):
        return False
    for key in _POLICY_LIST_KEYS:
        if key in tools and not isinstance(tools[key], list):
            return False
    if "profile" in tools:
        profile = tools["profile"]
        # An unhashable `profile` (a list or dict, same as a malformed `allow`/`deny`
        # above) must take the same quiet-UNKNOWN direction, not raise -- `in` against
        # the `_CORE_TOOL_PROFILES` dict below requires a hashable key. Mirrors the
        # isinstance(str) guard `_profile_policy` already uses for the same field.
        if not isinstance(profile, str) or profile not in _CORE_TOOL_PROFILES:
            return False
    return True


class ScopeResolution:
    """One scope the vendor actually resolves a tool policy for, plus B-737's provenance and
    opaqueness verdicts about it. Built only by ``resolved_scopes()``.

    ``label`` -- a short, human-readable name for wording a finding ("main", "ops", "default
    agent"); ``scope`` -- the value to pass as ``toolgrant.granted(cfg, tool, scope)``'s
    ``scope`` argument for THIS row (``GLOBAL_SCOPE``, a raw roster id, or ``""`` for an
    id-less ``agents.list`` element -- see ``resolved_scopes``); ``own_tools`` -- this scope's
    own ``tools`` block (or ``None``); ``entry`` -- the raw roster entry dict (``{}`` for the
    synthesised default agent); ``provenance`` -- ``"default"`` or ``"declared"``
    (``policy_layers(cfg, scope)`` non-empty); ``opaque`` -- true when the global or this
    scope's own tools carry an ``OPAQUE_NARROWING_KEYS`` key."""

    __slots__ = ("label", "scope", "own_tools", "entry", "provenance", "opaque")

    def __init__(self, label, scope, own_tools, entry, provenance, opaque):
        self.label = label
        self.scope = scope
        self.own_tools = own_tools
        self.entry = entry
        self.provenance = provenance
        self.opaque = opaque

    def __repr__(self) -> str:
        return f"ScopeResolution({self.label!r}, provenance={self.provenance!r}, opaque={self.opaque!r})"


def resolved_scopes(cfg: dict) -> "list[ScopeResolution] | None":
    """Every scope the vendor's resolver actually resolves a tool policy for, with B-737's
    provenance (``policy_layers``) and opaqueness (``OPAQUE_NARROWING_KEYS``) verdicts already
    attached -- the single place ``checks/_capability.py``'s not-enumerable B55/B68 branches
    ask "does *anything* the operator wrote decide this scope?" instead of each maintaining
    its own syntactic "declared" vocabulary (the bug class B-737 closes; see the module's
    ``toolgrant.py`` docstring's sibling in ``checks/_capability.py`` for the history).

    **Scope set = what the vendor resolves**, never an invented one:

    * A non-empty ``agent_roster(cfg)`` -- one scope per roster agent, queried by its raw id,
      or by ``""`` for an id-less ``agents.list`` element (``_agent_entry_tools`` normalises
      that to ``"main"`` and self-matches it, exactly as ``_agent_tools`` does for
      ``granted()``). ``GLOBAL_SCOPE`` is never included here: a session naming no explicit
      agent resolves to the DEFAULT roster agent (``resolveEffectiveToolPolicy``'s
      ``sessionAgentId``), not to a policy-free global scope.
    * An empty roster, or no roster key at all -- a single ``GLOBAL_SCOPE`` scope, whose own
      tools are ``agents.defaults.tools`` only when ``not _has_agent_roster(cfg)`` (matching
      ``_agent_tools`` exactly: the moment a roster key exists, even empty,
      ``agents.defaults.tools`` is dead weight).

    Returns ``None`` -- the caller keeps its base UNKNOWN, never a guess -- for any of:

    * ``cfg`` is not a ``dict`` (an empty one is an ordinary config: one GLOBAL scope);
    * the global ``tools`` block, an agent's own ``tools`` block, or (with no roster)
      ``agents.defaults.tools`` is present but not a well-formed policy block
      (``_block_well_formed``: not a mapping, a list/allow/deny key that isn't a list, or a
      ``profile`` string outside ``_CORE_TOOL_PROFILES``);
    * two roster agents normalise (``_normalize_agent_id``) to the same id -- the vendor takes
      the FIRST match and silently shadows the second, so which policy governs is ambiguous;
      the quiet direction is UNKNOWN, not a guess at which one the operator meant.

    A scope this function DOES return may still be **opaque** (a ``byProvider``/
    ``toolsBySender`` layer neither this module nor ``toolgrant.granted`` models) -- callers
    must skip those rows rather than treat their ``granted()`` answer as ground truth; this
    function only marks them, it does not filter them out, so a caller that wants a strict
    per-scope answer set (``checks/_capability.py``'s ``_fs_scope_grants``) does that itself.
    """
    if not isinstance(cfg, dict):
        return None
    if "tools" in cfg and not _block_well_formed(cfg["tools"]):
        return None
    global_tools = cfg.get("tools") if isinstance(cfg.get("tools"), dict) else {}
    global_opaque = any(key in global_tools for key in OPAQUE_NARROWING_KEYS)

    roster = agent_roster(cfg)
    rows = []
    if roster:
        seen_ids = set()
        for agent in roster:
            if not isinstance(agent.entry, dict):
                return None
            raw_id = agent.id if isinstance(agent.id, str) else ""
            normalized_id = _normalize_agent_id(raw_id)
            if normalized_id in seen_ids:
                return None
            seen_ids.add(normalized_id)
            own_tools = agent.entry.get("tools")
            if "tools" in agent.entry and not _block_well_formed(own_tools):
                return None
            rows.append((normalized_id, raw_id, own_tools, agent.entry))
    else:
        own_tools = None
        if not _has_agent_roster(cfg):
            own_tools = dig(cfg, "agents.defaults.tools")
            if own_tools is not None and not _block_well_formed(own_tools):
                return None
        rows.append(("default agent", GLOBAL_SCOPE, own_tools, {}))

    out = []
    for label, scope, own_tools, entry in rows:
        opaque = global_opaque or (
            isinstance(own_tools, dict) and any(key in own_tools for key in OPAQUE_NARROWING_KEYS)
        )
        provenance = "declared" if policy_layers(cfg, scope) else "default"
        out.append(ScopeResolution(label, scope, own_tools, entry, provenance, opaque))
    return out
