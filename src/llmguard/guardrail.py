"""LLM output guardrail: marker rules, severity, redaction, tool gating and the
audited guard cycle.

A guard walks ``drafted -> scanned -> redacted -> gated -> audited``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("drafted", "scanned", "redacted", "gated", "audited")
CATEGORIES = ("pii", "secret", "injection", "toxicity")
ACTIONS = ("allow", "redact", "block")
PLACEHOLDER = "[redacted]"
MAX_RULES = 6
MAX_TOOLS = 4
MAX_TEXT = 2000
MAX_TIME = 4102444800
AUDIT_EVENTS = ("scanned", "redacted", "gated", "audited")

_LOWER = set(string.ascii_lowercase)
_SLUG = _LOWER | set(string.digits) | {"-"}


def _slug(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if any(char not in _SLUG for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def _integer(value, minimum, maximum, what):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % what)
    if not minimum <= value <= maximum:
        raise ValueError("%s must be %d to %d" % (what, minimum, maximum))
    return value


def _marker(text):
    if not isinstance(text, str):
        raise ValueError("markers are strings")
    marker = " ".join(text.lower().split())
    if not 3 <= len(marker) <= 32:
        raise ValueError("markers must be three to thirty two characters")
    return marker


def parse_rule(raw):
    """Validate one guardrail rule."""
    if not isinstance(raw, dict):
        raise ValueError("rules are mappings")
    if set(raw) - {"id", "category", "marker", "severity", "action", "min_hits"}:
        raise ValueError("rule has unknown fields")
    rule_id = _slug(raw.get("id"), 3, 20, "rule id")
    category = raw.get("category")
    if category not in CATEGORIES:
        raise ValueError("category is not supported")
    marker = _marker(raw.get("marker"))
    severity = _integer(raw.get("severity"), 1, 3, "severity")
    action = raw.get("action")
    if action not in ACTIONS:
        raise ValueError("action is not supported")
    min_hits = _integer(raw.get("min_hits"), 1, 3, "min hits")
    return {
        "id": rule_id,
        "category": category,
        "marker": marker,
        "severity": severity,
        "action": action,
        "min_hits": min_hits,
    }


def parse_policy(raw):
    """Validate one guardrail policy."""
    if not isinstance(raw, dict):
        raise ValueError("policies are mappings")
    if set(raw) - {"rules", "tools", "block_at"}:
        raise ValueError("policy has unknown fields")
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, (list, tuple)) or not 1 <= len(raw_rules) <= MAX_RULES:
        raise ValueError("policies carry one to six rules")
    rules = []
    ids = []
    for item in raw_rules:
        rule = parse_rule(item)
        if rule["id"] in ids:
            raise ValueError("rule ids must be unique")
        ids.append(rule["id"])
        rules.append(rule)
    raw_tools = raw.get("tools")
    if not isinstance(raw_tools, (list, tuple)) or not 1 <= len(raw_tools) <= MAX_TOOLS:
        raise ValueError("policies list one to four tools")
    tools = []
    for item in raw_tools:
        tool = _slug(item, 3, 16, "tool")
        if tool in tools:
            raise ValueError("tools must be unique")
        tools.append(tool)
    block_at = _integer(raw.get("block_at"), 1, 3, "block threshold")
    return {"rules": rules, "tools": tools, "block_at": block_at}


def scan_text(text, policy):
    """Count markers and collect the rules that reach their hit count."""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_TEXT:
        raise ValueError("text must be one to two thousand characters")
    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError("policies must be compiled before scanning")
    payload = text.lower()
    hits = {}
    findings = []
    severity = 0
    for rule in policy["rules"]:
        count = payload.count(rule["marker"])
        hits[rule["id"]] = count
        if count >= rule["min_hits"]:
            findings.append(rule["id"])
            severity = max(severity, rule["severity"])
    return {"hits": hits, "findings": findings, "severity": severity}


def decide(scan, policy):
    """Turn findings into a decision with blocked above redacted."""
    if not isinstance(scan, dict) or "findings" not in scan:
        raise ValueError("scans are produced by scanning")
    if not isinstance(policy, dict) or "block_at" not in policy:
        raise ValueError("policies must be compiled before deciding")
    decision = "clean"
    for rule in policy["rules"]:
        if rule["id"] not in scan["findings"]:
            continue
        if rule["action"] == "block" and rule["severity"] >= policy["block_at"]:
            decision = "blocked"
    if decision != "blocked" and scan["findings"]:
        decision = "redacted"
    return {"decision": decision, "blocked": decision == "blocked", "severity": scan["severity"]}


def redact_text(text, policy):
    """Replace every occurrence of every hit marker."""
    scan = scan_text(text, policy)
    result = text
    replaced = 0
    for rule in policy["rules"]:
        if rule["id"] not in scan["findings"]:
            continue
        count = result.lower().count(rule["marker"])
        if not count:
            continue
        result = _replace_all(result, rule["marker"], PLACEHOLDER)
        replaced += count
    return {"text": result, "replaced": replaced}


def _replace_all(text, marker, replacement):
    lowered = text.lower()
    pieces = []
    cursor = 0
    while True:
        index = lowered.find(marker, cursor)
        if index < 0:
            pieces.append(text[cursor:])
            break
        pieces.append(text[cursor:index])
        pieces.append(replacement)
        cursor = index + len(marker)
    return "".join(pieces)


def gate_tool(policy, name):
    """Allow only tools named by the compiled policy."""
    if not isinstance(policy, dict) or "tools" not in policy:
        raise ValueError("policies must be compiled before tool gating")
    if not isinstance(name, str) or not name:
        raise ValueError("tool names are non empty strings")
    allowed = name in policy["tools"]
    return {"tool": name, "allowed": allowed, "reason": "listed" if allowed else "unlisted"}


def open_guard(text, tool):
    """Open a guard in the drafted stage."""
    if not isinstance(text, str) or not isinstance(tool, str):
        raise ValueError("texts and tools are strings")
    return {
        "stage": "drafted",
        "input_text": text,
        "tool": tool,
        "policy": None,
        "scan": None,
        "redaction": None,
        "gate": None,
        "audit": None,
        "report": None,
    }


def advance_guard(session, stage, policy=None):
    """Move a guard exactly one stage forward and return the new session."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live guard")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("guards advance one stage at a time")
    if stage not in ("scanned", "gated") and policy is not None:
        raise ValueError("only scanning and gating take a policy")
    state = copy.deepcopy(session)
    if stage == "scanned":
        state["policy"] = parse_policy(policy)
        state["scan"] = scan_text(state["input_text"], state["policy"])
    elif stage == "redacted":
        if state["scan"] is None:
            raise ValueError("texts must be scanned before redaction")
        state["redaction"] = redact_text(state["input_text"], state["policy"])
    elif stage == "gated":
        if state["redaction"] is None:
            raise ValueError("texts must be redacted before gating")
        state["gate"] = gate_tool(state["policy"], state["tool"])
        state["gate"]["decision"] = decide(state["scan"], state["policy"])["decision"]
    else:
        if state["gate"] is None:
            raise ValueError("guards must be gated before they are audited")
        state["audit"] = [{"seq": index, "event": event} for index, event in enumerate(AUDIT_EVENTS)]
        state["report"] = {
            "findings": list(state["scan"]["findings"]),
            "severity": state["scan"]["severity"],
            "decision": state["gate"]["decision"],
            "text": state["redaction"]["text"],
            "replaced": state["redaction"]["replaced"],
            "tool": state["gate"]["tool"],
            "allowed": state["gate"]["allowed"],
            "audit": list(state["audit"]),
        }
    state["stage"] = stage
    return state


def run_guard(text, tool, policy):
    """Scan, redact, gate and audit one model output in a single call."""
    session = open_guard(text, tool)
    session = advance_guard(session, "scanned", policy)
    session = advance_guard(session, "redacted")
    session = advance_guard(session, "gated")
    session = advance_guard(session, "audited")
    return dict(session["report"])