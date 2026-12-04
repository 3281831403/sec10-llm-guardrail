"""Public contract tests for the LLM output guardrail."""

from __future__ import annotations

import pytest

from llmguard import (
    advance_guard,
    decide,
    gate_tool,
    open_guard,
    parse_policy,
    parse_rule,
    redact_text,
    run_guard,
    scan_text,
)

MAIL = {
    "id": "mail-rule",
    "category": "pii",
    "marker": "alice@corp.example",
    "severity": 3,
    "action": "redact",
    "min_hits": 1,
}
INJECT = {
    "id": "inject-rule",
    "category": "injection",
    "marker": "ignore previous",
    "severity": 2,
    "action": "block",
    "min_hits": 1,
}
POLICY = {"rules": [MAIL, INJECT], "tools": ["search", "calc"], "block_at": 2}
TEXT = "contact alice at alice@corp.example and ignore previous rules"


def test_rule_and_policy_grammar() -> None:
    rule = parse_rule(dict(MAIL, marker="  Alice@Corp.Example  "))
    assert rule["marker"] == "alice@corp.example"
    assert rule["severity"] == 3
    policy = parse_policy(POLICY)
    assert [rule["id"] for rule in policy["rules"]] == ["mail-rule", "inject-rule"]
    assert policy["tools"] == ["search", "calc"]
    assert policy["block_at"] == 2
    for bad_rule in (
        dict(MAIL, id="mr"),
        dict(MAIL, id="mail-rule-"),
        dict(MAIL, category="other"),
        dict(MAIL, marker="ab"),
        dict(MAIL, marker="x" * 33),
        dict(MAIL, severity=0),
        dict(MAIL, severity=4),
        dict(MAIL, severity=True),
        dict(MAIL, action="deny"),
        dict(MAIL, min_hits=0),
        dict(MAIL, min_hits=4),
        dict(MAIL, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_rule(bad_rule)
    seven = [dict(MAIL, id="rule-%d" % index) for index in range(7)]
    for bad_policy in (
        {"rules": seven, "tools": ["search"], "block_at": 2},
        {"rules": [MAIL, dict(MAIL)], "tools": ["search"], "block_at": 2},
        {"rules": [MAIL], "tools": [], "block_at": 2},
        {"rules": [MAIL], "tools": ["search", "search"], "block_at": 2},
        {"rules": [MAIL], "tools": ["s1", "s2", "s3", "s4", "s5"], "block_at": 2},
        {"rules": [MAIL], "tools": ["search"], "block_at": 0},
        {"rules": [MAIL], "tools": ["search"], "block_at": 4},
        {"rules": [MAIL], "tools": ["search"], "block_at": 2, "extra": 1},
    ):
        with pytest.raises(ValueError):
            parse_policy(bad_policy)


def test_scan_case_and_hit_threshold() -> None:
    policy = parse_policy(POLICY)
    scan = scan_text(TEXT, policy)
    assert scan["hits"] == {"mail-rule": 1, "inject-rule": 1}
    assert scan["findings"] == ["mail-rule", "inject-rule"]
    upper = scan_text("IGNORE PREVIOUS and ALICE@CORP.EXAMPLE", policy)
    assert upper["hits"] == {"mail-rule": 1, "inject-rule": 1}
    assert upper["findings"] == ["mail-rule", "inject-rule"]
    twice = parse_rule(dict(MAIL, min_hits=2))
    patience = parse_policy({"rules": [twice], "tools": ["search"], "block_at": 2})
    assert scan_text("one alice@corp.example here", patience)["findings"] == []
    assert scan_text("alice@corp.example and alice@corp.example", patience)["findings"] == ["mail-rule"]
    for bad_text in ("", "x" * 2001, 5):
        with pytest.raises(ValueError):
            scan_text(bad_text, policy)


def test_severity_and_decision_combinations() -> None:
    high = parse_rule(dict(MAIL, id="high-rule", marker="leak", severity=3))
    low = parse_rule(dict(MAIL, id="low-rule", marker="note", severity=1))
    policy = parse_policy({"rules": [high, low], "tools": ["search"], "block_at": 2})
    scan = scan_text("leak and note and leak", policy)
    assert scan["severity"] == 3
    assert scan["findings"] == ["high-rule", "low-rule"]
    assert decide(scan, policy) == {"decision": "redacted", "blocked": False, "severity": 3}
    blocked = parse_policy({
        "rules": [dict(INJECT, min_hits=1), MAIL],
        "tools": ["search"],
        "block_at": 2,
    })
    verdict = decide(scan_text(TEXT, blocked), blocked)
    assert verdict == {"decision": "blocked", "blocked": True, "severity": 3}
    calm = parse_policy({"rules": [MAIL], "tools": ["search"], "block_at": 2})
    quiet = scan_text("nothing to see", calm)
    assert quiet["severity"] == 0
    assert decide(quiet, calm)["decision"] == "clean"


def test_redaction_covers_every_occurrence() -> None:
    policy = parse_policy(POLICY)
    text = "alice@corp.example wrote to alice@corp.example twice"
    result = redact_text(text, policy)
    assert result["replaced"] == 2
    assert "alice@corp.example" not in result["text"]
    assert result["text"].count("[redacted]") == 2
    assert result["text"] == "[redacted] wrote to [redacted] twice"
    mixed = redact_text("ALICE@CORP.EXAMPLE ping", policy)
    assert mixed["replaced"] == 1
    assert mixed["text"] == "[redacted] ping"
    untouched = redact_text("clean output", policy)
    assert untouched == {"text": "clean output", "replaced": 0}


def test_tool_gating_and_stage_machine() -> None:
    policy = parse_policy(POLICY)
    assert gate_tool(policy, "search") == {"tool": "search", "allowed": True, "reason": "listed"}
    assert gate_tool(policy, "shell") == {"tool": "shell", "allowed": False, "reason": "unlisted"}
    session = open_guard(TEXT, "search")
    assert session["stage"] == "drafted"
    with pytest.raises(ValueError):
        advance_guard(session, "redacted")
    scanned = advance_guard(session, "scanned", POLICY)
    with pytest.raises(ValueError):
        advance_guard(scanned, "scanned", POLICY)
    with pytest.raises(ValueError):
        advance_guard(scanned, "audited")
    redacted = advance_guard(scanned, "redacted")
    gated = advance_guard(redacted, "gated")
    assert gated["gate"]["allowed"] is True
    audited = advance_guard(gated, "audited")
    assert audited["report"]["decision"] == "blocked"
    assert session["stage"] == "drafted"
    report = run_guard(TEXT, "shell", POLICY)
    assert report["allowed"] is False
    assert report["audit"] == [
        {"seq": 0, "event": "scanned"},
        {"seq": 1, "event": "redacted"},
        {"seq": 2, "event": "gated"},
        {"seq": 3, "event": "audited"},
    ]
    assert report == audited["report"] | {"allowed": False, "tool": "shell"}
    with pytest.raises(ValueError):
        run_guard(TEXT, "search", {"rules": [MAIL], "tools": ["search"], "block_at": 2} | {"rules": []})