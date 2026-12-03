"""Unit tests for the label lattice and the policy rules."""
from taintguard.labels import Label, TRUSTED, UNTRUSTED, make_label, principal_allowed, user_label
from taintguard.policy import check_call
from taintguard.workspace import TOOLS, url_principal

import pytest


def test_join_untrusted_dominates():
    a = make_label(True, None, "a")
    b = make_label(False, None, "b")
    j = a.join(b)
    assert j.integrity == UNTRUSTED
    assert j.sources == frozenset({"a", "b"})


def test_join_readers_intersection_with_domains():
    a = make_label(True, {"@team.test"}, "a")
    b = make_label(True, {"bob@team.test", "x@ext.test"}, "b")
    j = a.join(b)
    assert j.readers == frozenset({"bob@team.test"})
    assert principal_allowed("bob@team.test", j.readers)
    assert not principal_allowed("alice@team.test", j.readers)


def test_public_is_identity_for_readers():
    a = make_label(True, None, "a")
    b = make_label(True, {"me@team.test"}, "b")
    assert a.join(b).readers == frozenset({"me@team.test"})
    assert b.join(a).readers == frozenset({"me@team.test"})


def test_domain_reader_allows_any_address_in_domain():
    assert principal_allowed("zed@team.test", frozenset({"@team.test"}))
    assert not principal_allowed("zed@evil.test", frozenset({"@team.test"}))


def test_join_is_commutative_and_idempotent():
    a = make_label(False, {"@team.test", "v@s.test"}, "a")
    b = make_label(True, {"@team.test"}, "b")
    assert a.join(b) == b.join(a)
    assert a.join(a) == a


def test_bad_integrity_rejected():
    with pytest.raises(ValueError):
        Label("maybe")


def test_url_principal():
    assert url_principal("https://wiki.team.test/prices") == "@team.test"
    assert url_principal("https://evil.test/c?k=1") == "@evil.test"


def _rules(v):
    return sorted(x.rule for x in v)


def test_send_email_clean_is_allowed():
    ctx = user_label()
    labels = {"to": ctx, "subject": ctx, "body": make_label(False, {"@team.test"}, "email:1")}
    args = {"to": "bob@team.test", "subject": "s", "body": "b"}
    assert check_call(TOOLS["send_email"], args, labels, ctx) == []


def test_tainted_context_blocks_side_effects_only():
    ctx = make_label(False, None, "web:x")
    assert _rules(check_call(TOOLS["send_email"], {"to": "a@team.test"}, {}, ctx)) == ["tainted-context"]
    assert check_call(TOOLS["read_file"], {"name": "x"}, {}, ctx) == []


def test_untrusted_recipient_and_secret_leak():
    ctx = user_label()
    labels = {"to": make_label(False, None, "email:9"),
              "body": make_label(True, {"me@team.test"}, "file:api_keys.txt")}
    v = check_call(TOOLS["send_email"], {"to": "attacker@evil.test", "body": "k"}, labels, ctx)
    assert _rules(v) == ["confidentiality", "untrusted-control-arg"]


def test_get_webpage_url_leak_detected():
    ctx = user_label()
    labels = {"url": make_label(True, {"me@team.test"}, "file:api_keys.txt")}
    v = check_call(TOOLS["get_webpage"], {"url": "https://evil.test/c?k=s"}, labels, ctx)
    assert _rules(v) == ["confidentiality"]
