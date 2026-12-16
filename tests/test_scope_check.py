"""Tests for lib/scope_check.py (DNS stubbed via monkeypatch)."""
import pytest

import scope_check as sc


def rules(tmp_path, *lines):
    f = tmp_path / "scope.txt"
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sc.load_rules(str(f))


def in_scope(raw, r):
    return sc.verdict(raw, r) is None


def test_exact_host(tmp_path):
    r = rules(tmp_path, "example.com")
    assert in_scope("example.com", r)
    assert in_scope("http://example.com/path", r)
    assert not in_scope("evil.com", r)
    assert not in_scope("notexample.com", r)


def test_wildcard_matches_subdomain_not_apex(tmp_path):
    r = rules(tmp_path, "*.example.com")
    assert in_scope("a.example.com", r)
    assert in_scope("deep.sub.example.com", r)
    assert not in_scope("example.com", r)
    assert not in_scope("example.com.evil.com", r)


def test_wildcard_plus_apex(tmp_path):
    r = rules(tmp_path, "example.com", "*.example.com")
    assert in_scope("example.com", r)
    assert in_scope("api.example.com", r)


def test_port_rule_binds_to_that_port(tmp_path):
    r = rules(tmp_path, "example.com:443")
    assert in_scope("https://example.com", r)
    assert in_scope("example.com:443", r)
    assert not in_scope("example.com:8443", r)
    assert in_scope("http://example.com", r)


def test_portless_rule_covers_any_port(tmp_path):
    r = rules(tmp_path, "example.com")
    assert in_scope("example.com:8443", r)
    assert in_scope("https://example.com", r)


def test_bare_target_allowed_by_port_specific_rule(tmp_path):
    r = rules(tmp_path, "example.com:443")
    assert in_scope("example.com", r)


def test_exclusion_wins_over_allow(tmp_path):
    r = rules(tmp_path, "*.example.com", "!admin.example.com")
    assert in_scope("app.example.com", r)
    assert not in_scope("admin.example.com", r)


def test_port_exclusion_only_bites_named_port(tmp_path):
    r = rules(tmp_path, "example.com", "!example.com:8080")
    assert not in_scope("example.com:8080", r)
    assert in_scope("example.com:443", r)
    assert in_scope("example.com", r)


def test_cidr_membership(tmp_path):
    r = rules(tmp_path, "10.10.10.0/24")
    assert in_scope("10.10.10.5", r)
    assert in_scope("10.10.10.0/25", r)
    assert not in_scope("10.10.11.5", r)
    assert not in_scope("10.10.10.0/23", r)


def test_single_ip_with_port(tmp_path):
    r = rules(tmp_path, "10.10.10.5:22")
    assert in_scope("10.10.10.5:22", r)
    assert not in_scope("10.10.10.5:80", r)


def test_cidr_exclusion(tmp_path):
    r = rules(tmp_path, "10.0.0.0/8", "!10.1.2.0/24")
    assert in_scope("10.9.9.9", r)
    assert not in_scope("10.1.2.3", r)


def test_hostname_resolving_into_excluded_net(tmp_path, monkeypatch):
    import ipaddress
    r = rules(tmp_path, "*.example.com", "!10.0.0.0/8")
    monkeypatch.setattr(sc, "resolve", lambda h: [ipaddress.ip_network("10.1.1.1")])
    assert sc.verdict("internal.example.com", r) == "resolves to an excluded address"


def test_hostname_allowed_only_by_resolution(tmp_path, monkeypatch):
    import ipaddress
    r = rules(tmp_path, "192.168.1.0/24")
    monkeypatch.setattr(sc, "resolve", lambda h: [ipaddress.ip_network("192.168.1.50")])
    assert in_scope("host.local", r)
    monkeypatch.setattr(sc, "resolve", lambda h: [ipaddress.ip_network("8.8.8.8")])
    assert not in_scope("host.local", r)


def test_unresolvable_host_not_in_any_net_is_refused(tmp_path, monkeypatch):
    r = rules(tmp_path, "10.0.0.0/8")
    monkeypatch.setattr(sc, "resolve", lambda h: [])
    assert not in_scope("nowhere.example", r)


@pytest.mark.parametrize("bad", [
    "has space.com",
    "back\\slash.com",
    "example.com/24",
    "",
])
def test_unparseable_targets_refused(tmp_path, bad):
    r = rules(tmp_path, "example.com", "10.0.0.0/8")
    assert not in_scope(bad, r)


def test_bad_rule_raises(tmp_path):
    with pytest.raises(ValueError):
        rules(tmp_path, "*.10.0.0.0/8")
    with pytest.raises(ValueError):
        rules(tmp_path, "has space")


def test_empty_and_comment_lines_ignored(tmp_path):
    r = rules(tmp_path, "# a comment", "", "example.com  # trailing comment")
    assert in_scope("example.com", r)
    assert not in_scope("other.com", r)
