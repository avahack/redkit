"""Tests for lib/takeover_fp.py subdomain takeover matching and check()."""
import takeover_fp as t

DB = t.load_db()


def test_db_loaded_and_shaped():
    assert len(DB) > 50
    e = DB[0]
    for key in ("service", "cname", "fingerprint", "vulnerable", "status"):
        assert key in e


def test_match_by_cname_substring():
    svcs = [e["service"] for e in t.match("foo.s3.amazonaws.com", DB)]
    assert any("S3" in s for s in svcs)
    assert t.match("internal.corp.example.com", DB) == []


def test_body_fingerprint_vulnerable_is_high():
    hit = t.fingerprint_in_body("<Code>NoSuchBucket</Code> The specified bucket does not exist", DB)
    assert hit is not None and hit[1] == "HIGH"


def test_body_fingerprint_github_pages_has_no_cname_but_is_found():
    hit = t.fingerprint_in_body("There isn't a GitHub Pages site here.", DB)
    assert hit is not None
    assert "github" in hit[0]["service"].lower()


def test_body_fingerprint_clean_page_is_none():
    assert t.fingerprint_in_body("<html>Welcome to the real app</html>", DB) is None
    assert t.fingerprint_in_body("", DB) is None


def _stub(monkeypatch, cname="", nx=False, body=""):
    monkeypatch.setattr(t, "dig_cname", lambda h: cname)
    monkeypatch.setattr(t, "is_nxdomain", lambda n: nx)
    monkeypatch.setattr(t, "fetch_body", lambda h: body)


def test_check_no_cname_is_not_a_candidate(monkeypatch, capsys):
    _stub(monkeypatch, cname="")
    assert t.check("host.example.com") == 1
    assert capsys.readouterr().out == ""


def test_check_nxdomain_is_high(monkeypatch, capsys, tmp_path):
    _stub(monkeypatch, cname="app.herokuapp.com", nx=True)
    cf = tmp_path / "cand.txt"
    rc = t.check("sub.target.com", str(cf))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("HIGH\ta05-takeover\t")
    assert "NXDOMAIN" in out
    assert "sub.target.com" in cf.read_text()


def test_check_vulnerable_fingerprint_is_high(monkeypatch, capsys, tmp_path):
    _stub(monkeypatch, cname="foo.s3.amazonaws.com", nx=False,
          body="The specified bucket does not exist")
    cf = tmp_path / "cand.txt"
    rc = t.check("assets.target.com", str(cf))
    out = capsys.readouterr().out
    assert rc == 0 and out.startswith("HIGH\t")
    assert "assets.target.com -> foo.s3.amazonaws.com" in cf.read_text()


def test_check_clean_service_response_no_finding(monkeypatch, capsys):
    _stub(monkeypatch, cname="foo.s3.amazonaws.com", nx=False,
          body="<html>a perfectly normal claimed site</html>")
    rc = t.check("live.target.com")
    assert rc == 1
    assert capsys.readouterr().out.startswith("LOW\t")
