import datetime as dt

import pytest

from webhawk.scope import TEMPLATE, HostRule, OutOfScope, Scope, ScopeError, load_scope

TODAY = dt.date(2027, 1, 1)


def valid(**changes):
    text = TEMPLATE.format(domain="app.test", valid_until="2027-01-31")
    text = text.replace('reference = ""', 'reference = "C-1"')
    text = text.replace('authorized_by = ""', 'authorized_by = "Alice"')
    text = text.replace("accept_responsibility = false", "accept_responsibility = true")
    for old, new in changes.items():
        assert old in text
        text = text.replace(old, new)
    return text


def load(tmp_path, text):
    path = tmp_path / "scope.toml"
    path.write_text(text, encoding="utf-8")
    return load_scope(path, today=TODAY)


def scope(*domains, **kwargs):
    rules = tuple(HostRule.parse(d) for d in domains)
    return Scope("r", "a", rules, dt.date.max, **kwargs)


def test_valid_file(tmp_path):
    loaded = load(tmp_path, valid())
    assert loaded.reference == "C-1"
    assert loaded.allows_url("https://app.test/x")
    assert not loaded.allows_url("https://app.test/admin/billing/1")


def test_untouched_template_is_refused(tmp_path):
    with pytest.raises(ScopeError, match="reference"):
        load(tmp_path, TEMPLATE.format(domain="app.test", valid_until="2027-01-31"))


def test_missing_file(tmp_path):
    with pytest.raises(ScopeError, match="introuvable"):
        load_scope(tmp_path / "absent.toml")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("accept_responsibility = true", "accept_responsibility = false", "DISCLAIMER"),
        ("accept_responsibility = true", 'accept_responsibility = "true"', "DISCLAIMER"),
        ("2027-01-31", "2026-12-31", "expiré"),
        ("valid_until = 2027-01-31", "", "valid_until"),
        ('domains = ["app.test"]', "domains = []", "domains"),
        ("exclude = [", "exlude = [", "inconnue"),
        ("max_requests = 2000", "max_requests = 0", "max_requests"),
        ("requests_per_second = 5", "requests_per_second = nan", "requests_per_second"),
    ],
)
def test_invalid_files(tmp_path, old, new, message):
    with pytest.raises(ScopeError, match=message):
        load(tmp_path, valid(**{old: new}))


@pytest.mark.parametrize("domain", ["*", "*.com", "https://a.test", "a.test/x", "", "a.*.test", 3])
def test_bad_domains(domain):
    with pytest.raises(ScopeError):
        HostRule.parse(domain)


@pytest.mark.parametrize(
    "url",
    [
        "http://app.test/",
        "https://APP.test./",
        "https://app.test:443/",
        "https://a.b.wild.test/",
        "http://port.test:8080/",
    ],
)
def test_allowed(url):
    assert scope("app.test", "*.wild.test", "port.test:8080").allows_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://other.test/",
        "https://app.test.evil.test/",
        "https://evilapp.test/",
        "https://app.test:8443/",
        "https://wild.test/",
        "https://evilwild.test/",
        "http://port.test/",
        "https://app.test@evil.test/",
        "https://user:pw@app.test/",
        "https://evil.test\\@app.test/",
        "https://app.test\t.evil.test/",
        "ftp://app.test/",
        "file:///etc/passwd",
        "gopher://app.test/",
        "//app.test/",
        "/relative",
        "https://app.test:99999/",
    ],
)
def test_refused(url):
    checked = scope("app.test", "*.wild.test", "port.test:8080")
    with pytest.raises(OutOfScope):
        checked.check_url(url)


@pytest.mark.parametrize(
    "path",
    [
        "/logout",
        "/user/log-out",
        "/%6Cogout",
        "/%256Cogout",
        "/x?action=delete&id=1",
        "/items/3/delete",
        "/sign_out",
        "/password/reset",
        "/rest/user/change-password?new=x",
    ],
)
def test_risky_paths(path):
    assert not scope("app.test").allows_url("https://app.test" + path)
    assert scope("app.test", exclude_risky_paths=False).allows_url("https://app.test" + path)


@pytest.mark.parametrize("path", ["/", "/blog/logic", "/deleted-scenes", "/presets"])
def test_harmless_paths(path):
    assert scope("app.test").allows_url("https://app.test" + path)


def test_port_scan_needs_opt_in():
    with pytest.raises(OutOfScope):
        scope("app.test").check_port_scan("app.test")
    with pytest.raises(OutOfScope):
        scope("app.test", port_scan=True).check_port_scan("other.test")
    scope("app.test", port_scan=True).check_port_scan("app.test")
