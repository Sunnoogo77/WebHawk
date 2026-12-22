import pytest

from webhawk.redact import redact_header, redact_text, redact_url

FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxIn0" + ".c2lnbmF0dXJl"


@pytest.mark.parametrize(
    "secret",
    [
        FAKE_JWT,
        "AKIA" + "A1B2C3D4E5F6G7H8",
        "ghp_" + "a" * 36,
        "sk-" + "proj-" + "b" * 30,
        "AIza" + "c" * 35,
        "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----",
    ],
)
def test_known_formats(secret):
    assert secret not in redact_text(f"avant {secret} après")


def test_key_values():
    assert "hunter2" not in redact_text('{"password": "hunter2"} DB_PASS=hunter2')
    assert redact_text("ValueError: password=hunter2 x") == "ValueError: password=*** x"
    assert redact_text("page=2") == "page=2"
    assert "abcdefgh" not in redact_text("Authorization: Bearer abcdefgh")


def test_url():
    result = redact_url("https://moi:pw@a.test/x?api_key=ZZZ&page=2")
    assert result == "https://a.test/x?api_key=***&page=2"


def test_headers():
    assert redact_header("Set-Cookie", "sid=abc; Path=/; Secure") == "sid=***; Path=/; Secure"
    assert redact_header("Authorization", "x") == "***"
