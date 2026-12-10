import logging

import pytest

from variamos_security.config import token_claims
from variamos_security.config.token_claims import (
    audience_host,
    claims_mode,
    claims_problem,
    jwt_audience,
    jwt_issuer,
)


@pytest.mark.parametrize(
    "payload, problem",
    [
        ({"iss": "variamos_ms_admin", "aud": ["variamos-platform", "app.variamos.com"]}, None),
        ({"iss": "variamos_ms_admin", "aud": "variamos-platform"}, None),
        ({"aud": "variamos-platform"}, "no issuer (iss)"),
        ({"iss": "other", "aud": "variamos-platform"}, 'issuer (iss) is not "variamos_ms_admin"'),
        # A token issued before 0.0.17 (Node): the host alone
        ({"iss": "variamos_ms_admin", "aud": "app.variamos.com"}, 'audience (aud) does not hold "variamos-platform"'),
        ({"iss": "variamos_ms_admin"}, 'audience (aud) does not hold "variamos-platform"'),
    ],
)
def test_names_what_is_wrong_with_the_claims(payload, problem):
    assert claims_problem(payload) == problem


def test_reads_the_expected_issuer_and_audience_from_the_environment(monkeypatch):
    monkeypatch.setenv("VARIAMOS_JWT_ISSUER", " issuer ")
    monkeypatch.setenv("VARIAMOS_JWT_AUDIENCE", "platform")

    assert claims_problem({"iss": "issuer", "aud": ["platform"]}) is None


@pytest.mark.parametrize("value, mode", [(None, "warn"), ("", "warn"), ("OFF", "off"), (" enforce ", "enforce")])
def test_reads_the_mode(monkeypatch, value, mode):
    if value is not None:
        monkeypatch.setenv("VARIAMOS_JWT_CLAIMS_MODE", value)

    assert claims_mode() == mode


def test_counts_an_unknown_mode_as_warn_and_says_it_once(monkeypatch, caplog):
    monkeypatch.setattr(token_claims, "_unknown_mode_logged", False)
    monkeypatch.setenv("VARIAMOS_JWT_CLAIMS_MODE", "strict")

    with caplog.at_level(logging.WARNING):
        assert claims_mode() == "warn"
        assert claims_mode() == "warn"

    assert caplog.text.count('"strict" is not one of off, warn, enforce') == 1


@pytest.mark.parametrize(
    "aud, host",
    [
        (["variamos-platform", "app.variamos.com"], "app.variamos.com"),
        ("app.variamos.com", "app.variamos.com"),
        ("variamos-platform", None),
        (None, None),
    ],
)
def test_finds_the_host_of_an_audience(aud, host):
    assert audience_host(aud) == host


# The empty-claim warning is given once per process: each test starts afresh
@pytest.fixture
def no_empty_claim_logged_yet(monkeypatch):
    monkeypatch.setattr(token_claims, "_empty_claim_logged", set())


CLAIM_VARIABLES = [
    ("VARIAMOS_JWT_ISSUER", jwt_issuer, "variamos_ms_admin"),
    ("VARIAMOS_JWT_AUDIENCE", jwt_audience, "variamos-platform"),
]


@pytest.mark.usefixtures("no_empty_claim_logged_yet")
@pytest.mark.parametrize("name, read, default", CLAIM_VARIABLES)
def test_is_the_default_without_the_variable_silently(monkeypatch, caplog, name, read, default):
    monkeypatch.delenv(name, raising=False)

    with caplog.at_level(logging.WARNING):
        assert read() == default

    assert caplog.text == ""


@pytest.mark.usefixtures("no_empty_claim_logged_yet")
@pytest.mark.parametrize("name, read, default", CLAIM_VARIABLES)
def test_reads_a_value_without_its_surrounding_spaces_silently(monkeypatch, caplog, name, read, default):
    monkeypatch.setenv(name, "  value-x ")

    with caplog.at_level(logging.WARNING):
        assert read() == "value-x"

    assert caplog.text == ""


@pytest.mark.usefixtures("no_empty_claim_logged_yet")
@pytest.mark.parametrize("value", ["", "   "])
@pytest.mark.parametrize("name, read, default", CLAIM_VARIABLES)
def test_uses_the_default_for_an_empty_value_and_says_it_naming_the_variable(
    monkeypatch, caplog, name, read, default, value
):
    monkeypatch.setenv(name, value)

    with caplog.at_level(logging.WARNING):
        assert read() == default

    assert [record.getMessage() for record in caplog.records] == [
        f'{name} is set but empty: "{default}" is used'
    ]


@pytest.mark.usefixtures("no_empty_claim_logged_yet")
@pytest.mark.parametrize("name, read, default", CLAIM_VARIABLES)
def test_says_it_once_per_process_not_at_every_token(monkeypatch, caplog, name, read, default):
    with caplog.at_level(logging.WARNING):
        monkeypatch.setenv(name, "")
        read()
        read()
        monkeypatch.setenv(name, " ")
        read()

    assert len(caplog.records) == 1


@pytest.mark.usefixtures("no_empty_claim_logged_yet")
def test_gives_an_empty_issuer_and_an_empty_audience_their_own_warning(monkeypatch, caplog):
    monkeypatch.setenv("VARIAMOS_JWT_ISSUER", "")
    monkeypatch.setenv("VARIAMOS_JWT_AUDIENCE", "")

    with caplog.at_level(logging.WARNING):
        assert claims_problem({}) == "no issuer (iss)"
        assert claims_problem({"iss": "variamos_ms_admin", "aud": ["variamos-platform", "host"]}) is None

    assert [record.getMessage() for record in caplog.records] == [
        'VARIAMOS_JWT_ISSUER is set but empty: "variamos_ms_admin" is used',
        'VARIAMOS_JWT_AUDIENCE is set but empty: "variamos-platform" is used',
    ]
