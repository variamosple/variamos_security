"""
The token reading contract shared with the Node library
(contract/token-reading.json): which token a guard reads when a request
carries a cookie, an Authorization header or both, and with which status it
answers. src/functions/TokenReading.test.ts plays the same cases on the Node
guards.
"""

import json
import re
import time

import pytest
from jose import jwt

from variamos_security import (
    bearer_token,
    get_private_key,
    get_token,
    get_tokens,
    is_session_expired,
)

from .conftest import GUARD_PATHS, REPOSITORY, guard_client, session_claims

CONTRACT = json.loads((REPOSITORY / "contract" / "token-reading.json").read_text())


@pytest.fixture
def tokens(python_keys):
    key = get_private_key().to_pem().decode("utf-8")

    def sign(roles, permissions, expires_in):
        return jwt.encode(session_claims(roles, permissions, expires_in), key, algorithm="RS256")

    permitted = (["Developer"], ["projects::query"])
    return {
        "garbage": "not-a-token",
        "valid": sign(*permitted, 900),
        "notPermitted": sign(["Guest"], ["my-account::query"], 900),
        "expired": sign(*permitted, -3600),
        "recentlyExpired": sign(*permitted, -10),
        "lateExpired": sign(*permitted, -60),
    }


def _fill(template, tokens):
    return re.sub(r"\{(\w+)\}", lambda match: tokens[match.group(1)], template)


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=lambda case: case["name"])
def test_token_reading_contract(case, tokens):
    client = guard_client()
    if "cookie" in case:
        client.cookies.set("authToken", tokens[case["cookie"]])
    headers = {}
    if "authorization" in case:
        headers["Authorization"] = _fill(case["authorization"], tokens)

    statuses = {guard: client.get(path, headers=headers).status_code for guard, path in GUARD_PATHS.items()}

    assert statuses == case["expect"]


# --- the pieces --------------------------------------------------------------


def test_bearer_token_reads_the_scheme_whatever_its_case():
    assert bearer_token("Bearer abc") == "abc"
    assert bearer_token("bearer abc") == "abc"
    assert bearer_token("BeArEr   abc  ") == "abc"


@pytest.mark.parametrize("header", [None, "", "abc", "Basic Bearer abc", "Bearer", "Bearer "])
def test_bearer_token_gives_nothing_without_the_scheme_at_the_start(header):
    assert bearer_token(header) == ""


class _Request:
    def __init__(self, cookies, headers):
        self.cookies = cookies
        self.headers = headers


def test_get_token_and_get_tokens_read_the_scheme_whatever_its_case():
    request = _Request({}, {"Authorization": "bearer abc"})

    assert get_token(request) == "abc"
    assert get_tokens(request) == ["abc"]


def test_is_session_expired_has_no_tolerance_by_default():
    now = int(time.time())

    assert is_session_expired(now - 10) is True
    assert is_session_expired(now + 10) is False
    assert is_session_expired(None) is True


def test_is_session_expired_applies_the_tolerance_it_is_given():
    now = int(time.time())

    assert is_session_expired(now - 10, 30) is False
    assert is_session_expired(now - 60, 30) is True
