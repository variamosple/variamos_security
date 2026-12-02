"""
The error answer contract shared with the Node library
(contract/error-answers.json): the status and the body of every 401, 403 and
500 of the guards. src/functions/ErrorAnswers.test.ts plays the same cases on
the Node guards.
"""

import importlib
import json

import pytest
from jose import jwt

from variamos_security import get_private_key

from .conftest import GUARD_PATHS, REPOSITORY, guard_client, session_claims

CONTRACT = json.loads((REPOSITORY / "contract" / "error-answers.json").read_text())

# The modules whose guard reads the tokens of the request
GUARD_MODULES = ("is_authenticated", "has_permissions", "has_roles")

# Kept for one version beside the fields of the contract (0.0.5 sent it)
LEGACY_FIELDS = ("error",)


@pytest.fixture
def tokens(python_keys):
    key = get_private_key().to_pem().decode("utf-8")

    def sign(roles, permissions, expires_in):
        return jwt.encode(session_claims(roles, permissions, expires_in), key, algorithm="RS256")

    return {
        "garbage": "not-a-token",
        "valid": sign(["Developer"], ["projects::query"], 900),
        "notPermitted": sign(["Guest"], ["my-account::query"], 900),
        "expired": sign(["Developer"], ["projects::query"], -3600),
    }


@pytest.fixture
def failing_request(monkeypatch):
    """Reading the tokens of a request fails, in every guard."""

    def fail(request):
        raise RuntimeError("headers unavailable")

    def arrange():
        for name in GUARD_MODULES:
            module = importlib.import_module(f"variamos_security.functions.{name}")
            monkeypatch.setattr(module, "get_tokens", fail)

    return arrange


def _answers(case, tokens):
    client = guard_client()
    if "cookie" in case:
        client.cookies.set("authToken", tokens[case["cookie"]])
    return {guard: client.get(path) for guard, path in GUARD_PATHS.items()}


def _without_legacy_fields(body):
    return {key: value for key, value in body.items() if key not in LEGACY_FIELDS}


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=lambda case: case["name"])
def test_error_answer_contract(case, tokens, failing_request):
    if case.get("failure"):
        failing_request()

    answers = _answers(case, tokens)

    for guard, answer in answers.items():
        status = case["expect"][guard]
        # A guard that lets the request through leaves the body to the route
        body = None if status == 200 else case["body"]
        actual = None if status == 200 else _without_legacy_fields(answer.json())
        assert (guard, answer.status_code, actual) == (guard, status, body)


# --- the fields kept for one version ----------------------------------------


def test_the_former_body_stays_under_error(tokens):
    answers = _answers({"cookie": "notPermitted"}, tokens)

    assert answers["permission"].json()["error"] == {
        "transactionId": None,
        "errorCode": 403,
        "message": "Access denied, not enough permissions.",
        "totalCount": None,
        "data": None,
    }


def test_a_500_keeps_the_former_body_too(tokens, failing_request):
    failing_request()

    answers = _answers({"cookie": "valid"}, tokens)

    for answer in answers.values():
        assert answer.json()["error"]["errorCode"] == 500


def test_an_unexpected_error_is_logged(tokens, failing_request, caplog):
    failing_request()

    _answers({"cookie": "valid"}, tokens)

    assert "Error verifying session: headers unavailable" in caplog.text
