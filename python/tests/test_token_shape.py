"""
The token shape contract shared with the Node library
(contract/token-shape.json): which genuine tokens are sessions, and with
which status each guard answers them. src/functions/TokenShape.test.ts plays
the same cases on the Node guards.
"""

import json
import logging

import pytest
import jwt

from variamos_security import get_private_key, validate_token

from .conftest import GUARD_PATHS, REPOSITORY, guard_client, session_claims

CONTRACT = json.loads((REPOSITORY / "contract" / "token-shape.json").read_text())


def _sign(claims):
    # The claims as they are: jwt.encode refuses to sign an iss that is not a
    # string, and the contract needs that token to see the guards refuse it
    return jwt.PyJWS().encode(json.dumps(claims).encode(), get_private_key(), algorithm="RS256")


def _claims_of(case):
    claims = {**session_claims(["Developer"], ["projects::query"], 900), **case.get("set", {})}
    for claim in case.get("remove", []):
        del claims[claim]
    return claims


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=lambda case: case["name"])
def test_token_shape_contract(case, python_keys):
    headers = {"Authorization": f"Bearer {_sign(_claims_of(case))}"}
    client = guard_client()

    statuses = {guard: client.get(path, headers=headers).status_code for guard, path in GUARD_PATHS.items()}

    assert statuses == case["expect"]


def test_names_the_claims_a_token_lacks_never_their_values(python_keys, caplog):
    claims = {**session_claims(["Developer"], [], 900), "sub": "", "email": 12345}

    with caplog.at_level(logging.ERROR):
        answer = validate_token(_sign(claims))

    assert answer.errorCode == 401
    assert "sub" in caplog.text
    assert "email" in caplog.text
    assert "12345" not in caplog.text
    assert "Ada" not in caplog.text
