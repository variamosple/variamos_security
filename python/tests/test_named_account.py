"""
Tests for is_named_account and validate_named_account: rejects guest-only
sessions (case-insensitive Guest role) with 403 and unauthenticated requests
with 401.
"""

import jwt
import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from variamos_security import (
    SessionUser,
    VariamosSecurityException,
    get_private_key,
    is_named_account,
    validate_named_account,
    variamos_security_exception_handler,
)

from .conftest import session_claims


def _sign(roles, permissions=None, expires_in=900):
    claims = session_claims(roles, permissions or ["projects::query"], expires_in)
    if roles is None:
        del claims["roles"]
    return jwt.encode(claims, get_private_key(), algorithm="RS256")


def _client():
    app = FastAPI()
    app.add_exception_handler(VariamosSecurityException, variamos_security_exception_handler)

    @app.get("/named")
    def named(request: Request, user: SessionUser = Depends(is_named_account)):
        return {"user": user.user, "stateUser": request.state.user.id}

    return TestClient(app)


def test_lets_a_named_account_through_and_sets_request_state_user(python_keys):
    token = _sign(["Developer"])

    response = _client().get("/named", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json() == {"user": "ada", "stateUser": "user-1"}


def test_lets_through_a_session_holding_another_role_alongside_guest(python_keys):
    token = _sign(["Guest", "Developer"])

    response = _client().get("/named", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200


@pytest.mark.parametrize("roles", [None, []])
def test_lets_through_a_valid_session_with_no_roles(python_keys, roles):
    token = _sign(roles)

    response = _client().get("/named", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200


@pytest.mark.parametrize("roles", [["Guest"], ["guest"], ["GUEST"], ["Guest", "guest"], [" Guest "]])
def test_refuses_guest_only_sessions_with_403(python_keys, roles):
    token = _sign(roles)

    response = _client().get("/named", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 403
    assert response.json()["errorCode"] == 403
    assert response.json()["message"] == "Access denied, not enough permissions."


def test_refuses_unauthenticated_and_expired_sessions_with_401(python_keys):
    client = _client()
    expired = _sign(["Developer"], expires_in=-3600)

    assert client.get("/named").status_code == 401
    assert client.get("/named", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_cookie_guest_does_not_fall_back_to_named_header(python_keys):
    client = _client()
    client.cookies.set("authToken", _sign(["Guest"]))

    response = client.get("/named", headers={"Authorization": f"Bearer {_sign(['Developer'])}"})

    assert response.status_code == 403


def test_expired_cookie_falls_back_to_named_header(python_keys):
    client = _client()
    client.cookies.set("authToken", _sign(["Developer"], expires_in=-3600))

    response = client.get("/named", headers={"Authorization": f"Bearer {_sign(['Developer'])}"})

    assert response.status_code == 200


def test_validate_named_account_returns_403_for_guest_and_session_for_named(python_keys):
    assert validate_named_account(_sign(["guest"])).errorCode == 403
    assert validate_named_account(_sign(["Developer"])).errorCode is None
