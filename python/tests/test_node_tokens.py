"""
The Python verifier against a session token signed by the Node library of
this repository, as variamos_ms_admin signs them: what the 0.0.2 verifier
lacked (2026-11-10).
"""

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from variamos_security import (
    SessionUser,
    VariamosSecurityException,
    has_permissions,
    is_named_account,
    validate_session,
    variamos_security_exception_handler,
)


def test_reads_the_claims_of_a_node_token(node_keys):
    response = validate_session(node_keys)

    assert response.errorCode is None
    assert response.data.sub == "user-1"
    assert response.data.iss == "variamos_ms_admin"
    assert response.data.aud == ["variamos-platform", "app.variamos.com"]
    assert response.data.permissions == ["projects::query"]


def _app(permission):
    app = FastAPI()
    app.add_exception_handler(
        VariamosSecurityException, variamos_security_exception_handler
    )

    @app.get("/projects")
    def projects(user: SessionUser = Depends(has_permissions([permission]))):
        return {"user": user.user}

    @app.get("/named")
    def named(user: SessionUser = Depends(is_named_account)):
        return {"user": user.user}

    return TestClient(app)


def test_lets_a_node_token_through_a_permission_check(node_keys):
    client = _app("projects::query")

    response = client.get(
        "/projects", headers={"Authorization": f"Bearer {node_keys}"}
    )

    assert response.status_code == 200
    assert response.json() == {"user": "node-signed"}


def test_reads_a_node_token_from_the_session_cookie(node_keys):
    client = _app("projects::query")
    client.cookies.set("authToken", node_keys)

    assert client.get("/projects").status_code == 200


def test_refuses_a_node_token_without_the_permission(node_keys):
    client = _app("projects::delete")

    response = client.get(
        "/projects", headers={"Authorization": f"Bearer {node_keys}"}
    )

    assert response.status_code == 403


def test_reads_the_node_header_when_the_node_cookie_is_stale(node_tokens):
    # The case of SEC-01 with tokens of the Node issuer: the guards of both
    # libraries read the header (contract/token-reading.json)
    client = _app("projects::query")
    client.cookies.set("authToken", node_tokens["expired"])

    stale_alone = client.get("/projects")
    with_header = client.get(
        "/projects", headers={"Authorization": f"bearer {node_tokens['session']}"}
    )

    assert stale_alone.status_code == 401
    assert with_header.status_code == 200


def test_accepts_a_node_token_that_keeps_its_original_sign_in(node_tokens):
    # createJwt writes auth_time since 0.3.0, and keeps it when the session
    # is refreshed: one claim more, which this package does not read
    client = _app("projects::query")

    response = client.get(
        "/projects", headers={"Authorization": f"Bearer {node_tokens['refreshed']}"}
    )

    assert response.status_code == 200
    assert validate_session(node_tokens["refreshed"]).data.sub == "user-1"


def test_is_named_account_accepts_a_node_named_token_and_refuses_a_node_guest_token(node_tokens):
    client = _app("projects::query")

    named_response = client.get(
        "/named", headers={"Authorization": f"Bearer {node_tokens['session']}"}
    )
    guest_response = client.get(
        "/named", headers={"Authorization": f"Bearer {node_tokens['guest']}"}
    )

    assert named_response.status_code == 200
    assert guest_response.status_code == 403


def test_refuses_a_node_token_from_previous_key_without_previous_public_key_configured(node_tokens):
    assert validate_session(node_tokens["previousKey"]).errorCode == 401


def test_accepts_a_node_token_from_previous_key_during_key_rotation(node_tokens_with_previous):
    response = validate_session(node_tokens_with_previous["previousKey"])

    assert response.errorCode is None
    assert response.data.sub == "user-1"
