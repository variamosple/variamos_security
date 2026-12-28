"""
What the verifier refuses, and with which status: claims checked as
VARIAMOS_JWT_CLAIMS_MODE says, a genuine token that is not a session, the key
it verifies with, and the token it reads when a request carries two.
"""

import json
import logging
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
import jwt

from variamos_security import (
    SessionUser,
    VariamosSecurityException,
    create_jwt,
    get_private_key,
    has_permissions,
    is_authenticated,
    load_keys,
    validate_session,
    validate_token,
    variamos_security_exception_handler,
)

PERMITTED = SessionUser(
    id="user-1", name="Ada", user="ada", email="ada@example.com",
    roles=["Developer"], permissions=["projects::query"],
)
NOT_PERMITTED = SessionUser(
    id="user-2", name="Bob", user="bob", email="bob@example.com",
    roles=["Developer"], permissions=["my-account::query"],
)


def _client():
    app = FastAPI()
    app.add_exception_handler(VariamosSecurityException, variamos_security_exception_handler)

    @app.get("/projects")
    def projects(user: SessionUser = Depends(has_permissions(["projects::query"]))):
        return {"user": user.user}

    @app.get("/me")
    def me(user: SessionUser = Depends(is_authenticated)):
        return {"user": user.user}

    return TestClient(app)


# --- issuer and audience -----------------------------------------------------


@pytest.mark.parametrize("kind", ["otherIssuer", "otherAudience"])
def test_accepts_and_logs_other_claims_by_default(node_tokens, kind, caplog):
    with caplog.at_level(logging.WARNING):
        response = validate_session(node_tokens[kind])

    assert response.errorCode is None
    assert "JWT accepted although" in caplog.text


@pytest.mark.parametrize("kind", ["otherIssuer", "otherAudience"])
def test_refuses_other_claims_when_enforced(node_tokens, kind, monkeypatch, caplog):
    monkeypatch.setenv("VARIAMOS_JWT_CLAIMS_MODE", "enforce")

    response = validate_session(node_tokens[kind])

    assert response.errorCode == 401
    assert "JWT refused" in caplog.text


def test_accepts_the_node_session_token_when_enforced(node_tokens, monkeypatch):
    monkeypatch.setenv("VARIAMOS_JWT_CLAIMS_MODE", "enforce")

    assert validate_session(node_tokens["session"]).errorCode is None


def test_says_nothing_about_the_claims_when_off(node_tokens, monkeypatch, caplog):
    monkeypatch.setenv("VARIAMOS_JWT_CLAIMS_MODE", "off")

    with caplog.at_level(logging.WARNING):
        assert validate_session(node_tokens["otherIssuer"]).errorCode is None

    assert "JWT" not in caplog.text


def test_answers_401_to_another_audience_through_fastapi_when_enforced(node_tokens, monkeypatch):
    monkeypatch.setenv("VARIAMOS_JWT_CLAIMS_MODE", "enforce")

    response = _client().get("/projects", headers={"Authorization": f"Bearer {node_tokens['otherAudience']}"})

    assert response.status_code == 401


# --- a genuine token that is not a session -----------------------------------


def _signed(payload):
    return jwt.encode(payload, get_private_key(), algorithm="RS256")


def test_answers_401_not_500_to_a_token_without_the_session_fields(python_keys, caplog):
    # 0.0.2 answered 500: the validation error of SessionInfo escaped
    token = _signed({"sub": "user-1", "email": "secret@example.com", "exp": 9999999999})

    response = _client().get("/projects", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401
    assert "not a session token: name (missing), userName (missing)" in caplog.text
    # The values of the token are not logged
    assert "secret@example.com" not in caplog.text


def test_answers_401_to_a_field_of_the_wrong_type(python_keys):
    token = _signed({"sub": "user-1", "name": "Ada", "userName": "ada", "email": "a@b.c", "roles": "Developer", "exp": 9999999999})

    assert validate_session(token).errorCode == 401


# --- dates of the token: as python-jose before 0.2.0 and the Node library ----

SESSION = {
    "sub": "user-1", "name": "Ada", "userName": "ada", "email": "a@b.c",
    "roles": ["Developer"], "permissions": ["projects::query"],
}


def test_accepts_an_iat_ahead_of_the_clock(python_keys):
    # The Node library checks iat against the clock only with maxTokenAge
    now = int(time.time())
    token = _signed({**SESSION, "iat": now + 3600, "exp": now + 7200})

    assert validate_session(token).errorCode is None


@pytest.mark.parametrize("iat", ["soon", "1767225600", 1.5, True, False, None, 90071992547409920])
def test_answers_401_to_an_iat_that_is_not_a_whole_number(python_keys, iat):
    token = jwt.PyJWS().encode(
        json.dumps({**SESSION, "iat": iat, "exp": 9999999999}).encode(),
        get_private_key(),
        algorithm="RS256",
    )

    assert validate_session(token).errorCode == 401


@pytest.mark.parametrize("exp", ["soon", "9999999999", 9999999999.5, True, False, None, 90071992547409920])
def test_answers_401_to_an_exp_that_is_not_a_whole_number(python_keys, exp):
    token = jwt.PyJWS().encode(
        json.dumps({**SESSION, "exp": exp}).encode(),
        get_private_key(),
        algorithm="RS256",
    )

    assert validate_token(token).errorCode == 401
    assert validate_session(token).errorCode == 401


def test_answers_401_to_a_token_not_valid_yet(python_keys):
    now = int(time.time())
    token = _signed({**SESSION, "nbf": now + 3600, "exp": now + 7200})

    assert validate_session(token).errorCode == 401


# --- key ---------------------------------------------------------------------


def test_verifies_with_the_public_half_of_a_private_key_alone(monkeypatch, python_key_pair, caplog):
    monkeypatch.setenv("VARIAMOS_PRIVATE_KEY_PATH", str(python_key_pair / "private.pem"))
    monkeypatch.delenv("VARIAMOS_PUBLIC_KEY_PATH", raising=False)
    monkeypatch.delenv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", raising=False)

    with caplog.at_level(logging.WARNING):
        load_keys()

    assert caplog.text.count("the public half of the private key verifies the session") == 1
    caplog.clear()

    token = create_jwt(PERMITTED)
    with caplog.at_level(logging.WARNING):
        assert validate_session(token).errorCode is None
        assert validate_session(token).errorCode is None

    assert "the public half of the private key verifies the session" not in caplog.text


def test_rotation_accepts_current_and_previous_keys_and_refuses_third_key(monkeypatch, tmp_path):
    current_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    previous_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    third_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    current_pub = tmp_path / "current.pub"
    previous_pub = tmp_path / "previous.pub"
    current_pub.write_bytes(
        current_private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    previous_pub.write_bytes(
        previous_private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    monkeypatch.delenv("VARIAMOS_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.setenv("VARIAMOS_PUBLIC_KEY_PATH", str(current_pub))
    monkeypatch.setenv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", str(previous_pub))
    load_keys()

    now = int(time.time())
    valid_claims = {**SESSION, "iat": now, "exp": now + 900}
    expired_claims = {**SESSION, "iat": now - 7200, "exp": now - 3600}

    current_token = jwt.encode(valid_claims, current_private, algorithm="RS256")
    previous_token = jwt.encode(valid_claims, previous_private, algorithm="RS256")
    expired_previous = jwt.encode(expired_claims, previous_private, algorithm="RS256")
    wrong_alg_previous = jwt.encode(valid_claims, previous_private, algorithm="RS384")
    third_token = jwt.encode(valid_claims, third_private, algorithm="RS256")

    assert validate_session(current_token).errorCode is None
    assert validate_session(previous_token).errorCode is None
    assert validate_token(expired_previous).errorCode is None
    assert validate_session(expired_previous).errorCode == 401
    assert validate_token(wrong_alg_previous).errorCode == 401
    assert validate_session(third_token).errorCode == 401


# --- two tokens in one request -----------------------------------------------


def test_reads_the_header_when_the_cookie_is_stale(python_keys, sign_expired):
    valid = create_jwt(PERMITTED)
    expired = sign_expired(PERMITTED)
    client = _client()
    client.cookies.set("authToken", expired)

    for path in ("/projects", "/me"):
        response = client.get(path, headers={"Authorization": f"Bearer {valid}"})
        assert response.status_code == 200, path


def test_reads_the_header_when_the_cookie_is_not_a_token(python_keys):
    client = _client()
    client.cookies.set("authToken", "not-a-token")

    response = client.get("/projects", headers={"Authorization": f"Bearer {create_jwt(PERMITTED)}"})

    assert response.status_code == 200


def test_keeps_the_cookie_answer_without_header(python_keys):
    client = _client()
    client.cookies.set("authToken", "not-a-token")

    assert client.get("/projects").status_code == 401


def test_does_not_try_the_header_to_gain_a_permission(python_keys):
    # A valid cookie without the permission is a 403: another token is not
    # tried to gain rights
    client = _client()
    client.cookies.set("authToken", create_jwt(NOT_PERMITTED))

    response = client.get("/projects", headers={"Authorization": f"Bearer {create_jwt(PERMITTED)}"})

    assert response.status_code == 403
