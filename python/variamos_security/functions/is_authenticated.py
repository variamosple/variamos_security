import logging
import re
from typing import List, Optional
from datetime import datetime, timezone
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from pydantic import ValidationError
from fastapi import Request
from variamos_security.config.security_config import get_private_key, get_public_key
from variamos_security.config.token_claims import (
    JWT_ALGORITHMS,
    JWT_CLOCK_TOLERANCE_SECONDS,
    claims_mode,
    claims_problem,
)
from variamos_security.model.session_info import SessionInfo
from variamos_security.model.session_user import SessionUser
from variamos_security.model.response_model import ResponseModel
from variamos_security.functions.mappers import session_info_to_session_user
from variamos_security.exceptions.variamos_security_exception import VariamosSecurityException

logger = logging.getLogger(__name__)

_SESSION_ERROR = "Error on session validation, please try again."

# The scheme of an Authorization header is case-insensitive (RFC 9110)
_BEARER = re.compile(r"^Bearer +(\S+)\s*$", re.IGNORECASE)


def bearer_token(header: Optional[str]) -> str:
    """
    The token of an "Authorization: Bearer <token>" header, whatever the case
    of the scheme, or an empty string when the header does not start with it.
    """
    match = _BEARER.match(header) if header else None
    return match.group(1) if match else ""



def get_token(request: Request) -> str:
    """
    The session token of a request: the authToken cookie, otherwise the
    Authorization: Bearer header. The guards read both tokens (get_tokens).
    """
    return request.cookies.get("authToken") or bearer_token(request.headers.get("Authorization"))



def get_tokens(request: Request) -> List[str]:
    """
    The session tokens a request carries, the cookie first, then the
    Authorization header when it holds another one: a stale cookie must not
    hide a valid header. At least one entry, empty without any token.
    """
    tokens = []
    cookie = request.cookies.get("authToken")
    if cookie:
        tokens.append(cookie)

    header_token = bearer_token(request.headers.get("Authorization"))
    if header_token and header_token not in tokens:
        tokens.append(header_token)

    return tokens or [""]



def first_valid(tokens: List[str], validate) -> ResponseModel:
    """
    The answer of validate for the first token it does not refuse as
    unauthenticated (401), or its answer for the last one. A valid token
    without the permission (403) ends the search: the next token is not
    tried to gain rights.
    """
    response = None
    for token in tokens:
        response = validate(token)
        if response.errorCode != 401:
            return response
    return response



def is_session_expired(expiration_date_in_seconds: Optional[int], tolerance_seconds: int = 0) -> bool:
    """
    Whether the session has expired, tolerance_seconds after its date for the
    clock difference between services: none by default, so the issuer
    refreshes a token as soon as it expires. validate_session gives
    JWT_CLOCK_TOLERANCE_SECONDS.
    """
    return (
        not expiration_date_in_seconds
        or datetime.now(timezone.utc).timestamp() > expiration_date_in_seconds + tolerance_seconds
    )



def _verification_key():
    """
    The public key, or the public half of the private key when only that one
    is configured (as the Node library does). A service that only verifies
    needs the public key alone.
    """
    public_key = get_public_key()
    if public_key:
        return public_key

    private_key = get_private_key()
    if private_key:
        logger.warning("No public key (VARIAMOS_PUBLIC_KEY_PATH): the public half of the private key verifies the session")
        # A public key given as the private key verifies as it is
        return private_key.public_key() if isinstance(private_key, RSAPrivateKey) else private_key

    return None



def validate_token(token: Optional[str]) -> ResponseModel[SessionInfo]:
    """
    Validates a session token: RS256 signature by the platform key, then its
    fields, then its issuer and audience as VARIAMOS_JWT_CLAIMS_MODE says
    (config/token_claims). An expired token is still returned:
    validate_session refuses it.
    """
    response = ResponseModel[SessionInfo]()

    if not token:
        return response.with_error(401, "Please log in.")

    key = _verification_key()

    if not key:
        logger.error("Public and/or private key not found")
        return response.with_error(401, _SESSION_ERROR)

    try:
        payload = jwt.decode(
            token,
            key,
            algorithms=JWT_ALGORITHMS,
            # The expiry is validate_session's, the issuer and audience
            # claims_mode's. iat is not checked against the clock, as the
            # Node library without maxTokenAge and python-jose before 0.2.0:
            # SessionInfo still refuses an iat that is not a number.
            options={"verify_exp": False, "verify_aud": False, "verify_iss": False, "verify_iat": False},
            leeway=JWT_CLOCK_TOLERANCE_SECONDS,
        )
    except jwt.PyJWTError as err:
        logger.error("Error verifying JWT: %s", err)
        return response.with_error(401, _SESSION_ERROR)

    try:
        session_info = SessionInfo(**payload)
    except ValidationError as err:
        # A genuine token without the fields of a session: no session
        # The field names and error types only, never the values
        fields = ", ".join(f"{'.'.join(str(part) for part in error['loc'])} ({error['type']})" for error in err.errors())
        logger.error("JWT refused, not a session token: %s", fields)
        return response.with_error(401, _SESSION_ERROR)

    problem = claims_problem(payload)
    if problem:
        mode = claims_mode()
        if mode == "enforce":
            logger.error("JWT refused: %s", problem)
            return response.with_error(401, _SESSION_ERROR)
        if mode == "warn":
            logger.warning("JWT accepted although %s", problem)

    return response.with_response(session_info)



def validate_session(token: Optional[str]) -> ResponseModel[SessionInfo]:
    validation_response: ResponseModel[SessionInfo] = validate_token(token)

    if validation_response.errorCode:
        return validation_response
    elif is_session_expired(validation_response.data.exp, JWT_CLOCK_TOLERANCE_SECONDS):
        return ResponseModel().with_error(401, "Your session has expired, please log in again.")

    return validation_response

def is_authenticated(request: Request) -> SessionUser:
    try:
        validation_response = first_valid(get_tokens(request), validate_session)

        if validation_response.errorCode:
            raise VariamosSecurityException(status_code=validation_response.errorCode, detail=validation_response)

        user = session_info_to_session_user(validation_response.data)
        if not user:
            raise VariamosSecurityException(status_code=401, detail=ResponseModel(errorCode=401, message="User not found in session"))

        request.state.user = user

        return user
    except VariamosSecurityException:
        raise
    except Exception as err:
        # A failure of the service, not of the session: 500, as has_roles and
        # has_permissions, so that the user is not signed out
        logger.error("Error verifying session: %s", err)
        raise VariamosSecurityException(status_code=500, detail=ResponseModel(errorCode=500, message="Internal server error"))


