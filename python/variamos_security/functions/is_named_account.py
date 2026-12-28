import logging
from typing import List, Optional
from fastapi import Request
from variamos_security.model.response_model import ResponseModel
from variamos_security.model.session_info import SessionInfo
from variamos_security.model.session_user import SessionUser
from variamos_security.functions.is_authenticated import first_valid, get_tokens, validate_session
from variamos_security.functions.mappers import session_info_to_session_user
from variamos_security.exceptions.variamos_security_exception import VariamosSecurityException

logger = logging.getLogger(__name__)

_GUEST_ROLE = "guest"


def _is_guest_only(roles: Optional[List[str]]) -> bool:
    return bool(roles) and all(role.strip().lower() == _GUEST_ROLE for role in roles)


def validate_named_account(token: Optional[str]) -> ResponseModel[SessionInfo]:
    """
    Validates the session of a token, then checks that it does not belong to
    a guest-only session (holding only the Guest role, case-insensitive).
    """
    validation_response = validate_session(token)

    if validation_response.errorCode:
        return validation_response

    if _is_guest_only(validation_response.data.roles):
        return ResponseModel[SessionInfo]().with_error(403, "Access denied, not enough permissions.")

    return validation_response


def is_named_account(request: Request) -> SessionUser:
    """
    FastAPI dependency that lets through any valid session that is not
    guest-only; 401 without a valid session, 403 for a guest-only session.
    """
    try:
        validation_response = first_valid(get_tokens(request), validate_named_account)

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
        logger.error("Error verifying named account session: %s", err)
        raise VariamosSecurityException(status_code=500, detail=ResponseModel(errorCode=500, message="Internal server error"))
