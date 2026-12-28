from typing import List, Optional, Union
from pydantic import BaseModel, Field, StrictInt, field_validator

_MAX_SAFE_INTEGER = 9007199254740991


class SessionInfo(BaseModel):
    # The account: a token without one is no session (as in the Node library)
    sub: str = Field(min_length=1)
    name: str
    userName: str
    email: str
    roles: Optional[List[str]] = None
    permissions: Optional[List[str]] = None
    # Who signed the token: variamos_ms_admin since variamos-security 0.0.17
    # (Node). Older tokens have none.
    iss: Optional[str] = None
    # The host alone in older tokens, [platform, host] since 0.0.17 (Node)
    aud: Optional[Union[str, List[str]]] = None
    iat: Optional[StrictInt] = Field(default=None, ge=-_MAX_SAFE_INTEGER, le=_MAX_SAFE_INTEGER)
    exp: Optional[StrictInt] = Field(default=None, ge=-_MAX_SAFE_INTEGER, le=_MAX_SAFE_INTEGER)

    @field_validator("iat", "exp", mode="before")
    @classmethod
    def _reject_null_timestamp(cls, value):
        if value is None:
            raise ValueError("must be an integer")
        return value
