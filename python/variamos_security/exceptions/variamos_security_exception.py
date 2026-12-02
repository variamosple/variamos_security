from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse
from variamos_security.model.response_model import ResponseModel

class VariamosSecurityException(HTTPException):
    def __init__(self, status_code: int, detail: ResponseModel, headers: dict = None):
        super().__init__(status_code=status_code, detail=detail, headers=headers)

async def variamos_security_exception_handler(request: Request, exc: VariamosSecurityException):
    """
    The error answer of the guards, as the Node library sends it: the
    ResponseModel at the root, its errorCode the HTTP status as a number,
    without empty fields (contract/error-answers.json). "error" holds the body
    up to 0.0.5, empty fields as null: kept for one version.
    """
    response: ResponseModel = exc.detail
    content = response.model_dump(exclude_none=True)
    content["error"] = response.model_dump()

    return JSONResponse(
        status_code=exc.status_code,
        content=content,
    )