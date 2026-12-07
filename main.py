from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from access_code import router as access_code_router
from activity_control import router as activity_control_router
from auth import register
from auth import router as auth_router
from email_verification import router as email_verification_router
from recipient import router as recipient_router
from recipient_release import router as recipient_release_router
from person_invitation import router as person_invitation_router
from recipient_assignment import router as recipient_assignment_router
from trusted_contact import router as trusted_contact_router
from vault import create_vault_item, update_vault_item
from vault import router as vault_router
from vault_files import router as vault_files_router
from vault_recovery import create_recovery
from vault_recovery import router as vault_recovery_router

app = FastAPI(title="AfterLifeVault API")
app.include_router(auth_router)
app.include_router(access_code_router)
app.include_router(activity_control_router)
app.include_router(email_verification_router)
app.include_router(recipient_router)
app.include_router(recipient_release_router)
app.include_router(person_invitation_router)
app.include_router(recipient_assignment_router)
app.include_router(trusted_contact_router)
app.include_router(vault_router)
app.include_router(vault_files_router)
app.include_router(vault_recovery_router)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(
    request: Request, exc: RequestValidationError,
) -> JSONResponse:
    endpoint = request.scope.get("endpoint")
    if endpoint in (create_vault_item, update_vault_item, create_recovery):
        return JSONResponse(status_code=422, content={"detail": "Geçersiz şifreli emanet isteği."})
    if request.url.path.startswith("/api/vault-release"):
        return JSONResponse(status_code=422, content={"detail": "Geçersiz alıcı açılım isteği."})
    if request.url.path.startswith("/api/activity-control"):
        return JSONResponse(status_code=422, content={"detail": "Geçersiz aktiflik veya onay isteği."})
    if any(
        request.url.path == path or request.url.path.startswith(path + "/")
        for path in ("/api/trusted-contacts", "/api/recipients", "/api/recipient-assignments", "/api/access-codes",
                     "/api/person-invitations")
    ):
        return JSONResponse(status_code=422, content={"detail": "Geçersiz kişi veya atama isteği."})
    if endpoint is not register:
        return await request_validation_exception_handler(request, exc)
    details = [{key: value for key, value in error.items() if key != "input"} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(details)})


@app.get("/health", include_in_schema=False)
async def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.exception_handler(status.HTTP_404_NOT_FOUND)
async def not_found_handler(
    request: Request,
    exc: StarletteHTTPException,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "İstenen kaynak bulunamadı."},
    )


@app.exception_handler(status.HTTP_403_FORBIDDEN)
async def forbidden_handler(
    request: Request,
    exc: StarletteHTTPException,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"detail": "Bu kaynağa erişim izniniz yok."},
    )


@app.get("/api/hello")
async def hello_api() -> dict[str, str]:
    return {"message": "Hello from FastAPI!"}
