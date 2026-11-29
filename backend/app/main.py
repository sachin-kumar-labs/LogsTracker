from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.cache import (
    InvalidSessionIdError,
    SessionExpiredError,
    SessionNotFoundError,
)
from app.config import settings
from app.routers.logs import router as logs_router
from app.safeguards import (
    PayloadTooLargeError,
    RequestBodyLimitMiddleware,
    SafeguardError,
)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Full-Stack Log Analysis and Security Event Detection API",
    docs_url="/docs",
    redoc_url="/redoc",
)

# 1. ASGI Request Body Size Protection Middleware
app.add_middleware(
    RequestBodyLimitMiddleware,
    max_body_size=settings.max_request_body_size_bytes,
)

# 2. CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 3. Mount Application Routers
app.include_router(logs_router, prefix=f"{settings.API_V1_PREFIX}/logs", tags=["Logs"])
app.include_router(logs_router, prefix="/logs", tags=["Logs"], include_in_schema=False)


# Exception Handlers (Sanitized, zero internal stack traces or paths exposed)
@app.exception_handler(PayloadTooLargeError)
async def payload_too_large_handler(request: Request, exc: PayloadTooLargeError):
    return JSONResponse(
        status_code=413,
        content={"detail": exc.message, "code": exc.code},
    )


@app.exception_handler(SafeguardError)
async def safeguard_error_handler(request: Request, exc: SafeguardError):
    return JSONResponse(
        status_code=422,
        content={"detail": exc.message, "code": exc.code},
    )


@app.exception_handler(InvalidSessionIdError)
async def invalid_session_handler(request: Request, exc: InvalidSessionIdError):
    return JSONResponse(
        status_code=400,
        content={"detail": str(exc), "code": "INVALID_SESSION_ID"},
    )


@app.exception_handler(SessionNotFoundError)
async def session_not_found_handler(request: Request, exc: SessionNotFoundError):
    return JSONResponse(
        status_code=404,
        content={"detail": str(exc), "code": "SESSION_NOT_FOUND"},
    )


@app.exception_handler(SessionExpiredError)
async def session_expired_handler(request: Request, exc: SessionExpiredError):
    return JSONResponse(
        status_code=410,
        content={"detail": str(exc), "code": "SESSION_EXPIRED"},
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={
            "detail": "Invalid request parameter or payload schema.",
            "code": "VALIDATION_ERROR",
            "errors": [
                {
                    "loc": err["loc"],
                    "msg": err["msg"],
                    "type": err["type"],
                }
                for err in exc.errors()
            ],
        },
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "code": "HTTP_ERROR"},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    # Log securely, never leak stack trace or local directory paths to client
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An internal server error occurred. Please try again later.",
            "code": "INTERNAL_SERVER_ERROR",
        },
    )


@app.get("/api/v1/health", tags=["Health"])
@app.get("/health", tags=["Health"])
async def health_check():
    """Service health and readiness check."""
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
    }


@app.get("/", tags=["Root"])
async def root():
    return {
        "message": f"Welcome to {settings.PROJECT_NAME} API",
        "health": f"{settings.API_V1_PREFIX}/health",
        "documentation": "/docs",
    }
