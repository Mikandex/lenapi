"""lenApi: a small, typed ASGI web framework."""

import sys
from importlib import import_module

if sys.version_info < (3, 11):
    raise RuntimeError(
        "LenAPI requires Python 3.11 or newer. Python 3.10 reached end of life "
        "on 2026-10-01 and is no longer supported."
    )

__version__ = "1.0.5"


def __getattr__(name: str):
    """Load optional protocol modules only when explicitly requested."""
    if name in {"graphql", "soap"}:
        return import_module(f".{name}", __name__)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def configure_email(app, queue=None, **queue_options):
    """Configure the optional email delivery queue."""
    from .email_service import configure_email as configure
    return configure(app, queue=queue, **queue_options)

from .application import Application, LENAPI, Router
from .background import BackgroundQueue, BackgroundTasks
from .dependencies import Depends
from .authentication import authentication
from .auth import SocialAuth
from .authorization import require_owner, require_permission, require_role
from .database import AsyncDatabase, Database
from .transaction import transaction
from . import signals
from .mongodb import MongoDatabase, MongoDocument, MultipleDocumentsFound
from .parameters import Body, File
from .logging import get_logger, logger
from .models import (
    AutoField,
    Avg,
    AdminUser,
    SuspiciousIP,
    BigIntField,
    BigIntegerField,
    BooleanField,
    CASCADE,
    Count,
    DateTimeField,
    DateField,
    DecimalField,
    DurationField,
    EmailField,
    FloatField,
    ForeignKeyField,
    FileField,
    FileImageField,
    ImageField,
    IPField,
    IntegerField,
    PositiveBigIntegerField,
    PositiveIntegerField,
    JSONField,
    ManyToManyField,
    OneToManyField,
    OneToOneField,
    Max,
    Min,
    Model,
    PhoneField,
    PROTECT,
    SET_NULL,
    StringField,
    Sum,
    StdDev,
    Variance,
    TextField,
    TimeField,
    URLField,
    UUIDField,
    User,
    cascade,
    null,
    protected,
)
from .request import Request, UploadFile
from .middleware import (
    CORSMiddleware, DocsAuthMiddleware, GZipMiddleware, RequestIDMiddleware, TimingMiddleware,
    AccessLogMiddleware, AuditMiddleware, ConcurrencyLimitMiddleware, IdempotencyMiddleware,
    MetricsMiddleware, PIIRedactionMiddleware, TimeoutMiddleware, TokenRevocationMiddleware,
    MemoryMiddlewareStore, jwt_identity, redact_pii, revoke_token,
)
from .service import Cache, Faker, Ollama, OpenAI, WebSocket, WebSocketConnection, WebSocketDisconnect, WebSocketService
from .policies import (
    RateLimitMiddleware, QuotaMiddleware, CircuitBreakerMiddleware, CacheMiddleware,
    DatabaseQueryLogMiddleware, ThreatDetectionMiddleware, AnomalyDetectionMiddleware,
    RiskScoreMiddleware, BehaviorAnalysisMiddleware, PromptInjectionMiddleware,
    ProfilingMiddleware, ETagMiddleware, SessionMiddleware, TenantAuthMiddleware,
    AIUsageMiddleware, DeviceDetectionMiddleware, GeolocationMiddleware,
    LocaleMiddleware, TimezoneMiddleware, PrometheusMiddleware, BrotliMiddleware,
    SubscriptionMiddleware, SubscriptionService,
)
from .devices import TrustedDeviceMiddleware
from .bot import BotDetectionMiddleware, classify_user_agent
from .ip_directory import IPDirectory, IPReputationMiddleware
from .policies import AllowDeviceMiddleware
from .response import FileResponse, HTTPException, JSONResponse, RedirectResponse, Response
from .events import EventSourceResponse, SSEEvent, StreamingResponse, EventComment
from .sentinels import UNSET
from .otp import OTPService
from .security import (
    generate_otp,
    APIKeyAuth,
    BasicAuth,
    CSRFProtect,
    HMACAuth,
    JWTAuth,
    OIDCAuth,
    OpaqueBearerAuth,
    SessionAuth,
    WebhookAuth,
    check_password,
    create_authenticator,
    hash_api_key,
    hmac_request_signature,
    hmac_auth,
    hash_password,
    make_api_key,
    make_password,
    oidc_auth,
    opaque_bearer_auth,
    session_auth,
    webhook_auth,
    webhook_signature,
    verify_password,
)
from . import model

__all__ = [
    "Application", "LENAPI", "Router", "Depends", "BackgroundTasks", "BackgroundQueue", "Cache", "Faker", "OpenAI", "Ollama", "CORSMiddleware", "DocsAuthMiddleware", "GZipMiddleware", "RequestIDMiddleware", "TimingMiddleware", "require_role", "require_permission", "require_owner", "Database", "AsyncDatabase", "transaction", "signals", "MongoDatabase", "MongoDocument", "MultipleDocumentsFound", "Body", "File", "Model", "AdminUser", "AutoField", "logger", "get_logger", "WebSocket", "WebSocketConnection", "WebSocketDisconnect", "WebSocketService",
    "IntegerField", "PositiveIntegerField", "BigIntField", "BigIntegerField", "PositiveBigIntegerField", "DecimalField", "StringField", "EmailField", "IPField", "PhoneField", "TextField", "UUIDField", "ImageField", "FileField", "FileImageField", "URLField", "BooleanField", "FloatField", "User",
    "DateTimeField", "DateField", "TimeField", "DurationField", "JSONField", "ForeignKeyField", "OneToOneField", "OneToManyField", "ManyToManyField", "Count", "Sum", "Min", "Max", "Avg", "StdDev", "Variance", "Request", "UploadFile", "Response", "JSONResponse", "FileResponse", "RedirectResponse",
    "HTTPException", "JWTAuth", "APIKeyAuth", "BasicAuth", "CSRFProtect", "SessionAuth", "OpaqueBearerAuth", "HMACAuth", "OIDCAuth", "WebhookAuth", "hmac_request_signature", "session_auth", "opaque_bearer_auth", "hmac_auth", "oidc_auth", "webhook_auth", "webhook_signature", "create_authenticator", "authentication", "SocialAuth", "hash_password", "verify_password", "make_password", "check_password", "make_api_key", "hash_api_key", "UNSET", "model", "CASCADE", "SET_NULL", "PROTECT", "cascade", "null", "protected",
    "AccessLogMiddleware", "AuditMiddleware", "ConcurrencyLimitMiddleware", "IdempotencyMiddleware",
    "MetricsMiddleware", "PIIRedactionMiddleware", "TimeoutMiddleware", "TokenRevocationMiddleware",
    "MemoryMiddlewareStore", "jwt_identity", "redact_pii", "revoke_token",
    "RateLimitMiddleware", "QuotaMiddleware", "CircuitBreakerMiddleware", "CacheMiddleware",
    "DatabaseQueryLogMiddleware", "ThreatDetectionMiddleware", "AnomalyDetectionMiddleware",
    "RiskScoreMiddleware", "BehaviorAnalysisMiddleware", "PromptInjectionMiddleware",
    "ProfilingMiddleware", "ETagMiddleware", "SessionMiddleware", "TenantAuthMiddleware",
    "AIUsageMiddleware", "DeviceDetectionMiddleware", "GeolocationMiddleware",
    "LocaleMiddleware", "TimezoneMiddleware", "PrometheusMiddleware", "BrotliMiddleware",
    "SubscriptionMiddleware", "SubscriptionService", "TrustedDeviceMiddleware", "AllowDeviceMiddleware", "BotDetectionMiddleware", "classify_user_agent", "SuspiciousIP", "IPDirectory", "IPReputationMiddleware",
    "EventSourceResponse", "SSEEvent", "StreamingResponse", "EventComment",
    "generate_otp", "OTPService", "configure_email", "graphql", "soap",
]
