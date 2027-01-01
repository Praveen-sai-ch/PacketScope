"""
Django settings for PacketScope.

Security posture:
- Local-only tool: Daphne binds strictly to 127.0.0.1:8000.
- Allowed hosts, CORS, CSRF, and WebSocket origins are restricted to localhost.
- Runs as a single ASGI process using InMemoryChannelLayer (no Redis needed).
"""

from pathlib import Path
import os
import secrets

BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"
UPLOAD_DIR = STORAGE_DIR / "uploads"
PCAP_STORE_DIR = STORAGE_DIR / "pcaps"
SAMPLES_DIR = BASE_DIR / "samples"

for directory in (STORAGE_DIR, UPLOAD_DIR, PCAP_STORE_DIR, SAMPLES_DIR):
    directory.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret_key() -> str:
    """Use env var when set, otherwise persist a random local dev key in storage/."""
    env_key = os.environ.get("PACKETSCOPE_SECRET_KEY")
    if env_key:
        return env_key
    key_file = STORAGE_DIR / ".secret_key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    key = secrets.token_urlsafe(50)
    key_file.write_text(key, encoding="utf-8")
    return key


SECRET_KEY = _load_or_create_secret_key()
DEBUG = os.environ.get("PACKETSCOPE_DEBUG", "1") == "1"

# Strict localhost-only binding
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

ALLOWED_ORIGINS = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
]

# WebSocket origin allowlist (matches frontend dev + local backend origins)
WS_ALLOWED_ORIGINS = list(ALLOWED_ORIGINS)

INSTALLED_APPS = [
    # Daphne must come before django.contrib.staticfiles so ASGI handles dev traffic
    "daphne",
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party
    "corsheaders",
    "rest_framework",
    "channels",
    # PacketScope app
    "analyzer.apps.AnalyzerConfig",
]

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "packetscope.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "packetscope.wsgi.application"
ASGI_APPLICATION = "packetscope.asgi.application"

# Single-process in-memory channel layer (no Redis required)
CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels.layers.InMemoryChannelLayer",
        "CONFIG": {
            "capacity": 2000,
            "expiry": 60,
        },
    }
}

# SQLite database (WAL mode enabled in analyzer.apps.AnalyzerConfig.ready)
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
        "OPTIONS": {
            "timeout": 20,
        },
    }
}

AUTH_PASSWORD_VALIDATORS = []

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# CORS & CSRF restricted to local PacketScope origins
CORS_ALLOWED_ORIGINS = ALLOWED_ORIGINS
CORS_ALLOW_CREDENTIALS = False
CSRF_TRUSTED_ORIGINS = ALLOWED_ORIGINS

REST_FRAMEWORK = {
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
    "DEFAULT_PARSER_CLASSES": [
        "rest_framework.parsers.JSONParser",
        "rest_framework.parsers.MultiPartParser",
        "rest_framework.parsers.FormParser",
    ],
    "UNAUTHENTICATED_USER": None,
}

# PacketScope operational limits & defaults
PACKETSCOPE = {
    "MAX_UPLOAD_SIZE_BYTES": 50 * 1024 * 1024,  # 50 MB max per PCAP upload
    "MAX_UPLOAD_PACKETS": 100_000,              # safety cap against huge files
    "ALLOWED_UPLOAD_EXTENSIONS": (".pcap", ".pcapng"),
    "CAPTURE_QUEUE_MAXSIZE": 5_000,             # bounded queue to protect RAM
    "CAPTURE_BATCH_SIZE": 100,                  # max packets per WS batch
    "CAPTURE_BATCH_INTERVAL_MS": 100,           # max latency before flushing batch
    "SINGLE_PROCESS_MODE": True,
}

DATA_UPLOAD_MAX_MEMORY_SIZE = PACKETSCOPE["MAX_UPLOAD_SIZE_BYTES"]
FILE_UPLOAD_MAX_MEMORY_SIZE = 10 * 1024 * 1024
