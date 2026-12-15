import os
from pathlib import Path

WG_NETWORK = os.environ.get("WG_NETWORK", "10.77.0.0/24")
WG_PORT = int(os.environ.get("WG_PORT", "51871"))
WG_LAN_SLOTS = int(os.environ.get("WG_LAN_SLOTS", "0"))
WG_LAN_IP = os.environ.get("WG_LAN_IP", "192.168.1.1")
WG_ENDPOINT = os.environ.get("WG_ENDPOINT", "")
WG_PROXY_DOMAIN = os.environ.get("WG_PROXY_DOMAIN", "")
WG_PANEL_HOST = os.environ.get("WG_PANEL_HOST", "")

BASE_DIR = Path(__file__).resolve().parent
SECRET_KEY = os.environ["KEENETIC_SECRET_KEY"]
DEBUG = False
ALLOWED_HOSTS = [
    host.strip()
    for host in os.environ.get("KEENETIC_HOSTS", "localhost,127.0.0.1").split(",")
    if host.strip()
]
ROOT_URLCONF = "panel.urls"
INSTALLED_APPS = [
    "django.contrib.auth", "django.contrib.contenttypes",
    "django.contrib.sessions", "django.contrib.messages", "django.contrib.staticfiles",
    "panel",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
        "panel.context_processors.client_create_modal",
    ]},
}]
DATABASES = {"default": {
    "ENGINE": "django.db.backends.sqlite3",
    "NAME": os.environ.get("KEENETIC_DATABASE", BASE_DIR / "data.sqlite3"),
}}
AUTH_USER_MODEL = "panel.User"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": f"django.contrib.auth.password_validation.{name}"}
    for name in (
        "UserAttributeSimilarityValidator", "MinimumLengthValidator",
        "CommonPasswordValidator", "NumericPasswordValidator",
    )
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "overview"
LOGOUT_REDIRECT_URL = "login"
LANGUAGE_CODE = "ru"
TIME_ZONE = "Europe/Moscow"
USE_I18N = True
USE_TZ = True
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
# Host-prefixed cookies prevent a proxied subdomain planting parent cookies.
if WG_PROXY_DOMAIN and WG_PROXY_DOMAIN == WG_PANEL_HOST:
    SESSION_COOKIE_NAME = "__Host-keen-panel"
    CSRF_COOKIE_NAME = "__Host-keen-csrf"
    MESSAGE_STORAGE = "django.contrib.messages.storage.session.SessionStorage"
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
CSRF_TRUSTED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "KEENETIC_CSRF_TRUSTED_ORIGINS",
        ",".join(f"https://{host}" for host in ALLOWED_HOSTS if host not in {"localhost", "127.0.0.1"}),
    ).split(",")
    if origin.strip()
]
KEEN_WG_LOCK = str(DATABASES["default"]["NAME"]) + ".wg.lock"
