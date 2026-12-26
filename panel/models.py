import re

from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q
from django.utils import timezone

from . import wg_config


DOMAIN_RE = re.compile(
    r"(?=^.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z"
)
ROUTER_DOMAIN_RE = re.compile(
    r"(?=^.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,2}"
    r"[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z"
)
ROUTER_DOMAIN_PATTERN = (
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,2}"
    r"[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
)


def validate_domain(value):
    if not DOMAIN_RE.fullmatch(value):
        raise ValidationError("Введите домен без протокола, пути и порта.")


class User(AbstractUser):
    must_change_password = models.BooleanField(default=False)


class RouterCertificate(models.Model):
    """Short-lived hints for re-enrolment. No plaintext names or credentials."""
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
    lookup = models.CharField(max_length=64, unique=True, editable=False)
    sealed = models.TextField(editable=False)
    expires_at = models.DateTimeField(db_index=True, editable=False)


class Router(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name="routers")
    name = models.CharField("Название", max_length=100)
    model = models.CharField("Модель", max_length=100, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    @property
    def wg_filename(self):
        return wg_config.filename(self.name, self.pk)

    def __str__(self):
        return self.name


class WireGuardLease(models.Model):
    # Keep a detached address out of the pool until in-flight requests drain.
    released_at = models.DateTimeField(null=True, editable=False)
    router = models.OneToOneField(Router, null=True, on_delete=models.SET_NULL)
    ip = models.GenericIPAddressField(protocol="IPv4", unique=True)


class RemovalResult(models.TextChoices):
    REQUESTED = "requested", "Ожидаем проверки профиля WireGuard."
    UNAVAILABLE = "unavailable", "Нет доступа к управлению Keenetic. Проверьте и удалите профиль WireGuard на роутере вручную."
    PROTECTED = "protected", "Не удалось подтвердить, что профиль используется только панелью. Проверьте его на Keenetic вручную."
    UNCERTAIN = "uncertain", "Keenetic не подтвердил удаление. Связь могла оборваться вместе с туннелем. Проверьте профиль на роутере."
    REJECTED = "rejected", "Keenetic отклонил удаление или профиль остался на роутере. Проверьте права и удалите профиль вручную."
    VOLATILE = "volatile", "В текущей конфигурации профиля нет. Сохранение не подтверждено. Проверьте настройки Keenetic до перезагрузки."
    CONFIRMED = "confirmed", "Профиля панели нет в текущей и сохранённой конфигурации Keenetic."


class RemovalNotice(models.Model):
    """Short-lived owner-only receipt for a completed background deletion."""
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
    name = models.CharField(max_length=100)
    result = models.CharField(max_length=16, choices=RemovalResult.choices)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)


class WireGuardPeer(models.Model):
    router = models.OneToOneField(Router, related_name="wg", on_delete=models.PROTECT)
    public = models.CharField(max_length=44, unique=True)
    encrypted_key = models.TextField()
    enabled = models.BooleanField(default=True)
    registered = models.BooleanField(default=False)
    deleting = models.BooleanField(default=False, editable=False)
    keep_certificate = models.BooleanField(default=False, editable=False)
    profile_cleanup = models.CharField(max_length=16, choices=RemovalResult.choices, blank=True, editable=False)
    firewall_http = models.BooleanField(default=False, editable=False)
    firewall_enabled = models.BooleanField(default=False)
    # Legacy peers never acquire WAN write permissions during an upgrade.
    wan_guard = models.BooleanField(default=False, editable=False)
    wan_http_only = models.BooleanField(default=False, editable=False)
    firewall_message = models.CharField(max_length=500, blank=True)
    firewall_checked_at = models.DateTimeField(null=True)
    handshake = models.DateTimeField(null=True)
    checked_at = models.DateTimeField(null=True)
    rx = models.PositiveBigIntegerField(default=0)
    tx = models.PositiveBigIntegerField(default=0)

    @property
    def ip(self):
        return self.router.wireguardlease.ip

    @property
    def tunnel(self):
        if not self.enabled:
            return "offline", "Отключён"
        if not self.registered:
            return "offline", "Нет на сервере"
        now = timezone.now()
        if not self.checked_at or (now - self.checked_at).total_seconds() > 180:
            return "unknown", "Нет свежих данных"
        if not self.handshake:
            return "unknown", "Ожидает подключения"
        if (now - self.handshake).total_seconds() > 180:
            return "offline", "Офлайн"
        return "online", "Туннель доступен"

    @property
    def state(self):
        return self.tunnel[1]


class ManagedPermit(models.Model):
    """Durable ownership, independent of the last application's lifetime."""
    peer = models.ForeignKey(WireGuardPeer, on_delete=models.PROTECT, related_name="permits")
    label = models.CharField(max_length=15, unique=True)
    device = models.CharField(max_length=16)
    source = models.GenericIPAddressField(protocol="IPv4")
    destination = models.GenericIPAddressField(protocol="IPv4")
    port = models.PositiveIntegerField()
    attached = models.BooleanField(default=False)
    fingerprint = models.CharField(max_length=64, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["peer", "destination", "port"], name="unique_managed_permit"),
        ]


class WanDeny(models.Model):
    """Separate ownership. Removing a peer must never open the router to the internet."""
    peer = models.ForeignKey(WireGuardPeer, on_delete=models.CASCADE, related_name="wan_denies")
    label = models.CharField(max_length=15, unique=True)
    device = models.CharField(max_length=48)
    destination = models.GenericIPAddressField(protocol="IPv4")
    port = models.PositiveIntegerField()
    attached = models.BooleanField(default=False)
    fingerprint = models.CharField(max_length=64, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["peer", "device", "destination", "port"], name="unique_wan_deny"),
        ]


class LocalApp(models.Model):
    class LoginMode(models.TextChoices):
        MANUAL = "manual", "Без автовхода"
        ROUTER = "router", "Keenetic · вход на роутере"
        ROUTER_AUTO = "router_auto", "Keenetic · автовход"
        BASIC = "basic", "HTTP Basic"
        AWG = "awg", "AWG Manager · Keenetic"
        AWG_ENTWARE = "awg_entware", "AWG Manager · Entware"
        HYDRA = "hydra", "HydraRoute Neo · HRweb"

    login_mode = models.CharField("Вход в приложение", max_length=16, choices=LoginMode.choices,
                                  default=LoginMode.MANUAL)
    lan_ip = models.CharField("LAN IP", max_length=15, blank=True, default="")
    encrypted_credentials = models.TextField(blank=True, editable=False)
    peer = models.ForeignKey(WireGuardPeer, related_name="apps", on_delete=models.CASCADE)
    name = models.CharField("Название", max_length=100)
    scheme = models.CharField("Протокол", max_length=5, choices=[("http", "HTTP"), ("https", "HTTPS")])
    port = models.PositiveIntegerField("Порт")
    status = models.CharField(max_length=10, default="unknown")
    checked_at = models.DateTimeField(null=True)
    check_started_at = models.DateTimeField(null=True, editable=False)
    check_message = models.CharField(max_length=180, blank=True, editable=False)

    @property
    def icon_kind_order(self):
        return (self.icon_kind != "keenetic", self.name.casefold(), self.port)

    @property
    def icon_kind(self):
        if self.login_mode in ("router", "router_auto"):
            return "keenetic"
        if self.login_mode in ("awg", "awg_entware") or self.name.casefold() in ("awg manager", "awgm"):
            return "awg"
        if self.login_mode == "hydra" or self.name.casefold() in ("hydraroute", "hydraroute neo"):
            return "hydra"
        return "custom"

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["peer", "lan_ip", "scheme", "port"], name="unique_peer_target"),
        ]


class ProxyGrant(models.Model):
    encrypted_session = models.TextField(blank=True, editable=False)
    app = models.ForeignKey(LocalApp, on_delete=models.CASCADE)
    session = models.ForeignKey("sessions.Session", on_delete=models.CASCADE)
    host_id = models.UUIDField(unique=True)
    digest = models.CharField(max_length=64)
    expires = models.DateTimeField()
    redeemed = models.BooleanField(default=False)


class Connection(models.Model):
    class AuthMethod(models.TextChoices):
        DIGEST = "digest", "Пароль (Digest)"
        TOKEN = "token", "Токен доступа (KeeneticOS 5.1.9+)"

    class Method(models.TextChoices):
        VPN = "vpn", "VPN"
        TUNNEL = "tunnel", "Туннель"
        DIRECT = "direct", "Прямой адрес"

    class Status(models.TextChoices):
        UNKNOWN = "unknown", "Неизвестно"
        ONLINE = "online", "Онлайн"
        OFFLINE = "offline", "Офлайн"

    router = models.ForeignKey(Router, related_name="connections", on_delete=models.CASCADE)
    wg_peer = models.OneToOneField(WireGuardPeer, null=True, blank=True,
                                     related_name="rci", on_delete=models.CASCADE)
    # Empty for ordinary profiles, "pending" for first contact, then SHA-256 of the TLS leaf.
    wg_tls_pin = models.CharField(max_length=64, blank=True, editable=False)
    wg_tls_identity = models.TextField(blank=True, editable=False)

    @property
    def can_remember_certificate(self):
        from .wg_rejoin import eligible
        return eligible(self)

    # Only new automatic profiles participate in fast first-contact checks.
    wg_setup_started = models.DateTimeField(null=True, editable=False)
    wg_retry_at = models.DateTimeField(null=True, editable=False)
    wg_retries = models.PositiveSmallIntegerField(default=0, editable=False)
    wg_https_misses = models.PositiveSmallIntegerField(default=0, editable=False)
    wg_https_last_try = models.DateTimeField(null=True, editable=False)
    # First contact only. Never infer consent from an existing management profile.
    wg_auto_lan = models.GenericIPAddressField(protocol="IPv4", null=True, blank=True, editable=False)
    wg_auto_http = models.BooleanField(default=False, editable=False)
    # First browser launch only. Existing profiles never opt in retrospectively.
    wg_quick_login = models.BooleanField(default=False, editable=False)
    name = models.CharField("Название подключения", max_length=100)
    method = models.CharField("Способ", max_length=10, choices=Method.choices)
    endpoint = models.URLField("Адрес интерфейса Keenetic", max_length=300)
    auth_method = models.CharField(max_length=8, choices=AuthMethod.choices, default=AuthMethod.DIGEST)
    username = models.CharField("Логин Keenetic", max_length=150, blank=True)
    password = models.CharField("Пароль Keenetic", max_length=255, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.UNKNOWN)
    checked_at = models.DateTimeField(null=True, blank=True)
    firmware = models.CharField(max_length=120, blank=True)
    firmware_at = models.DateTimeField(null=True, blank=True)
    firmware_update_available = models.BooleanField(null=True, blank=True)
    firmware_update_version = models.CharField(max_length=120, blank=True)
    firmware_update_at = models.DateTimeField(null=True, blank=True)
    device_model = models.CharField(max_length=120, blank=True)
    hostname = models.CharField(max_length=120, blank=True)
    cpu_load = models.PositiveSmallIntegerField(null=True, blank=True)
    memory_used_kb = models.PositiveBigIntegerField(null=True, blank=True)
    memory_total_kb = models.PositiveBigIntegerField(null=True, blank=True)
    swap_used_kb = models.PositiveBigIntegerField(null=True, blank=True)
    swap_total_kb = models.PositiveBigIntegerField(null=True, blank=True)
    uptime_seconds = models.PositiveBigIntegerField(null=True, blank=True)
    diagnostics_at = models.DateTimeField(null=True, blank=True)
    diagnostic_message = models.CharField(max_length=120, blank=True)
    interfaces_data = models.JSONField(default=list, blank=True)
    interfaces_at = models.DateTimeField(null=True, blank=True)
    interface_order = models.JSONField(default=list, blank=True)
    hidden_interface_groups = models.JSONField(default=list, blank=True)
    hide_inactive_interfaces = models.BooleanField(default=False)

    HTTPS_MISS_LIMIT = 3

    @property
    def wg_https_paused(self):
        return self.wg_https_misses >= self.HTTPS_MISS_LIMIT

    @property
    def interface_groups(self):
        groups = {}
        order = {key: index for index, key in enumerate(self.interface_order or []) if isinstance(key, str)}
        for source_index, interface in enumerate(self.interfaces_data or []):
            if not isinstance(interface, dict):
                continue
            interface_type = str(interface.get("type") or "").strip() or "Другие"
            interface_name = str(interface.get("name") or "").strip()
            interface_key = f"{interface_type}::{interface_name}"
            groups.setdefault(interface_type, []).append((order.get(interface_key, len(order)), source_index, interface))
        return [
            {
                "name": name,
                "interfaces": [interface for _, _, interface in sorted(interfaces, key=lambda row: (row[0], row[1]))],
            }
            for name, interfaces in sorted(groups.items(), key=lambda item: item[0].casefold())
        ]

    @property
    def interface_items(self):
        order = {key: index for index, key in enumerate(self.interface_order or []) if isinstance(key, str)}
        interfaces = [
            (source_index, interface)
            for source_index, interface in enumerate(self.interfaces_data or [])
            if isinstance(interface, dict)
        ]
        return [
            interface
            for _, interface in sorted(
                interfaces,
                key=lambda row: (
                    order.get(f"{row[1].get('type') or 'Другие'}::{row[1].get('name') or ''}", len(order)),
                    row[0],
                ),
            )
        ]

    @property
    def firmware_current(self):
        return bool(
            self.firmware
            and self.firmware_at
            and self.checked_at
            and self.status == self.Status.ONLINE
            and self.firmware_at >= self.checked_at
        )

    @property
    def memory_percent(self):
        if not self.memory_total_kb:
            return None
        return round(self.memory_used_kb * 100 / self.memory_total_kb)

    @property
    def swap_percent(self):
        if not self.swap_total_kb:
            return None
        return round(self.swap_used_kb * 100 / self.swap_total_kb)

    @property
    def uptime_display(self):
        if self.uptime_seconds is None:
            return "Неизвестно"
        days, remainder = divmod(self.uptime_seconds, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes = remainder // 60
        parts = []
        if days:
            parts.append(f"{days} д")
        if hours or days:
            parts.append(f"{hours} ч")
        parts.append(f"{minutes} мин")
        return " ".join(parts)

    def save(self, *args, **kwargs):
        if self.password and not self.password.startswith("fernet$"):
            from .secrets import encrypt_secret
            self.password = "fernet$" + encrypt_secret(self.password)
        super().save(*args, **kwargs)


class TrafficWatch(models.Model):
    """Multiple tabs share one short-lived request for high-resolution samples."""
    connection = models.OneToOneField(Connection, on_delete=models.CASCADE, primary_key=True)
    until = models.BigIntegerField(default=0, db_index=True)


class TrafficFrame(models.Model):
    """One read of the router, including only per-interface byte counters."""
    connection = models.ForeignKey(Connection, on_delete=models.CASCADE, related_name="traffic_frames")
    stamp = models.BigIntegerField()
    expires = models.BigIntegerField(db_index=True)
    counters = models.JSONField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["connection", "stamp"], name="traffic_frame_time")]


class PanelLink(models.Model):
    class Kind(models.TextChoices):
        ROUTER = "router", "Панель роутера"
        EXTRA = "extra", "Дополнительная панель"

    class Status(models.TextChoices):
        UNKNOWN = "unknown", "Неизвестно"
        ONLINE = "online", "Активна"
        OFFLINE = "offline", "Неактивна"

    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name="panels")
    router = models.ForeignKey(Router, null=True, blank=True, on_delete=models.SET_NULL)
    kind = models.CharField(max_length=8, choices=Kind.choices)
    name = models.CharField("Название панели", max_length=100, blank=True, default="")
    domain = models.CharField(max_length=253, validators=[validate_domain])
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.UNKNOWN)
    checked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "kind"],
                condition=Q(router__isnull=True),
                name="unique_standalone_panel_kind_owner",
            ),
        ]
