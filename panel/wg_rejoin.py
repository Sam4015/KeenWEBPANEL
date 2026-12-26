"""One owner, one matching client label, one encrypted TLS hint for 30 days."""
import json
import re
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import timedelta

from cryptography.fernet import InvalidToken
from django.utils import timezone
from django.utils.crypto import salted_hmac

from .models import Connection, Router, RouterCertificate
from .secrets import decrypt_secret, encrypt_secret
from .wg_transport import DEVICE_NAME, NDNS_NAME, PeerHandler

RETENTION = timedelta(days=30)
ORIGIN = re.compile(r"https://([a-z0-9.-]+):443")


def allowed(endpoint):
    match = ORIGIN.fullmatch(endpoint)
    return bool(match and (DEVICE_NAME.fullmatch(match[1]) or NDNS_NAME.fullmatch(match[1])))


def eligible(connection):
    return bool(connection.wg_peer_id and not connection.wg_tls_pin and allowed(connection.endpoint))


def label(value):
    return unicodedata.normalize("NFC", value.strip().casefold())


def lookup(router):
    return salted_hmac("wg-rejoin-v1", f"{router.owner_id}:{label(router.name)}", algorithm="sha256").hexdigest()


def unique_label(router):
    names = Router.objects.filter(owner_id=router.owner_id).exclude(pk=router.pk).values_list("name", flat=True)
    return all(label(item) != label(router.name) for item in names)


def seal(scope, endpoint, key):
    return encrypt_secret(json.dumps([scope, endpoint, key]))


def unpack(token, scope):
    try:
        stored, endpoint, key = json.loads(decrypt_secret(token))
    except (InvalidToken, ValueError, TypeError):
        return
    if (stored == scope and isinstance(endpoint, str) and allowed(endpoint)
            and isinstance(key, str) and re.fullmatch("[0-9a-f]{64}", key)):
        return endpoint, key


def binding(connection):
    return f"active:{connection.router.owner_id}:{connection.wg_peer_id}"


def identity(connection, opener):
    """Only call after authenticated RCI, using its actual CA-checked TLS socket."""
    if not eligible(connection) or not connection.password:
        return ""
    for handler in getattr(opener, "handlers", ()):
        if (isinstance(handler, PeerHandler) and handler.verified_key
                and handler.origin.geturl() == connection.endpoint and handler.peer_ip == connection.wg_peer.ip):
            return seal(binding(connection), connection.endpoint, handler.verified_key)
    return ""


def retire(peer):
    """Inside the hub deletion transaction. A failed revocation rolls this back."""
    router = peer.router
    tag = lookup(router)
    previous = RouterCertificate.objects.filter(owner_id=router.owner_id, lookup=tag)
    current = Connection.objects.filter(wg_peer=peer, router=router).first()
    if peer.keep_certificate and current and eligible(current) and unique_label(router):
        data = unpack(current.wg_tls_identity, binding(current))
        if data and data[0] == current.endpoint:
            RouterCertificate.objects.update_or_create(owner_id=router.owner_id, lookup=tag, defaults={
                "sealed": seal(tag, *data), "expires_at": timezone.now() + RETENTION,
            })
            return
    previous.delete()


@dataclass(frozen=True)
class Hint:
    record: RouterCertificate
    endpoint: str
    key: str

    def consume(self, connection, *, automatic=True):
        router = Router.objects.filter(pk=connection.router_id).first()
        if not router or (automatic and (lookup(router) != self.record.lookup or not unique_label(router))):
            return False
        deleted, _ = RouterCertificate.objects.filter(
            pk=self.record.pk, owner_id=router.owner_id, lookup=self.record.lookup,
            sealed=self.record.sealed, expires_at__gt=timezone.now()).delete()
        return bool(deleted)


def recall(connection):
    router = connection.router
    tag = lookup(router)
    record = RouterCertificate.objects.filter(
        owner_id=router.owner_id, lookup=tag, expires_at__gt=timezone.now()).first()
    if record and unique_label(router):
        data = unpack(record.sealed, tag)
        if data:
            return Hint(record, *data)


def options(connection, binding):
    """Offer one explicit choice at a time, never an origin or a decryption token."""
    records = RouterCertificate.objects.filter(
        owner_id=connection.router.owner_id, expires_at__gt=timezone.now()).order_by("-expires_at")
    for record in records:
        data = unpack(record.sealed, record.lookup)
        if data:
            token = salted_hmac("wg-rejoin-choice", f"{binding}:{record.pk}:{record.sealed}",
                                algorithm="sha256").hexdigest()
            yield token, Hint(record, *data)


def choices(connection, binding):
    if connection.auth_method != "digest":
        return []
    return [{"value": token, "removed": hint.record.expires_at - RETENTION,
             "suffix": hint.endpoint.split("//")[1].split(".")[0][-4:]}
            for token, hint in options(connection, binding)]


def selected(connection, binding, value):
    if re.fullmatch("[a-f0-9]{64}", value):
        for token, hint in options(connection, binding):
            if secrets.compare_digest(token, value):
                return hint
