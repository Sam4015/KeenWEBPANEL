"""One independent sampler for all dashboard tabs, never a full router check."""
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from time import monotonic, sleep, time
from urllib.error import HTTPError

from django.core.management.base import BaseCommand
from django.db import connections

from panel.models import Connection, TrafficFrame, TrafficWatch
from panel.traffic import IDLE, LIVE, available, record, sample
from .check_status import connection_opener

logger = logging.getLogger(__name__)


def identity(c):
    peer = c.wg_peer
    return (c.router_id, c.wg_peer_id, c.endpoint, c.username, c.password, c.auth_method, c.wg_tls_pin,
            peer.ip if peer else None, peer.public if peer else None)


@dataclass(repr=False)
class Session:
    profile: tuple = ()
    opener: object = None
    blocked_until: float = 0


def profile(pk):
    return Connection.objects.select_related("wg_peer__router__wireguardlease").filter(pk=pk).first()


def collect(pk, session):
    c = profile(pk)
    if not c or not available(c):
        session.opener = None
        return
    signature = identity(c)
    if signature != session.profile:
        session.profile = signature
        session.opener = None
        session.blocked_until = 0
    if monotonic() < session.blocked_until:
        return
    reused = session.opener is not None
    try:
        if not reused:
            session.opener = connection_opener(c)
        values = sample(c, session.opener)
    except HTTPError as exc:
        session.opener = None
        if exc.code in (401, 403) and not reused:
            session.blocked_until = monotonic() + 180 * 60
        elif exc.code == 429:
            session.blocked_until = monotonic() + IDLE
        elif not (reused and exc.code == 401):
            session.blocked_until = monotonic() + 30
        exc.close()
        return
    except Exception:
        session.opener = None
        session.blocked_until = monotonic() + 30
        raise
    # A connection or its peer may have changed during network I/O.
    current = profile(pk)
    if current and available(current) and identity(current) == signature:
        record(c, values, int(time()))
        if not values:
            session.blocked_until = monotonic() + IDLE


def background(pk, session):
    try:
        collect(pk, session)
    except Exception as error:
        # Never log credentials, RCI payloads or router addresses.
        logger.warning("Traffic sample failed for connection %s (%s)", pk, type(error).__name__)
    finally:
        connections.close_all()


class Command(BaseCommand):
    help = "Collect per-interface byte counters for online profiles."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Collect one sample and exit")

    def handle(self, *args, **options):
        sessions, started, pending = {}, {}, {}
        next_sweep = 0
        with ThreadPoolExecutor(max_workers=6, thread_name_prefix="traffic") as pool:
            while True:
                now, clock = int(time()), monotonic()
                watching = set(TrafficWatch.objects.filter(until__gt=now).values_list("pk", flat=True))
                if clock >= next_sweep:
                    TrafficFrame.objects.filter(expires__lte=now).delete()
                    TrafficWatch.objects.filter(until__lte=now).delete()
                    online = set(Connection.objects.filter(status="online").exclude(
                        wg_tls_pin="pending").values_list("pk", flat=True))
                    for pk in sessions.keys() - online:
                        sessions.pop(pk)
                        started.pop(pk, None)
                    next_sweep = clock + 30
                pending = {pk: job for pk, job in pending.items() if not job.done()}
                for pk in sorted(online | watching, key=lambda n: (n not in watching, started.get(n, 0))):
                    if pk in pending or (pk in started and clock - started[pk] < (LIVE if pk in watching else IDLE)):
                        continue
                    if not options["once"] and len(pending) >= 6:
                        break
                    session = sessions.setdefault(pk, Session())
                    pending[pk] = pool.submit(background, pk, session)
                    started[pk] = clock
                if options["once"]:
                    return
                sleep(1)
