"""Read-only traffic samples. The browser never supplies an RCI command or destination."""
import json
import re
from time import time
from urllib.parse import urlsplit
from urllib.request import Request

from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .models import Connection, TrafficFrame, TrafficWatch
from .wg_transport import valid_endpoint

DAY = 86400
LIVE = 5
IDLE = 300
# Bucket size in seconds. Five-second history is deliberately short-lived.
PERIODS = {300: 5, 3600: 300, DAY: 1800, 7 * DAY: 10800, 30 * DAY: 43200}
LIMIT = 1024 * 1024


def interface_map(c):
    return {f"{item.get('type') or 'Другие'}::{item['name']}": item
            for item in c.interface_items if item.get("name")}


def available(c):
    if (c.status != Connection.Status.ONLINE or not c.interfaces_data
            or c.wg_tls_pin == "pending" or not valid_endpoint(c, urlsplit(c.endpoint))):
        return False
    if c.wg_peer_id:
        peer = c.wg_peer
        return not peer.deleting and peer.tunnel[0] == "online"
    return True


def counters(row):
    """Reject missing, rounded, negative and error values. Zero is a measurement."""
    if not isinstance(row, dict):
        return
    for field in ("show", "interface", "stat"):
        if isinstance(row.get(field), dict):
            row = row[field]
    result = []
    for key in ("rx", "tx"):
        n = row.get(key + "bytes", row.get(key + "-bytes"))
        if not re.fullmatch(r"[0-9]{1,20}", str(n)) or int(n) >= 1 << 64:
            return
        result.append(int(n))
    return result


def exchange(opener, request):
    with opener.open(request, timeout=4) as response:
        payload = response.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Oversized RCI response")
    return json.loads(payload)


def sample(c, opener):
    """Batch read-only show interface <id> stat, keeping the router's request order."""
    base = c.endpoint.rstrip("/") + "/rci/"
    ids = {key: item.get("rci_id") or item["name"] for key, item in interface_map(c).items()}
    targets = [(key, name) for key, name in ids.items()
               if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,119}", name)]
    result = {}
    for start in range(0, len(targets), 64):
        group = targets[start:start + 64]
        batch = [{"show": {"interface": {"name": name, "stat": {}}}} for _, name in group]
        request = Request(base, data=json.dumps(batch).encode(), headers={"Content-Type": "application/json"})
        reply = exchange(opener, request)
        if isinstance(reply, list) and len(reply) == len(group):
            for (key, name), row in zip(group, reply):
                if stat := counters(row):
                    result[key] = stat
    return result


def record(c, values, now):
    # Keep one sample per hour for a month and one per five minutes for a day.
    # Preserve the sample just before the left edge for the first delta.
    last = c.traffic_frames.order_by("-stamp").values_list("stamp", flat=True).first()
    if last is not None and now <= last:
        return
    ttl = 360
    if last is None or now // IDLE != last // IDLE:
        ttl = DAY + IDLE
    if last is None or now // 3600 != last // 3600:
        ttl = 30 * DAY + 3600
    TrafficFrame.objects.create(connection=c, stamp=now, expires=now + ttl, counters=values)


def differences(frames, max_gap):
    """Deltas only between adjacent valid observations of the same interface."""
    for (before, left), (after, right) in zip(frames, frames[1:]):
        dt = after - before
        if not 0 < dt <= max_gap:
            continue
        for key in right.keys() & left.keys():
            rx, tx = (a - b for a, b in zip(right[key], left[key]))
            if rx >= 0 and tx >= 0:
                yield key, before, after, rx, tx


def recent(frames, now):
    series = {}
    for key, before, after, rx, tx in differences(frames, LIVE * 3):
        if after > now - IDLE:
            series.setdefault(key, []).append([after, rx, tx, after - before])
    return series


def history(frames, now, period, key):
    # Integrate each observation over its actual time range. Missing buckets
    # stay null; coverage prevents a short sample being treated as an entire day.
    width = PERIODS[period]
    start = now - period
    rows = [None] * (period // width)
    peaks = [0, 0]
    for name, a, b, rx, tx in differences(frames, 4200 if period > DAY else 420):
        if key != name or b <= start or a >= now:
            continue
        if b - a > 420 and a >= now - DAY:
            continue
        for j, value in enumerate((rx, tx)):
            peaks[j] = max(peaks[j], round(value * 8 / (b - a)))
        pos = max(a, start)
        while pos < min(b, now):
            idx = (pos - start) // width
            end = min(b, start + (idx + 1) * width)
            if rows[idx] is None:
                rows[idx] = [0, 0, 0]
            for j, value in enumerate((rx, tx)):
                rows[idx][j] += (value * (end - a) // (b - a)
                                 - value * (pos - a) // (b - a))
            rows[idx][2] += end - pos
            pos = end
    return {"start": start, "step": width, "rows": rows, "peaks": peaks}


@never_cache
@require_POST
def read(request, pk, connection_pk):
    c = get_object_or_404(Connection.objects.select_related("wg_peer__router__wireguardlease"),
                          router__owner=request.user, router_id=pk, pk=connection_pk)
    key = request.POST.get("interface", "")
    try:
        period = int(request.POST.get("period", 300))
    except ValueError:
        return HttpResponseBadRequest()
    if period not in PERIODS or (key and key not in interface_map(c)) or (period != 300 and not key):
        return HttpResponseBadRequest()
    now = int(time())
    online = available(c)
    if online:
        watch, created = TrafficWatch.objects.get_or_create(connection=c, defaults={"until": now + 20})
        if not created and watch.until <= now + 10:
            TrafficWatch.objects.filter(pk=c.pk, until=watch.until).update(until=now + 20)
    qs = c.traffic_frames.filter(stamp__lte=now).order_by("stamp").values_list("stamp", "counters")
    frames = list(qs.filter(stamp__gte=now - 315))
    last, samples = frames[-1] if frames else (None, {})
    payload = {"now": now, "online": online, "stamp": last,
               "known": list(samples), "live": recent(frames, now)}
    if period != 300:
        margin = 4200 if period > DAY else 420
        payload["history"] = history(list(qs.filter(stamp__gte=now - period - margin)), now, period, key)
    return JsonResponse(payload)
