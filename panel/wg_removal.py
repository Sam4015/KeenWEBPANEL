"""Remove only a dedicated Keenetic WireGuard profile, after retiring its ACLs."""
import re
from urllib.error import HTTPError

from django.views.decorators.debug import sensitive_variables

from .models import RemovalResult as Result, WireGuardPeer
from .wg_acl import FirewallError, RouterACL, bindings
from .wireguard import network, synchronize


def only_peer(wg):
    peers = wg.get("peer") if isinstance(wg, dict) else None
    if isinstance(peers, list) and len(peers) == 1 and isinstance(peers[0], dict):
        return peers[0]
    return {}


def references(value, device):
    if isinstance(value, dict):
        return any(references(k, device) or references(v, device) for k, v in value.items())
    if isinstance(value, list):
        return any(references(v, device) for v in value)
    return isinstance(value, str) and value.casefold() == device.casefold()


@sensitive_variables()
def dedicated(api, config, live, hub):
    """Match both public keys, the exact VPN address and the single hub /32.

    Never use a display name, an address alone or a browser-supplied device id.
    Reject custom routes, remaining ACLs and ambiguous or shared interfaces.
    """
    device, peer = api.device, api.peer
    if not re.fullmatch(r"Wireguard[0-9]{1,5}", device, re.ASCII | re.I):
        return False
    if not isinstance(config, dict) or not isinstance(live, dict):
        return False
    if (live.get("id", live.get("interface-name")) != device or live.get("address") != peer.ip
            or str(live.get("type", "Wireguard")).lower() != "wireguard"):
        return False
    runtime = live.get("wireguard")
    if (only_peer(runtime).get("public-key") != hub or runtime.get("public-key") != peer.public
            or hub == peer.public):
        return False
    if any(key[0] == device for key in bindings(config, device)):
        return False
    profile = config[device]
    ip = profile["ip"]
    if (ip.get("global", False) is not False or profile.get("ipv6", {}).get("access-group")
            or profile.get("ipv6", {}).get("address")):
        return False
    if any(references(other, device) for key, other in config.items() if key != device):
        return False
    address = ip.get("address")
    if not isinstance(address, dict) or address.get("address") != peer.ip:
        return False
    net = network()
    if address.get("mask") not in (str(net.netmask), "255.255.255.255"):
        return False
    remote = only_peer(profile.get("wireguard"))
    allowed = remote.get("allow-ips")
    if remote.get("key") != hub or not isinstance(allowed, list) or len(allowed) != 1:
        return False
    route = allowed[0]
    return (isinstance(route, dict) and route.get("address") == str(net[1])
            and route.get("mask") == "255.255.255.255" and not any(
                v for k, v in remote.items() if k.startswith("allow-ips") and k != "allow-ips"))


@sensitive_variables()
def save_policy(api, config):
    # Keenetic can only save the entire running configuration. Do not persist
    # unrelated pending edits. Never log, store or return the configuration.
    running = api.request("show/rc")
    if (not isinstance(running, dict) or running.get("interface") != config
            or not isinstance(running.get("system"), dict) or not running["system"]
            or not isinstance(running.get("ip"), dict) or not running["ip"]):
        return None
    # A route or policy outside the interface may depend on this tunnel.
    if references({k: v for k, v in running.items() if k != "interface"}, api.device):
        return None
    try:
        return running == api.request("show/sc")
    except Exception:
        return False


@sensitive_variables()
def remove(api, config, save):
    # Send once: the route carrying the response is the one being removed.
    # Ask for both readbacks in the same RCI batch. Silence is not success.
    device = api.device
    batch = [{"interface": {device: {"no": True}}}]
    if save:
        batch.append({"system": {"configuration": {"save": {}}}})
    batch.extend({"show": {scope: {"interface": {}}}} for scope in ("rc", "sc"))
    try:
        response = api.exchange("", batch)
    except HTTPError as exc:
        return Result.REJECTED if exc.code in (401, 403) else Result.UNCERTAIN
    except FirewallError:
        return Result.UNCERTAIN
    if not isinstance(response, list) or len(response) != len(batch):
        return Result.UNCERTAIN
    remaining = set(config) - {device}
    for reply, scope in zip(response[-2:], ("rc", "sc")):
        fallback = Result.UNCERTAIN if scope == "rc" else Result.VOLATILE
        tree = reply
        for key in ("show", scope, "interface"):
            if not isinstance(tree, dict) or not isinstance(tree.get(key), dict):
                return fallback
            tree = tree[key]
        if any(name.casefold() == device.casefold() for name in tree):
            return Result.REJECTED if scope == "rc" else Result.VOLATILE
        if not remaining or set(tree) != remaining or any(tree[k] != config[k] for k in remaining):
            return fallback
    return Result.CONFIRMED


@sensitive_variables()
def cleanup_profile(peer):
    """Called under peer_lock. Repeated hub retries must never repeat 'no interface'."""
    if (not peer.deleting or peer.profile_cleanup != Result.REQUESTED
            or peer.firewall_enabled or peer.permits.exists()):
        return
    if not peer.enabled or not peer.registered or not hasattr(peer, "rci"):
        outcome = Result.UNAVAILABLE
    else:
        # A temporary hub failure before the first write is safe to retry.
        hub = synchronize()
        try:
            outcome = checked_removal(peer, hub)
        except Exception:
            # No router response or credentials in logs. The durable marker
            # distinguishes an interrupted write from a failed preflight.
            outcome = Result.UNAVAILABLE
    WireGuardPeer.objects.filter(pk=peer.pk, deleting=True, profile_cleanup=Result.REQUESTED).update(
        profile_cleanup=outcome)


@sensitive_variables()
def checked_removal(peer, hub):
    api = RouterACL(peer)
    # The cleanup session can confirm a legacy profile before its first scheduled poll.
    if peer.keep_certificate:
        from .wg_rejoin import identity
        proof = identity(peer.rci, api.opener)
        if proof:
            from .models import Connection
            Connection.objects.filter(pk=peer.rci.pk, wg_peer=peer, endpoint=peer.rci.endpoint).update(
                wg_tls_identity=proof)
    config = api.request("show/rc/interface")
    live_path = "show/interface/" + api.device
    if not dedicated(api, config, api.request(live_path), hub):
        return Result.PROTECTED
    save = save_policy(api, config)
    if (save is None or config != api.request("show/rc/interface")
            or not dedicated(api, config, api.request(live_path), hub)):
        return Result.PROTECTED
    # Durable intent precedes the destructive operation. Even if the worker
    # dies here, the timer resumes with hub revocation.
    claimed = WireGuardPeer.objects.filter(
        pk=peer.pk, public=peer.public, deleting=True, firewall_enabled=False,
        permits__isnull=True, profile_cleanup=Result.REQUESTED,
    ).update(profile_cleanup=Result.UNCERTAIN)
    if not claimed:
        return Result.UNCERTAIN
    outcome = remove(api, config, save)
    WireGuardPeer.objects.filter(pk=peer.pk, deleting=True, profile_cleanup=Result.UNCERTAIN).update(
        profile_cleanup=outcome)
    return outcome
