"""Keenetic import format, also exercised by the isolated Linux smoke test."""


def render(private_key, address, server_key, endpoint, network):
    # The interface prefix supplies the connected return route on Keenetic.
    # Only the management IP is valid traffic for the peer.
    return (
        "[Interface]\n"
        f"PrivateKey = {private_key}\n"
        f"Address = {address}/{network.prefixlen}\n\n"
        "[Peer]\n"
        f"PublicKey = {server_key}\n"
        f"Endpoint = {endpoint}\n"
        f"AllowedIPs = {network[1]}/32\n"
        "PersistentKeepalive = 25\n"
    )
