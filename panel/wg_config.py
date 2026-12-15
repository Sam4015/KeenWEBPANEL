"""Keenetic import format, also exercised by the isolated Linux smoke test."""


def render(private_key, address, server_key, endpoint, management_ip):
    return (
        "[Interface]\n"
        f"PrivateKey = {private_key}\n"
        f"Address = {address}/32\n\n"
        "[Peer]\n"
        f"PublicKey = {server_key}\n"
        f"Endpoint = {endpoint}\n"
        f"AllowedIPs = {management_ip}/32\n"
        "PersistentKeepalive = 25\n"
    )
