"""Keenetic import format, also exercised by the isolated Linux smoke test."""

import re
import unicodedata


_CYRILLIC = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "yo",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    "і": "i", "ї": "yi", "є": "ye", "ґ": "g", "ў": "u",
}


def filename(name, router_id):
    """Use one ASCII filename for the download and the Keenetic import instructions."""
    name = unicodedata.normalize("NFC", name).strip()
    name = re.sub(r"(?i)\.conf$", "", name)
    letters = []
    for char in name:
        latin = _CYRILLIC.get(char.lower(), char)
        letters.append(latin.capitalize() if char.isupper() else latin)
    stem = "".join(c for c in unicodedata.normalize("NFD", "".join(letters))
                   if not unicodedata.combining(c))
    stem = re.sub(r"[^a-zA-Z0-9_-]+", "-", stem).strip("-")[:250].rstrip("-")
    if not stem.strip("_-"):
        stem = f"keen-{router_id}"
    elif re.fullmatch(r"(?i)con|prn|aux|nul|(?:com|lpt)[1-9]", stem):
        stem = "_" + stem
    return stem + ".conf"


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
