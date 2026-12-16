"""Isolated tests for DNS-01 hooks. No DNS updates or ACME calls."""
import io
import json
import os
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from scripts import duckdns_apps as d

HOST = "lab.duckdns.org"
VALUE = "v" * 43
SECRET = "not-a-real-credential-000000000"


class DuckDNSTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(d, CONF=root, LIB=root, TOKEN=root / "duckdns.token",
                                         ACTIVATE=root / "activate-hub.py", HOOK=root / "duckdns_apps.py",
                                         CERT_ROOT=root / "le"))
        self.enterContext(patch.dict(os.environ, {"CERTBOT_DOMAIN": HOST, "CERTBOT_VALIDATION": VALUE}, clear=True))
        self.enterContext(patch.object(d.time, "sleep"))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_create_and_cleanup_exact_challenge(self):
        calls = []
        values = set()

        def mock(host, path):
            query = parse_qs(urlsplit(path).query)
            if host == "www.duckdns.org":
                self.assertEqual(query["domains"], ["lab"])
                self.assertEqual(query["token"], [SECRET])
                self.assertEqual(query["txt"], [VALUE])
                self.assertNotIn("ip", query)
                calls.append("clear" in query)
                if "clear" in query:
                    values.clear()
                else:
                    values.add(VALUE)
                return b"OK\n"
            self.assertNotIn(SECRET, path)
            return json.dumps({"Status": 0, "Answer": [{"type": 16, "name": query["name"][0] + ".",
                                                       "data": '"' + next(iter(values), "") + '"'}]})

        with patch.object(d, "https", mock), patch.object(d, "token", return_value=SECRET):
            d.challenge(HOST, False)
            d.challenge(HOST, True)
            d.challenge(HOST, True)
            self.assertEqual(calls, [False, True])
            self.assertFalse(values)

    def test_reject_occupied_txt_wrong_host_and_malformed_replies(self):
        with patch.object(d, "update") as issue, patch.object(d, "fresh_txt", return_value={"other"}):
            with self.assertRaises(d.SetupError):
                d.challenge(HOST, False)
            d.challenge(HOST, True)
            os.environ["CERTBOT_IDENTIFIER"] = "elsewhere.duckdns.org"
            with self.assertRaises(d.SetupError):
                d.challenge(HOST, True)
            issue.assert_not_called()
        for bad in (b"{}", b'{"Status": 2}', b'{"Status": 0, "Answer": []}', b"KO"):
            with patch.object(d, "https", return_value=bad), self.assertRaises(d.SetupError):
                d.txt(HOST)

    def test_no_secret_in_error_messages(self):
        for error in (OSError(SECRET), None):
            with patch.object(d, "https", side_effect=error, return_value=b"KO"), \
                    patch.object(d, "token", return_value=SECRET), self.assertRaises(d.SetupError) as cm:
                d.update(HOST, VALUE)
            self.assertNotIn(SECRET, str(cm.exception))

    def test_private_hooks_certbot_and_preflight(self):
        with patch.object(d, "private"), patch.object(d, "token", return_value=SECRET), \
                patch.object(d.socket, "gethostbyname_ex", return_value=(HOST, [], ["192.0.2.1"])), \
                patch.object(d.shutil, "which", return_value="/usr/bin/certbot"), \
                patch.object(d, "fresh_txt", return_value=set()), patch.object(d.subprocess, "run") as process:
            process.return_value.returncode = 0
            d.install()
            d.install()
            (d.CONF / "panel.env").write_text(f"WG_ENDPOINT={HOST}\n")
            d.TOKEN.touch()
            calls = []

            def execute(*args):
                calls.append(args)
                if args[0] == "/usr/bin/certbot":
                    self.assertEqual(args[args.index("-d") + 1], "*." + HOST)
                    self.assertNotIn(SECRET, str(args))
                    live = d.CERT_ROOT / "live" / d.CERT
                    live.mkdir(parents=True)
                    for file in ("privkey.pem", "fullchain.pem"):
                        (live / file).touch()
                    folder = d.CERT_ROOT / "renewal"
                    folder.mkdir()
                    (folder / (d.CERT + ".conf")).write_text(" ".join(args))
            with patch.object(d, "run", execute):
                d.activate(d.domain(), 8)
            self.assertEqual(calls[2], (*calls[3], "--check"))
            self.assertIn("--lan-slots", calls[3])
            self.assertNotIn("--move-peers", calls[3])
            self.assertEqual(calls[-1][-1], "keen-wg-proxy.service")
            d.ACTIVATE.write_text("changed")
            with self.assertRaises(d.SetupError):
                d.activate(HOST, 8)

    def test_never_use_public_token_file(self):
        d.TOKEN.write_text(SECRET)
        d.TOKEN.chmod(0o644)
        with self.assertRaises(d.SetupError):
            d.token()
