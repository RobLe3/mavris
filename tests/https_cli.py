"""Loopback-only release check for the installed registry client and checkout setup."""

import datetime as dt
import hashlib
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mavris import audit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import setup

REGISTRY = "huggingface.co"
WHEELS = "files.pythonhosted.org"
DATA = b"synthetic response"
NAME = "sample.whl"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.headers["Host"], self.path))
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)

    def log_message(self, *args):
        pass


def identity(name, issuer=None):
    key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    ca = issuer is None
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if ca else issuer[0].subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), False
        )
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()),
            False,
        )
    return builder.sign(key if ca else issuer[1], None), key


class Transport(unittest.TestCase):
    def check(self, host, case, root):
        authority = identity("Fixture authority")
        issuer = identity("Other authority") if case == "untrusted" else authority
        name = "other.invalid" if case == "wrong-name" else host
        cert, key = identity(name, issuer)
        pem = serialization.Encoding.PEM
        trust = root / "trust.pem"
        trust.write_bytes(authority[0].public_bytes(pem))
        server = root / "server.pem"
        server.write_bytes(
            cert.public_bytes(pem)
            + key.private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(server)
        with TCPServer(("127.0.0.1", 0), Handler) as listener:
            listener.requests = []
            listener.timeout = 4
            listener.socket.settimeout(4)
            listener.socket = context.wrap_socket(listener.socket, server_side=True)

            def local(address, *args, **kwargs):
                self.assertEqual(address, (host, 443))
                client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                client.settimeout(4)
                client.connect(listener.server_address)
                return client

            route = "/test" if host == REGISTRY else "/packages/" + NAME

            def request():
                if host == REGISTRY:
                    return audit.registry_get(route)
                fixture = [
                    (NAME, hashlib.sha256(DATA).hexdigest(), "https://" + host + route)
                ]
                with patch.object(setup, "pins", return_value=fixture):
                    setup.collect(
                        setup.LOCKS["darwin"],
                        SimpleNamespace(offline=False, wheelhouse=[]),
                        root,
                    )
                return (root / NAME).read_bytes()

            thread = threading.Thread(target=listener.handle_request, daemon=True)
            thread.start()
            try:
                with (
                    patch.dict(
                        os.environ, SSL_CERT_FILE=str(trust), SSL_CERT_DIR=str(root)
                    ),
                    patch.object(socket, "create_connection", local),
                ):
                    if case == "valid":
                        self.assertEqual(request(), DATA)
                    else:
                        with self.assertRaises(ssl.SSLCertVerificationError) as caught:
                            request()
                        self.assertEqual(
                            caught.exception.verify_code,
                            62 if case == "wrong-name" else 20,
                        )
                        self.assertFalse((root / NAME).exists())
            finally:
                thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(
                listener.requests, [(host, route)] if case == "valid" else []
            )

    def test_https(self):
        for host in (REGISTRY, WHEELS):
            for case in ("valid", "untrusted", "wrong-name"):
                with (
                    self.subTest(host=host, case=case),
                    tempfile.TemporaryDirectory() as tmp,
                ):
                    self.check(host, case, Path(tmp))
                    print(host, case, "OK")


def local_only(event, args):
    if event in ("socket.getaddrinfo", "socket.gethostbyaddr", "socket.gethostbyname"):
        raise AssertionError("Unexpected name lookup")
    if event in ("socket.bind", "socket.connect", "socket.sendto", "socket.sendmsg"):
        if args[0].family != socket.AF_INET or args[1][0] != "127.0.0.1":
            raise AssertionError("Only IPv4 loopback is permitted in this test")


if __name__ == "__main__":
    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise RuntimeError("Run from an installed review environment with -IB")
    os.umask(0o077)
    sys.addaudithook(local_only)
    unittest.main()
