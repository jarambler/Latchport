"""Integration tests for account-isolated file transfers."""
import hashlib
import secrets
import tempfile
import threading
import unittest
from pathlib import Path

from cert_status import Responder
from client import Client
from local_runtime import ensure_runtime
from server import TransferServer


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        runtime = self.work / "runtime"
        ensure_runtime(runtime, "localhost")
        self.ca = runtime / "client/ca.crt"
        self.server = TransferServer(
            runtime / "server", port=0, identity=runtime / "authority/identity.pem",
            status=Responder(runtime),
        )
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.addCleanup(self.stop_server)
        self.thread.start()

    def stop_server(self):
        self.server.shutdown()
        if self.thread.is_alive():
            self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def register_and_login(self, username):
        client = Client()
        self.addCleanup(client.close)
        client.connect("127.0.0.1", self.server.address[1], self.ca)
        password = secrets.token_urlsafe()
        client.register(username, password)
        client.login(username, password)
        return client

    def test_file_round_trip(self):
        client = self.register_and_login("alice")
        source = self.work / "文件.bin"
        content = bytes(range(256)) * 1024
        source.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        self.assertEqual(client.upload(source), digest)
        self.assertEqual(client.list_files(), [{"name": source.name, "size": len(content)}])
        target = self.work / "download.bin"
        self.assertEqual(client.download(source.name, target), digest)
        self.assertEqual(target.read_bytes(), content)

    def test_accounts_store_same_name_independently(self):
        alice = self.register_and_login("alice")
        bob = self.register_and_login("bob")
        source = self.work / "shared.txt"
        source.write_bytes(b"alice")
        alice.upload(source)
        self.assertEqual(bob.list_files(), [])
        source.write_bytes(b"bob")
        bob.upload(source)
        for client, content in [(alice, b"alice"), (bob, b"bob")]:
            with self.subTest(account=client.username):
                target = self.work / client.username
                client.download(source.name, target)
                self.assertEqual(target.read_bytes(), content)
