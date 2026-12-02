"""Isolated owner-route CAS and signed original-admission contract tests."""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

MODULE = Path(__file__).resolve().parents[1] / 'open_webui' / 'utils' / 'agentic_owner_route_protocol.py'
spec = importlib.util.spec_from_file_location('agentic_owner_route_protocol_under_test', MODULE)
assert spec and spec.loader
route = importlib.util.module_from_spec(spec)
spec.loader.exec_module(route)

OWNER_A = 'owner-a'
OWNER_B = 'owner-b'
CONN_A = 'a' * 64
CONN_B = 'b' * 64
SCOPE = 'c' * 64
ADMISSION = 'd' * 64
SESSION = 'agws_' + 'e' * 48
TARGET = 'core-new-owner-1'


class RouteContract(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(prefix='orch21-route-registry-')
        self.addCleanup(self.temp.cleanup)
        self.registry = route.OwnerRouteRegistry(Path(self.temp.name) / 'route.sqlite')
        self.private = Ed25519PrivateKey.generate()
        self.pin = route.key_sha256(self.private.public_key())

    def command(self, *, owner=OWNER_A, connection_hash=CONN_A,
                target_id=TARGET, key_sha256=None, state='held',
                expected_epoch=0, command_id='route-command-0001'):
        return dict(owner=owner, connection_hash=connection_hash,
                    target_id=target_id, key_sha256=key_sha256 or self.pin,
                    state=state, expected_epoch=expected_epoch,
                    command_id=command_id)

    def enable(self):
        held = self.registry.operator_cas(**self.command())
        self.assertEqual((held['state'], held['epoch']), ('held', 1))
        live = self.registry.operator_cas(**self.command(
            state='enabled', expected_epoch=1, command_id='route-command-0002'))
        self.assertEqual((live['state'], live['epoch']), ('enabled', 2))
        return live

    def test_new_owner_begins_held_and_exact_cas_is_idempotent(self):
        held = self.registry.operator_cas(**self.command())
        self.assertEqual(held, self.registry.operator_cas(**self.command()))
        self.assertEqual(held['epoch'], 1)
        with self.assertRaises(route.RouteDenied):
            self.registry.by_connection(CONN_A)
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                state='enabled', command_id='route-command-bypass'))
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                expected_epoch=0, command_id='route-command-stale'))
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                target_id='other-core', command_id='route-command-0001'))

    def test_immutable_target_identity_and_unique_provider_connection(self):
        self.enable()
        self.assertEqual(self.registry.by_connection(CONN_A)['owner'], OWNER_A)
        for change in (
            {'target_id': 'other-core'},
            {'connection_hash': CONN_B},
            {'key_sha256': 'f' * 64},
        ):
            with self.subTest(change=change), self.assertRaises(route.RouteDenied):
                self.registry.operator_cas(**self.command(
                    state='held', expected_epoch=2,
                    command_id='route-command-change', **change))
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                owner=OWNER_B, connection_hash=CONN_A,
                command_id='route-command-duplicate'))
        self.assertIsNone(self.registry.get(OWNER_B))
        with self.assertRaises(route.RouteDenied):
            self.registry.by_connection(CONN_B)

    def test_signed_binding_is_exact_owner_session_target_epoch_and_admission(self):
        self.enable()
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=SCOPE, admission_digest=ADMISSION,
            private_key=self.private, now=1000)
        args = dict(public_key=self.private.public_key(), owner=OWNER_A,
                    connection_hash=CONN_A, session_id=SESSION,
                    target_id=TARGET, scope_digest=SCOPE,
                    admission_digest=ADMISSION, max_issued_at=1000)
        binding = route.verify_admission_route(signed, **args)
        self.assertEqual((binding['protocol_version'], binding['route_epoch']), (2, 2))
        for key, wrong in (
            ('owner', OWNER_B),
            ('connection_hash', CONN_B),
            ('session_id', 'agws_' + 'f' * 48),
            ('target_id', 'other-core'),
            ('scope_digest', 'f' * 64),
            ('admission_digest', 'f' * 64),
        ):
            with self.subTest(key=key), self.assertRaises(route.RouteDenied):
                route.verify_admission_route(signed, **{**args, key: wrong})
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route(signed, **{**args, 'max_issued_at': 999})
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route(signed, **{
                **args, 'public_key': Ed25519PrivateKey.generate().public_key()
            })
        modified = {'binding': {**signed['binding'], 'route_epoch': 3},
                    'signature_ed25519': signed['signature_ed25519']}
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route(modified, **args)
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route({'binding': signed['binding']}, **args)

    def test_node_edge_verifies_python_core_exact_bytes(self):
        self.enable()
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=SCOPE, admission_digest=ADMISSION,
            private_key=self.private, now=1000)
        public_pem = self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        module_path = (MODULE.parents[3] / 'deployment' / 'linux' / 'abit-ai'
                       / 'agentic-gateway' / 'route-binding.cjs')
        js = """
const fs=require('node:fs');
const {verifyAdmissionRoute}=require(process.argv[1]);
const input=JSON.parse(fs.readFileSync(0,'utf8'));
verifyAdmissionRoute(input.value,input.expected);
process.stdout.write('verified\\n');
"""
        expected = {
            'publicKeyPem': public_pem, 'owner': OWNER_A,
            'connectionHash': CONN_A, 'sessionId': SESSION,
            'targetId': TARGET, 'scopeDigest': SCOPE,
            'admissionDigest': ADMISSION, 'maxIssuedAt': 1000,
        }
        def invoke(value):
            return subprocess.run(
                ['node', '-e', js, str(module_path)],
                input=json.dumps({'value': value, 'expected': expected}),
                text=True, capture_output=True, timeout=10, check=False,
            )
        valid = invoke(signed)
        self.assertEqual((valid.returncode, valid.stdout.strip()), (0, 'verified'), valid.stderr)
        bad = invoke({
            'binding': {**signed['binding'], 'target_id': 'other-core'},
            'signature_ed25519': signed['signature_ed25519'],
        })
        self.assertNotEqual(bad.returncode, 0)

    def test_v2_call_requires_pinned_route_and_exact_edge_hmac(self):
        self.enable()
        now = 1796225000
        scope = {'owner': OWNER_A, 'job_id': 'one-original-job'}
        admission = {'scope': scope, 'issued_at': now}
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=route._sha(route._json(scope).encode()),
            admission_digest=route._sha(route._json(admission).encode()),
            private_key=self.private, now=now)
        body = {
            'connection_hash': CONN_A, 'client_session_hash': 'f' * 64,
            'session_id': SESSION, 'call_id': 'call12345',
            'operation': 'context.read', 'arguments': {},
            'route_binding': signed,
        }
        secret = 'edge-secret-' + 'z' * 40
        def headers(value):
            stamp = str(now)
            signature = hmac.new(
                secret.encode(), (stamp + '\n' + route._json(value)).encode(),
                hashlib.sha256).hexdigest()
            return {'X-ABIT-Gateway-Time': stamp,
                    'X-ABIT-Gateway-Signature': signature}
        kwargs = dict(edge_secret=secret, public_key=self.private.public_key(),
                      pinned_route=signed, admission=admission, scope=scope,
                      target_id=TARGET, now=now)
        verified = route.verify_v2_call_envelope(body, headers(body), **kwargs)
        self.assertEqual(set(verified), route.V1_CALL_KEYS)
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(verified, headers(verified), **kwargs)
        changed = {**body, 'operation': 'repository.patch'}
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(changed, headers(body), **kwargs)
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(body, headers(body),
                                          **{**kwargs, 'target_id': 'other-core'})
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(body, headers(body),
                                          **{**kwargs, 'pinned_route': {'different': True}})
        oversized = {**body, 'arguments': {'padding': 'a' * 300001}}
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(oversized, headers(oversized), **kwargs)

    def test_held_new_admission_denied_but_old_signed_target_stays_pinned(self):
        self.enable()
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=SCOPE, admission_digest=ADMISSION,
            private_key=self.private, now=1000)
        held = self.registry.operator_cas(**self.command(
            state='held', expected_epoch=2, command_id='route-command-0003'))
        self.assertEqual(held['epoch'], 3)
        with self.assertRaises(route.RouteDenied):
            self.registry.sign_admission(
                owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
                scope_digest=SCOPE, admission_digest=ADMISSION,
                private_key=self.private)
        pinned = route.verify_admission_route(
            signed, public_key=self.private.public_key(), owner=OWNER_A,
            connection_hash=CONN_A, session_id=SESSION, target_id=TARGET,
            scope_digest=SCOPE, admission_digest=ADMISSION)
        self.assertEqual(pinned['route_epoch'], 2)

    def test_private_file_and_bounded_identifiers(self):
        self.assertEqual((Path(self.temp.name) / 'route.sqlite').stat().st_mode & 0o777, 0o600)
        for change in (
            {'owner': 'bad owner'},
            {'connection_hash': 'x' * 64},
            {'target_id': 'http://127.0.0.1:9999'},
            {'state': 'enabled'},
            {'expected_epoch': True},
            {'command_id': 'short'},
        ):
            with self.subTest(change=change), self.assertRaises(route.RouteDenied):
                self.registry.operator_cas(**{**self.command(), **change})


if __name__ == '__main__':
    unittest.main()
