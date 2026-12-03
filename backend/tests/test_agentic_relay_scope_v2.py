"""Isolated protocol 2 ERP Dot client proof, dispatch and recovery tests."""
from copy import deepcopy
import hashlib
import hmac
import json
import os
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_agentic_relay_scope as v1


class OwnerRouteV2(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.f = v1.RelayScope('test_valid_exact_proof_binds_stable_job_without_prompt_or_credentials_in_body')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.v2 = self.f.load('agentic_relay_scope_v2')
        self.private = Ed25519PrivateKey.generate()
        self.connection = 'c' * 64
        self.target = 'fixture-core-target'
        self.edge_secret = 'fixture-target-key-no-production-value-0002'
        self.trust = {
            'target_id': self.target,
            'public_key': self.private.public_key(),
        }
        self.persisted_receipt = None
        self.receipt_lookups = []
        self.patch_receipt = patch.object(self.v2, 'core_original_receipt', side_effect=self.core_lookup)
        self.patch_receipt.start()
        self.addCleanup(self.patch_receipt.stop)
        self.patch_trust = patch.object(self.v2, 'route_trust', return_value=self.trust)
        self.patch_trust.start()
        self.addCleanup(self.patch_trust.stop)
        self.patch_mode = patch.dict(os.environ, {'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL': '2'})
        self.patch_mode.start()
        self.addCleanup(self.patch_mode.stop)
        self.counter = 0
        self.f.proof = self.proof_response

    def core_lookup(self, admitted):
        self.receipt_lookups.append(deepcopy(admitted))
        if self.persisted_receipt is None:
            raise ValueError('Exact original admission does not exist')
        return {'protocol_version': 2, 'admission_receipt': deepcopy(self.persisted_receipt)}

    def signed(self, name, body, domain):
        return {
            name: body,
            'signature_ed25519': self.private.sign(domain + self.f.bridge_module.canonical(body).encode()).hex(),
        }

    def proof_response(self, body):
        self.counter += 1
        proof = v1.RelayScope.proof(self.f, body)
        proof['proof_id'] = 'scope-fixture-proof-' + str(self.counter).zfill(3)
        offer = {
            'protocol_version': 2,
            'owner': body['scope']['owner'],
            'connection_hash': self.connection,
            'target_id': self.target,
            'route_epoch': 7,
            'session_id': proof['gateway_session_id'],
            'scope_digest': body['scope_digest'],
            'proof_digest': self.f.bridge_module.digest(proof),
            'proof_id': proof['proof_id'],
            'issued_at': proof['issued_at'],
            'expires_at': proof['expires_at'],
            'key_sha256': hashlib.sha256(self.private.public_key().public_bytes_raw()).hexdigest(),
        }
        return {
            'protocol_version': 2,
            'proof': proof,
            'route_offer': self.signed('offer', offer, self.v2.OFFER_DOMAIN),
        }

    async def original(self):
        row = self.f.enqueue()
        packet = self.f.packet()
        first = await self.f.check(row, packet)
        second = await self.f.check(row, packet)
        scope = first['proof']['scope']
        automation = {
            'id': row['agent_id'],
            'user_id': 'owner-fixture',
            'name': 'Original v2 fixture job',
            'data': {'prompt': 'Frozen fixture handoff reference'},
            'meta': {
                'governance_managed': True,
                'erp_task': packet['task_id'],
                'erp_role': packet['binding']['role'],
                'governance_project': packet['project_id'],
                'governance_packet_digest': scope['work_packet_digest'],
                'governance_scope_digest': self.f.bridge_module.digest(scope),
            },
        }
        envelope = self.f.primary.build_project_envelope(
            owner='owner-fixture', automation=automation, run_id=scope['run_id'],
            dot_id=scope['dot_id'],
        )
        envelope['governance_scope'] = {
            'protocol_version': 2, 'scope': deepcopy(scope),
            'preflight_proof': first['proof'],
            'submission_proof': second['proof'],
            'preflight_offer': first['route_offer'],
            'submission_offer': second['route_offer'],
        }
        return row, packet, envelope

    def provider(self, envelope):
        admitted = envelope['governance_scope']
        scope = admitted['scope']
        receipt = {
            key: scope[key]
            for key in ('owner', 'account_id', 'job_id', 'invocation_id', 'run_id', 'work_packet_digest')
        }
        receipt.update(
            protocol_version=1, accepted=True,
            scope_digest=self.f.bridge_module.digest(scope),
            preflight_proof_sha256=self.f.bridge_module.digest(admitted['preflight_proof']),
            submission_proof_sha256=self.f.bridge_module.digest(admitted['submission_proof']),
            proof_id=admitted['submission_proof']['proof_id'],
            gateway_session_id=admitted['submission_proof']['gateway_session_id'],
            enforcement_mode=self.f.module.ENFORCEMENT_MODE,
            enforcement_boundary=self.f.module.ENFORCEMENT_BOUNDARY,
            excluded_surfaces=self.f.module.EXCLUDED_SURFACES,
        )
        receipt['receipt_hmac_sha256'] = hmac.new(
            self.edge_secret.encode(),
            b'agov-admission-receipt-v2\n' + self.f.bridge_module.canonical(receipt).encode(),
            hashlib.sha256,
        ).hexdigest()
        offer = admitted['submission_offer']['offer']
        binding = {
            'protocol_version': 2, 'owner': scope['owner'],
            'connection_hash': offer['connection_hash'], 'target_id': offer['target_id'],
            'route_epoch': offer['route_epoch'], 'session_id': offer['session_id'],
            'scope_digest': self.f.bridge_module.digest(scope),
            'admission_digest': self.f.bridge_module.digest(self.v2.inner_admission(admitted)),
            'issued_at': int(time.time()), 'key_sha256': offer['key_sha256'],
        }
        receipt['route_binding'] = self.signed('binding', binding, self.v2.BINDING_DOMAIN)
        self.persisted_receipt = deepcopy(receipt)
        return {
            'dot_handoff': True, 'account_id': scope['account_id'],
            'response': 'One verified original reply',
            'conversation_url': 'https://chatgpt.com/c/fixture-v2-original',
            'scope_receipt': receipt,
        }

    async def test_primary_public_pin_and_read_only_original_receipt_route(self):
        import httpx

        public = self.private.public_key().public_bytes_raw()
        pin_value = json.dumps({
            'target_id': self.target, 'public_key_ed25519_hex': public.hex(),
        }).encode()
        self.patch_trust.stop()
        try:
            with patch.object(self.v2, 'PUBLIC_TARGET_ID', self.target), \
                 patch.object(self.v2, 'PUBLIC_KEY_SHA256', hashlib.sha256(public).hexdigest()), \
                 patch.object(self.v2, '_private_pinned_bytes', return_value=pin_value):
                trust = self.v2.route_trust()
                self.assertEqual(trust['target_id'], self.target)
                self.assertEqual(trust['public_key'].public_bytes_raw(), public)
            with patch.object(self.v2, 'PUBLIC_TARGET_ID', self.target), \
                 patch.object(self.v2, 'PUBLIC_KEY_SHA256', '0' * 64), \
                 patch.object(self.v2, '_private_pinned_bytes', return_value=pin_value):
                with self.assertRaises(self.f.module.CapabilityUnavailable):
                    self.v2.route_trust()
        finally:
            self.patch_trust.start()

        self.patch_receipt.stop()
        token = 'read-only-fixture-token-with-no-production-value'
        expected = {'protocol_version': 2, 'admission_receipt': {'fixture': True}}
        seen = []
        actual_client = httpx.Client

        def transport(request):
            seen.append(request)
            return httpx.Response(200, json=expected)

        def client_factory(**kwargs):
            self.assertEqual(kwargs, {'timeout': 8, 'follow_redirects': False,
                                      'trust_env': False})
            return actual_client(transport=httpx.MockTransport(transport), **kwargs)

        admission = {'protocol_version': 2, 'scope': {'fixture': 'original'}}
        with patch.object(self.v2, 'RECEIPT_READ_TOKEN_SHA256', hashlib.sha256(token.encode()).hexdigest()), \
             patch.object(self.v2, '_private_pinned_bytes', return_value=token.encode()), \
             patch.object(httpx, 'Client', side_effect=client_factory):
            self.assertEqual(self.v2.core_original_receipt(admission), expected)
        self.assertEqual(len(seen), 1)
        self.assertEqual(str(seen[0].url), self.v2.RECEIPT_URL)
        self.assertEqual(seen[0].headers['X-ABIT-Core-Receipt-Read'], token)
        self.assertEqual(seen[0].content, self.f.bridge_module.canonical(admission).encode())
        with patch.object(self.v2, 'RECEIPT_READ_TOKEN_SHA256', None):
            with self.assertRaises(self.f.module.CapabilityUnavailable):
                self.v2.core_original_receipt(admission)

    async def test_private_worker_reads_exact_local_route_verifier_without_self_http(self):
        from open_webui import owner_route_only
        from open_webui.routers import agentic_owner_gateway as gateway

        self.patch_receipt.stop()
        value = {'protocol_version': 2, 'scope': {'fixture': 'original'}}
        expected = {'protocol_version': 2, 'admission_receipt': {'signed': True}}
        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}), \
             patch.object(owner_route_only, 'require_private_worker_boundary',
                          return_value={'target_id': self.target}) as boundary, \
             patch.object(gateway, 'verified_original_receipt_v2',
                          return_value=expected) as verified:
            self.assertEqual(self.v2.core_original_receipt(value), expected)
        boundary.assert_called_once_with()
        verified.assert_called_once_with(value)

    async def test_two_signed_proofs_dispatch_and_duplicate_suppression(self):
        row, packet, envelope = await self.original()
        self.assertEqual([args['json']['protocol_version'] for _, args in self.f.calls], [2, 2])
        self.assertEqual(set(envelope['governance_scope']), self.v2.GOVERNANCE_FIELDS)
        self.assertEqual(self.f.module.handoff_scope(envelope, 'a' * 64), envelope['governance_scope'])
        payload = self.f.relay.verified_dot_payload(envelope, 'a' * 64)
        self.assertEqual(payload['governance_scope'], envelope['governance_scope'])
        self.assertNotIn('route_offer', payload['message'])
        verified = self.f.relay.receipt_from_relay(envelope, self.provider(envelope), 'a' * 64)
        self.assertEqual(verified['status'], 'accepted')
        self.assertEqual(self.receipt_lookups[-1], envelope['governance_scope'])
        calls = []

        async def send(original):
            calls.append(original['idempotency_key'])
            return verified

        path = self.f.path.parent / 'v2-dot.sqlite'
        first = await self.f.primary.deliver(envelope, send, path)
        duplicate = await self.f.primary.deliver(envelope, send, path)
        self.assertEqual(first['state'], 'delegated')
        self.assertEqual(duplicate['state'], 'delegated')
        self.assertEqual(calls, [envelope['idempotency_key']])
        self.assertEqual(self.f.primary.read_owner_primary_runs('owner-fixture', row['agent_id'], path)[0]['status'], 'delegated')

    async def test_invalid_or_missing_proof_offer_and_receipt_fail_closed(self):
        _, _, envelope = await self.original()
        account = 'a' * 64
        invalid = deepcopy(envelope)
        invalid['governance_scope']['preflight_offer']['signature_ed25519'] = '0' * 128
        with self.assertRaises(self.f.module.CapabilityUnavailable):
            self.f.module.handoff_scope(invalid, account)
        invalid = deepcopy(envelope)
        invalid['governance_scope'].pop('submission_offer')
        with self.assertRaises(self.f.module.CapabilityUnavailable):
            self.f.module.handoff_scope(invalid, account)
        invalid = deepcopy(envelope)
        invalid['governance_scope']['scope']['job_id'] = 'aibit_' + '1' * 48
        with self.assertRaises(self.f.module.CapabilityUnavailable):
            self.f.module.handoff_scope(invalid, account)
        with patch.object(self.v2, 'route_trust', side_effect=ValueError('pins unavailable')):
            with self.assertRaises(self.f.module.CapabilityUnavailable):
                self.f.module.handoff_scope(envelope, account)
        provider = self.provider(envelope)
        for change in ('missing', 'mac', 'binding', 'epoch'):
            altered = deepcopy(provider)
            receipt = altered['scope_receipt']
            if change == 'missing':
                altered.pop('scope_receipt')
            elif change == 'mac':
                receipt['receipt_hmac_sha256'] = '0' * 64
            elif change == 'binding':
                receipt['route_binding']['signature_ed25519'] = '0' * 128
            else:
                receipt['route_binding']['binding']['route_epoch'] = 8
            self.assertEqual(
                self.f.relay.receipt_from_relay(envelope, altered, account)['status'],
                'outcome_unknown',
            )
        self.persisted_receipt = None
        self.assertEqual(
            self.f.relay.receipt_from_relay(envelope, provider, account)['status'],
            'outcome_unknown',
        )

    async def test_unknown_outcome_is_durable_and_never_resubmitted(self):
        _, _, envelope = await self.original()
        sends = []

        async def uncertain(original):
            sends.append(original['idempotency_key'])
            return {'status': 'outcome_unknown'}

        path = self.f.path.parent / 'v2-unknown.sqlite'
        first = await self.f.primary.deliver(envelope, uncertain, path)
        duplicate = await self.f.primary.deliver(envelope, uncertain, path)
        self.assertEqual(first['state'], 'unknown')
        self.assertEqual(duplicate['state'], 'unknown')
        self.assertEqual(sends, [envelope['idempotency_key']])

    async def test_erp_context_uses_signed_pair_and_frozen_reference(self):
        row, packet, envelope = await self.original()
        module = self.f.load('erp_dot_execution')
        first = {
            'protocol_version': 2,
            'proof': envelope['governance_scope']['preflight_proof'],
            'route_offer': envelope['governance_scope']['preflight_offer'],
        }
        retained = self.f.module.proof_for_packet(
            first, row, packet, 'owner-fixture', envelope['run_id'],
        )
        self.assertEqual(retained, first)
        task = {
            'name': packet['task_id'], 'project': packet['project_id'],
            'status': 'Working',
        }
        context, checked, scope = module._governed_packet_context(
            task, packet['binding']['role'], 'owner-fixture',
            row['agent_id'], envelope['run_id'], envelope['dot_id'],
            packet, retained, lambda: None,
        )
        self.assertEqual(checked, first)
        self.assertEqual(context['work_packet_digest'], scope['work_packet_digest'])
        self.assertNotIn('work_packet', context)
        changed = deepcopy(packet)
        changed['instructions'] = 'Different packet'
        with self.assertRaises(ValueError):
            module._governed_packet_context(
                task, packet['binding']['role'], 'owner-fixture',
                row['agent_id'], envelope['run_id'], envelope['dot_id'],
                changed, retained, lambda: None,
            )

    async def test_prepared_claim_cannot_replace_signed_preflight(self):
        _, _, envelope = await self.original()
        path = self.f.path.parent / 'v2-preflight.sqlite'
        with self.f.primary.ledger(path) as db:
            claimed, _ = self.f.primary.claim(db, envelope)
        self.assertTrue(claimed)
        substituted = deepcopy(envelope)
        body = {
            'protocol_version': 2,
            'scope': envelope['governance_scope']['scope'],
            'scope_digest': self.f.bridge_module.digest(envelope['governance_scope']['scope']),
        }
        later = self.proof_response(body)
        later['proof']['issued_at'] = envelope['governance_scope']['preflight_proof']['issued_at']
        later['proof']['expires_at'] = envelope['governance_scope']['preflight_proof']['expires_at']
        offer = later['route_offer']['offer']
        offer['issued_at'] = later['proof']['issued_at']
        offer['expires_at'] = later['proof']['expires_at']
        offer['proof_digest'] = self.f.bridge_module.digest(later['proof'])
        later['route_offer'] = self.signed('offer', offer, self.v2.OFFER_DOMAIN)
        substituted['governance_scope']['preflight_proof'] = later['proof']
        substituted['governance_scope']['preflight_offer'] = later['route_offer']
        with self.f.primary.ledger(path) as db:
            with self.assertRaises(PermissionError):
                self.f.primary.claim(db, substituted)

    async def test_expired_original_can_be_observed_without_new_admission(self):
        _, _, envelope = await self.original()
        for key in ('preflight_proof', 'submission_proof'):
            envelope['governance_scope'][key]['issued_at'] -= 120
            envelope['governance_scope'][key]['expires_at'] -= 120
        for proof_key, offer_key in (
            ('preflight_proof', 'preflight_offer'),
            ('submission_proof', 'submission_offer'),
        ):
            proof = envelope['governance_scope'][proof_key]
            offer = envelope['governance_scope'][offer_key]['offer']
            offer['proof_digest'] = self.f.bridge_module.digest(proof)
            offer['issued_at'] = proof['issued_at']
            offer['expires_at'] = proof['expires_at']
            envelope['governance_scope'][offer_key] = self.signed('offer', offer, self.v2.OFFER_DOMAIN)
        with self.assertRaises(self.f.module.CapabilityUnavailable):
            self.f.module.handoff_scope(envelope, 'a' * 64, fresh=True)
        self.f.module.handoff_scope(envelope, 'a' * 64, fresh=False)
        payload = self.f.relay.verified_dot_payload(envelope, 'a' * 64, admission=False)
        self.assertEqual(payload['governance_scope'], envelope['governance_scope'])


    async def test_route_only_preflight_requires_v2_before_relay_or_secret_read(self):
        row = self.f.enqueue()
        packet = self.f.packet()
        with patch.dict(os.environ, {
            'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only',
            'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL': '1',
        }):
            with self.assertRaises(self.f.module.CapabilityUnavailable):
                await self.f.check(row, packet)
        self.assertEqual(self.f.calls, [])
        self.f.credentials.assert_not_called()
        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}):
            pair = await self.f.check(row, packet)
        self.assertEqual(pair['protocol_version'], 2)
        self.assertEqual(self.f.calls[0][1]['json']['protocol_version'], 2)

    async def test_v2_proof_response_has_separate_bounded_read_from_v1(self):
        row = self.f.enqueue()
        packet = self.f.packet()
        pair = await self.f.check(row, packet)
        raw = json.dumps(pair, ensure_ascii=False).encode() + b' ' * 17000
        self.assertGreater(len(raw), self.f.module.MAX_PROOF_BYTES)
        self.assertLessEqual(len(raw), self.f.module.MAX_PROOF_BYTES * 4)
        self.f.raw = raw
        self.f.chunk_size = 7
        self.assertEqual(await self.f.check(row, packet), pair)
        self.f.raw = json.dumps(pair).encode() + b' ' * (self.f.module.MAX_PROOF_BYTES * 4)
        with self.assertRaises(self.f.module.CapabilityUnavailable):
            await self.f.check(row, packet)
        self.assertEqual(self.f.actual_sends, 0)


if __name__ == '__main__':
    unittest.main()
