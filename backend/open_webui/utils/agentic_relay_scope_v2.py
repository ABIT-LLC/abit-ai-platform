"""Opt-in ERP Dot client checks for Core's signed owner route protocol 2.

The configured local Core trust is the only key source. Relay and Core separately
validate the same signed route; this client persists one original envelope and
never turns an unknown delivery into a new Send.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from open_webui.utils.agentic_bridge import canonical, digest
from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable

OFFER_DOMAIN = b'abit-orch21-owner-route-proof-v2\n'
BINDING_DOMAIN = b'abit-orch21-owner-route-admission-v2\n'
OFFER_FIELDS = {
    'protocol_version', 'owner', 'connection_hash', 'target_id', 'route_epoch',
    'session_id', 'scope_digest', 'proof_digest', 'proof_id', 'issued_at',
    'expires_at', 'key_sha256',
}
BINDING_FIELDS = {
    'protocol_version', 'owner', 'connection_hash', 'target_id', 'route_epoch',
    'session_id', 'scope_digest', 'admission_digest', 'issued_at', 'key_sha256',
}
GOVERNANCE_FIELDS = {
    'protocol_version', 'scope', 'preflight_proof', 'submission_proof',
    'preflight_offer', 'submission_offer',
}
HASH = re.compile(r'[a-f0-9]{64}\Z')
SIGNATURE = re.compile(r'[a-f0-9]{128}\Z')
TARGET = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z')
PUBLIC_TRUST_FILE = Path('/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-public.json')
RECEIPT_READ_TOKEN_FILE = Path('/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-receipt-read-token')
RECEIPT_URL = 'http://127.0.0.1:8891/api/v1/agentic/gateway/v2/original-receipt'
# Activation must pin these public values and the dedicated read-only token hash.
PUBLIC_TARGET_ID = 'E28408DAF224F95B58BB722955E18119'
PUBLIC_KEY_SHA256 = '6d65550158b7ed851fc3f52c2a91e27f24816d302ccc3a7a12311e0ab1628dda'
RECEIPT_READ_TOKEN_SHA256 = 'c5f725727ee4ea48bc0abfbc5fdb9a43ec6326ce9092f55864b393e35aaa2def'
MAX_RECEIPT_BYTES = 300_000


def configured_protocol():
    """Choose protocol once for a new proof; an original retains its version."""
    value = os.getenv('ABIT_ORCH21_OWNER_ROUTE_PROTOCOL', '1')
    if value not in {'1', '2'}:
        raise CapabilityUnavailable('Configured owner route protocol is invalid')
    return int(value)


def _private_pinned_bytes(path, maximum):
    """Read a source-fixed root:mcpdev 0640 file through the protected directory."""
    if not isinstance(path, Path) or not path.is_absolute():
        raise _unavailable()
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
                or parent.st_gid not in {*os.getgroups(), os.getegid()}
                or stat.S_IMODE(parent.st_mode) != 0o2750):
            raise _unavailable()
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_gid != parent.st_gid
                    or stat.S_IMODE(info.st_mode) != 0o640
                    or not 0 < info.st_size <= maximum):
                raise _unavailable()
            raw = os.read(fd, maximum + 1)
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    if len(raw) > maximum:
        raise _unavailable()
    return raw


def route_trust():
    """Use a public-only source-pinned trust root in primary Core."""
    if (not isinstance(PUBLIC_TARGET_ID, str)
            or not TARGET.fullmatch(PUBLIC_TARGET_ID)
            or not isinstance(PUBLIC_KEY_SHA256, str)
            or not HASH.fullmatch(PUBLIC_KEY_SHA256)):
        raise _unavailable()
    try:
        value = json.loads(_private_pinned_bytes(PUBLIC_TRUST_FILE, 512))
    except (OSError, UnicodeError, ValueError, TypeError):
        raise _unavailable() from None
    if (not isinstance(value, dict)
            or set(value) != {'target_id', 'public_key_ed25519_hex'}
            or value['target_id'] != PUBLIC_TARGET_ID
            or not isinstance(value['public_key_ed25519_hex'], str)
            or not re.fullmatch(r'[a-f0-9]{64}', value['public_key_ed25519_hex'])):
        raise _unavailable()
    raw = bytes.fromhex(value['public_key_ed25519_hex'])
    if hashlib.sha256(raw).hexdigest() != PUBLIC_KEY_SHA256:
        raise _unavailable()
    return {'target_id': PUBLIC_TARGET_ID,
            'public_key': Ed25519PublicKey.from_public_bytes(raw)}


def core_original_receipt(value):
    """Read one exact signed admission through Core's route verifier."""
    # The route-only worker shares the gateway process. A blocking HTTP call
    # back to its own event loop would time out while the original is held.
    # Invoke the same private verifier used by /gateway/v2/original-receipt.
    # Primary Core has no target secret and must use the fixed authenticated
    # localhost receipt-only route below.
    if os.getenv('ABIT_CORE_STARTUP_PROFILE') == 'owner_route_only':
        from open_webui.routers.agentic_owner_gateway import verified_original_receipt_v2
        from open_webui import owner_route_only

        owner_route_only.require_private_worker_boundary()
        return verified_original_receipt_v2(value)
    import httpx

    if (not isinstance(RECEIPT_READ_TOKEN_SHA256, str)
            or not HASH.fullmatch(RECEIPT_READ_TOKEN_SHA256)):
        raise _unavailable()
    token = _private_pinned_bytes(RECEIPT_READ_TOKEN_FILE, 256).decode('ascii').strip()
    if (len(token) < 32 or hashlib.sha256(token.encode('ascii')).hexdigest()
            != RECEIPT_READ_TOKEN_SHA256):
        raise _unavailable()
    body = canonical(value).encode('utf-8')
    if len(body) > MAX_RECEIPT_BYTES:
        raise _unavailable()
    with httpx.Client(timeout=8, follow_redirects=False, trust_env=False) as client:
        with client.stream('POST', RECEIPT_URL, content=body, headers={
                'Content-Type': 'application/json', 'Accept': 'application/json',
                'X-ABIT-Core-Receipt-Read': token,
        }) as response:
            if response.status_code != 200:
                raise _unavailable()
            chunks = []
            total = 0
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > MAX_RECEIPT_BYTES:
                    raise _unavailable()
                chunks.append(chunk)
    return json.loads(b''.join(chunks))


def _unavailable():
    return CapabilityUnavailable('Signed owner route differs from the original ERP job')


def _copy(value):
    return json.loads(canonical(value))


def _trust():
    value = route_trust()
    if (not isinstance(value, dict)
            or not isinstance(value.get('target_id'), str)
            or not TARGET.fullmatch(value['target_id'])):
        raise _unavailable()
    try:
        raw = value['public_key'].public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
    except (KeyError, TypeError, AttributeError):
        raise _unavailable() from None
    if len(raw) != 32:
        raise _unavailable()
    return value, hashlib.sha256(raw).hexdigest()


def _signed(value, label, fields, domain, trust, pin):
    if not isinstance(value, dict) or set(value) != {label, 'signature_ed25519'}:
        raise _unavailable()
    payload = value[label]
    signature = value['signature_ed25519']
    if (not isinstance(payload, dict) or set(payload) != fields
            or not isinstance(signature, str) or not SIGNATURE.fullmatch(signature)
            or payload.get('protocol_version') != 2
            or type(payload.get('route_epoch')) is not int
            or payload['route_epoch'] < 1
            or type(payload.get('issued_at')) is not int
            or payload['issued_at'] < 0
            or payload.get('target_id') != trust['target_id']
            or payload.get('key_sha256') != pin
            or not isinstance(payload.get('connection_hash'), str)
            or not HASH.fullmatch(payload['connection_hash'])
            or not isinstance(payload.get('session_id'), str)
            or not re.fullmatch(r'[A-Za-z0-9_.:@+-]{8,160}', payload['session_id'])
            or not isinstance(payload.get('scope_digest'), str)
            or not HASH.fullmatch(payload['scope_digest'])):
        raise _unavailable()
    try:
        trust['public_key'].verify(bytes.fromhex(signature), domain + canonical(payload).encode('utf-8'))
    except (InvalidSignature, ValueError, TypeError, AttributeError):
        raise _unavailable() from None
    return payload


def checked_offer(value, proof, scope, *, fresh=True, trust=None):
    """Verify one Core-signed offer against the complete original proof."""
    from open_webui.utils.agentic_relay_scope import _proof

    now = int(time.time())
    checked = _proof(proof, scope, now=now, fresh=fresh)
    trust, pin = _trust() if trust is None else trust
    offer = _signed(value, 'offer', OFFER_FIELDS, OFFER_DOMAIN, trust, pin)
    expected = {
        'owner': scope['owner'], 'session_id': checked['gateway_session_id'],
        'scope_digest': digest(scope), 'proof_digest': digest(checked),
        'proof_id': checked['proof_id'], 'issued_at': checked['issued_at'],
        'expires_at': checked['expires_at'],
    }
    if (any(offer.get(key) != expected_value for key, expected_value in expected.items())
            or type(offer.get('expires_at')) is not int
            or offer['expires_at'] <= offer['issued_at']
            or offer['issued_at'] > now + 5
            or (fresh and offer['expires_at'] <= now)):
        raise _unavailable()
    return _copy(value), offer


def checked_pair(value, scope, *, fresh=True):
    """Accept exactly Core's proof plus route offer, never a caller route."""
    if (not isinstance(value, dict)
            or set(value) != {'protocol_version', 'proof', 'route_offer'}
            or type(value['protocol_version']) is not int
            or value['protocol_version'] != 2):
        raise _unavailable()
    checked_offer(value['route_offer'], value['proof'], scope, fresh=fresh)
    return _copy(value)


def inner_admission(value):
    if not isinstance(value, dict) or set(value) != GOVERNANCE_FIELDS or value.get('protocol_version') != 2:
        raise _unavailable()
    return {
        'protocol_version': 1, 'scope': value['scope'],
        'preflight_proof': value['preflight_proof'],
        'submission_proof': value['submission_proof'],
    }


def handoff_scope(envelope, account_id, *, fresh=True):
    """Rebind both signed offers and the six-field handoff to one original."""
    from open_webui.utils.agentic_relay_scope import handoff_scope as handoff_v1, MAX_PROOF_BYTES

    try:
        value = envelope['governance_scope']
        inner = inner_admission(value)
        old = dict(envelope)
        old['governance_scope'] = inner
        handoff_v1(old, account_id, fresh=fresh)
        trust = _trust()
        first = checked_offer(value['preflight_offer'], value['preflight_proof'],
                              value['scope'], fresh=False, trust=trust)[1]
        last = checked_offer(value['submission_offer'], value['submission_proof'],
                             value['scope'], fresh=fresh, trust=trust)[1]
        for key in ('owner', 'connection_hash', 'target_id', 'route_epoch',
                    'session_id', 'scope_digest', 'key_sha256'):
            if first[key] != last[key]:
                raise _unavailable()
        if len(canonical(value).encode('utf-8')) > MAX_PROOF_BYTES * 4:
            raise _unavailable()
        return _copy(value)
    except CapabilityUnavailable:
        raise
    except Exception:
        raise _unavailable() from None


def scope_receipt(envelope, account_id, value):
    """Verify target MAC and the exact signed admission route before acceptance."""
    try:
        admitted = handoff_scope(envelope, account_id, fresh=False)
        scope = admitted['scope']
        inner = inner_admission(admitted)
        unsigned = {
            key: scope[key]
            for key in ('owner', 'account_id', 'job_id', 'invocation_id',
                        'run_id', 'work_packet_digest')
        }
        from open_webui.utils.agentic_relay_scope import (
            ENFORCEMENT_MODE, ENFORCEMENT_BOUNDARY, EXCLUDED_SURFACES,
        )
        unsigned.update(
            protocol_version=1, accepted=True, scope_digest=digest(scope),
            preflight_proof_sha256=digest(admitted['preflight_proof']),
            submission_proof_sha256=digest(admitted['submission_proof']),
            proof_id=admitted['submission_proof']['proof_id'],
            gateway_session_id=admitted['submission_proof']['gateway_session_id'],
            enforcement_mode=ENFORCEMENT_MODE,
            enforcement_boundary=ENFORCEMENT_BOUNDARY,
            excluded_surfaces=EXCLUDED_SURFACES,
        )
        trust, pin = _trust()
        if (not isinstance(value, dict)
                or set(value) != set(unsigned) | {'receipt_hmac_sha256', 'route_binding'}
                or any(value.get(key) != expected for key, expected in unsigned.items())
                or not isinstance(value.get('receipt_hmac_sha256'), str)
                or not HASH.fullmatch(value['receipt_hmac_sha256'])):
            raise _unavailable()
        persisted = core_original_receipt(admitted)
        if (not isinstance(persisted, dict)
                or set(persisted) != {'protocol_version', 'admission_receipt'}
                or type(persisted['protocol_version']) is not int
                or persisted['protocol_version'] != 2
                or persisted['admission_receipt'] != value):
            raise _unavailable()
        route = _signed(value['route_binding'], 'binding', BINDING_FIELDS,
                        BINDING_DOMAIN, trust, pin)
        offer = admitted['submission_offer']['offer']
        expected_binding = {
            'owner': scope['owner'], 'connection_hash': offer['connection_hash'],
            'target_id': offer['target_id'], 'route_epoch': offer['route_epoch'],
            'session_id': offer['session_id'], 'scope_digest': digest(scope),
            'admission_digest': digest(inner), 'key_sha256': pin,
        }
        if (any(route.get(key) != expected for key, expected in expected_binding.items())
                or route['issued_at'] > int(time.time()) + 5):
            raise _unavailable()
        return _copy(value)
    except CapabilityUnavailable:
        raise
    except Exception:
        raise _unavailable() from None
