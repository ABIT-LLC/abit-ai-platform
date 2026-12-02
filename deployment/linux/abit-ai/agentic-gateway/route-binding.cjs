'use strict';
// Verification only. This module selects no Core and grants no operation.
const crypto = require('node:crypto');
const wire = require('./wire.cjs');
const DOMAIN = Buffer.from('abit-orch21-owner-route-admission-v2\n');
const KEYS = [
  'protocol_version', 'owner', 'connection_hash', 'target_id',
  'route_epoch', 'session_id', 'scope_digest', 'admission_digest',
  'issued_at', 'key_sha256',
];
const OWNER = /^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,159}$/;
const TARGET = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/;
const SIGNATURE = /^[a-f0-9]{128}$/;
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
function equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function publicKeyHash(publicKeyPem) {
  const key = crypto.createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw wire.fail('Pinned route key is not Ed25519');
  const der = key.export({format:'der', type:'spki'});
  if (der.length !== SPKI_PREFIX.length + 32 || !der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX))
    throw wire.fail('Pinned route key encoding is invalid');
  return wire.sha256(der.subarray(SPKI_PREFIX.length));
}
function verifyAdmissionRoute(value, {publicKeyPem, owner, connectionHash,
                                     sessionId, targetId, scopeDigest,
                                     admissionDigest, maxIssuedAt} = {}) {
  wire.exact(value, ['binding', 'signature_ed25519']);
  const binding = value.binding;
  wire.exact(binding, KEYS);
  if (binding.protocol_version !== 2 || !OWNER.test(binding.owner)
      || !wire.HASH.test(binding.connection_hash)
      || !TARGET.test(binding.target_id)
      || !Number.isSafeInteger(binding.route_epoch) || binding.route_epoch < 1
      || !wire.ID.test(binding.session_id)
      || !wire.HASH.test(binding.scope_digest)
      || !wire.HASH.test(binding.admission_digest)
      || !Number.isSafeInteger(binding.issued_at) || binding.issued_at < 0
      || !wire.HASH.test(binding.key_sha256)
      || typeof value.signature_ed25519 !== 'string'
      || !SIGNATURE.test(value.signature_ed25519))
    throw wire.fail('Signed route binding shape is invalid');
  const keyHash = publicKeyHash(publicKeyPem);
  const expected = {
    owner, connection_hash:connectionHash, session_id:sessionId,
    target_id:targetId, scope_digest:scopeDigest,
    admission_digest:admissionDigest, key_sha256:keyHash,
  };
  if (Object.entries(expected).some(([key, check]) => !equal(binding[key], check)))
    throw wire.fail('Signed route binding belongs to another original');
  if (maxIssuedAt !== undefined
      && (!Number.isSafeInteger(maxIssuedAt) || binding.issued_at > maxIssuedAt))
    throw wire.fail('Signed route binding is from the future');
  const message = Buffer.concat([DOMAIN, Buffer.from(wire.canonical(binding), 'utf8')]);
  if (message.length > wire.MAX_BYTES) throw wire.fail('Signed route binding exceeds the transport bound');
  if (!crypto.verify(null, message, publicKeyPem, Buffer.from(value.signature_ed25519, 'hex')))
    throw wire.fail('Signed route binding is invalid');
  return binding;
}
module.exports = {verifyAdmissionRoute, publicKeyHash};
