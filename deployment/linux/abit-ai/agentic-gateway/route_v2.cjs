'use strict';
// Opt-in ORCH-21 owner route verifier. Production has no v2 pins yet.
const crypto = require('node:crypto');
const w = require('./wire.cjs');
const OWNER = /^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,159}$/;
const TARGET = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/;
const HEX128 = /^[a-f0-9]{128}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const OFFER_KEYS = ['protocol_version','owner','connection_hash','target_id','route_epoch',
  'session_id','scope_digest','proof_digest','proof_id','issued_at','expires_at','key_sha256'];
const BINDING_KEYS = ['protocol_version','owner','connection_hash','target_id','route_epoch',
  'session_id','scope_digest','admission_digest','issued_at','key_sha256'];
const OFFER_DOMAIN = Buffer.from('abit-orch21-owner-route-proof-v2\n');
const BINDING_DOMAIN = Buffer.from('abit-orch21-owner-route-admission-v2\n');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100','hex');
function publicKey(rawHex) {
  if (typeof rawHex !== 'string' || !HEX64.test(rawHex)) throw w.fail('Pinned Ed25519 owner route key is unavailable');
  const raw = Buffer.from(rawHex,'hex');
  const key = crypto.createPublicKey({key:Buffer.concat([SPKI_ED25519,raw]),format:'der',type:'spki'});
  return {key, keySha256:w.sha256(raw)};
}
function verifySigned(value, label, keys, domain, rawHex) {
  w.exact(value,[label,'signature_ed25519']);
  const payload = value[label];
  w.exact(payload,keys);
  if (typeof value.signature_ed25519 !== 'string' || !HEX128.test(value.signature_ed25519))
    throw w.fail('Signed owner route signature is missing');
  const pin = publicKey(rawHex);
  if (payload.protocol_version !== 2 || payload.key_sha256 !== pin.keySha256 ||
      !OWNER.test(payload.owner) || !HEX64.test(payload.connection_hash) ||
      !TARGET.test(payload.target_id) || !w.ID.test(payload.session_id) ||
      !HEX64.test(payload.scope_digest) || !Number.isSafeInteger(payload.route_epoch) ||
      payload.route_epoch < 1 || !Number.isSafeInteger(payload.issued_at) ||
      payload.issued_at < 0)
    throw w.fail('Signed owner route has invalid identity or epoch');
  if (label === 'offer') {
    if (!HEX64.test(payload.proof_digest) || !w.ID.test(payload.proof_id) ||
        !Number.isSafeInteger(payload.expires_at) || payload.expires_at <= payload.issued_at)
      throw w.fail('Signed owner route offer is invalid');
  } else if (!HEX64.test(payload.admission_digest)) {
    throw w.fail('Signed owner route admission digest is invalid');
  }
  const bytes = Buffer.concat([domain,Buffer.from(w.canonical(payload))]);
  if (!crypto.verify(null,bytes,pin.key,Buffer.from(value.signature_ed25519,'hex')))
    throw w.fail('Signed owner route signature is invalid');
  return payload;
}
function same(actual, expected, message) {
  if (actual !== expected) throw w.fail(message);
}
function verifyOffer(value,{proof,owner,connectionHash,targetId,publicKeyRawHex,fresh=true,now=Math.floor(Date.now()/1000)}) {
  const offer = verifySigned(value,'offer',OFFER_KEYS,OFFER_DOMAIN,publicKeyRawHex);
  if (!w.object(proof)) throw w.fail('Original Core proof is missing');
  const expected = {
    owner,connection_hash:connectionHash,target_id:targetId,
    session_id:proof.gateway_session_id,scope_digest:proof.scope_digest,
    proof_digest:w.digest(proof),proof_id:proof.proof_id,
    issued_at:proof.issued_at,expires_at:proof.expires_at
  };
  for (const [key,check] of Object.entries(expected))
    same(offer[key],check,'Signed owner route offer differs from original proof');
  if (offer.issued_at > now+5 || (fresh && offer.expires_at <= now))
    throw w.fail('Signed owner route offer is stale');
  return offer;
}
function verifyBinding(value,{owner,connectionHash,targetId,sessionId,scopeDigest,
                               admissionDigest,publicKeyRawHex,routeEpoch,
                               now=Math.floor(Date.now()/1000)}) {
  const binding = verifySigned(value,'binding',BINDING_KEYS,BINDING_DOMAIN,publicKeyRawHex);
  const expected = {
    owner,connection_hash:connectionHash,target_id:targetId,session_id:sessionId,
    scope_digest:scopeDigest,admission_digest:admissionDigest,route_epoch:routeEpoch
  };
  for (const [key,check] of Object.entries(expected))
    if (check !== undefined) same(binding[key],check,'Signed owner route belongs to another original');
  if (binding.issued_at > now+5) throw w.fail('Signed owner route is from the future');
  return binding;
}
function relayRoute(value) {
  w.exact(value,['owner','connectionHash','targetId','coreUrl','publicKeyRawHex']);
  if (!OWNER.test(value.owner) || !HEX64.test(value.connectionHash) || !TARGET.test(value.targetId))
    throw w.fail('Pinned Relay owner route is invalid');
  w.localBase(value.coreUrl);
  publicKey(value.publicKeyRawHex);
  return Object.freeze({...value});
}
function edgeRoutes(value) {
  w.exact(value,['connections','targets']);
  if (!w.object(value.connections) || !w.object(value.targets)) throw w.fail('Pinned owner routes are unavailable');
  const connections = Object.create(null), targets = Object.create(null), owners = new Set();
  const coreUrls=new Set(),secretFiles=new Set(),publicKeys=new Set();
  for (const [hash,owner] of Object.entries(value.connections)) {
    if (!HEX64.test(hash) || typeof owner !== 'string' || !OWNER.test(owner) || owners.has(owner))
      throw w.fail('Verified provider owner mapping is ambiguous');
    owners.add(owner); connections[hash] = owner;
  }
  for (const [targetId,target] of Object.entries(value.targets)) {
    if (!TARGET.test(targetId)) throw w.fail('Pinned Core target is invalid');
    w.exact(target,['coreUrl','secretFile','publicKeyRawHex']);
    w.localBase(target.coreUrl);
    if (typeof target.secretFile !== 'string' || !target.secretFile.startsWith('/') ||
        target.secretFile.length > 1024)
      throw w.fail('Target-specific Edge credential path is invalid');
    publicKey(target.publicKeyRawHex);
    if(coreUrls.has(target.coreUrl)||secretFiles.has(target.secretFile)||publicKeys.has(target.publicKeyRawHex))
      throw w.fail('Pinned Core targets must have distinct URLs, credentials and signing keys');
    coreUrls.add(target.coreUrl);secretFiles.add(target.secretFile);publicKeys.add(target.publicKeyRawHex);
    targets[targetId] = Object.freeze({...target});
  }
  if (!Object.keys(connections).length || !Object.keys(targets).length)
    throw w.fail('Pinned owner routing is unavailable');
  return Object.freeze({connections:Object.freeze(connections),targets:Object.freeze(targets)});
}
function edgeTarget(routeBinding,sessionId,connectionHash,routes) {
  const value = routeBinding?.binding;
  if (!w.object(value) || !TARGET.test(value.target_id)) throw w.fail('Signed owner route is missing');
  const owner = routes.connections[connectionHash];
  const target = routes.targets[value.target_id];
  if (!owner || !target) throw w.fail('Verified provider owner or pinned target is unknown');
  verifyBinding(routeBinding,{owner,connectionHash,targetId:value.target_id,sessionId,
                              publicKeyRawHex:target.publicKeyRawHex});
  return target;
}
module.exports = {OFFER_KEYS,BINDING_KEYS,relayRoute,edgeRoutes,edgeTarget,
                  verifyOffer,verifyBinding,publicKey};
