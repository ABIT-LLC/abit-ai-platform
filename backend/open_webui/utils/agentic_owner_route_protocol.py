"""Local-only ORCH-21 owner route registry and signed admission binding.

This module has no HTTP endpoint. It deliberately does not change the v1 gateway
or authorize a sidecar. A route can be enabled only by the fixed operator path
that will eventually call the compare-and-swap method with a reviewed command.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b'abit-orch21-owner-route-admission-v2\n'
OFFER_DOMAIN = b'abit-orch21-owner-route-proof-v2\n'
OWNER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,159}\Z')
TARGET = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z')
SESSION = re.compile(r'[A-Za-z0-9_.:@+-]{8,160}\Z')
HASH = re.compile(r'[a-f0-9]{64}\Z')
COMMAND = re.compile(r'[A-Za-z0-9_.:@+-]{8,160}\Z')
BINDING_KEYS = {
    'protocol_version', 'owner', 'connection_hash', 'target_id',
    'route_epoch', 'session_id', 'scope_digest', 'admission_digest',
    'issued_at', 'key_sha256',
}


class RouteDenied(ValueError):
    """An owner route, CAS update or signed binding did not match."""


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def key_sha256(public_key: Ed25519PublicKey) -> str:
    if not isinstance(public_key, Ed25519PublicKey):
        raise RouteDenied('Ed25519 public key required')
    return _sha(public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ))


def _id(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def ensure_route_schema(db):
    """Create the exact shared or source-pinned private route schema."""
    private = False
    if os.getenv('ABIT_CORE_STARTUP_PROFILE') == 'owner_route_only':
        from open_webui import owner_route_only

        if owner_route_only.PRIVATE_WORKER_SCHEMA_ENABLED:
            approved = owner_route_only.APPROVED_LEDGER_PATH
            actual = db.execute('PRAGMA database_list').fetchone()[2]
            if (not isinstance(approved, Path)
                    or not approved.is_absolute()
                    or Path(actual).resolve() != approved
                    or not approved.is_file()
                    or (Path(actual).stat().st_dev, Path(actual).stat().st_ino)
                    != (approved.stat().st_dev, approved.stat().st_ino)):
                raise RouteDenied('Dedicated worker schema requires its private Core ledger')
            private = True
    db.executescript(PRIVATE_WORKER_ROUTE_SCHEMA_SQL if private else ROUTE_SCHEMA_SQL)


ROUTE_SCHEMA_SQL = '''
              CREATE TABLE IF NOT EXISTS owner_route (
                owner TEXT PRIMARY KEY,
                connection_hash TEXT NOT NULL UNIQUE,
                target_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('held','enabled')),
                key_sha256 TEXT NOT NULL
              );
              CREATE TABLE IF NOT EXISTS owner_route_command (
                command_id TEXT PRIMARY KEY, body_sha256 TEXT NOT NULL,
                owner TEXT NOT NULL, resulting_epoch INTEGER NOT NULL,
                created_at INTEGER NOT NULL
              );
              CREATE TRIGGER IF NOT EXISTS owner_route_command_no_update
                BEFORE UPDATE ON owner_route_command
                BEGIN SELECT RAISE(ABORT,'Route command audit is immutable'); END;
              CREATE TRIGGER IF NOT EXISTS owner_route_command_no_delete
                BEFORE DELETE ON owner_route_command
                BEGIN SELECT RAISE(ABORT,'Route command audit is immutable'); END;

              CREATE TABLE IF NOT EXISTS owner_route_invocation (
                invocation_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                connection_hash TEXT NOT NULL,
                target_id TEXT NOT NULL,
                route_epoch INTEGER NOT NULL CHECK(route_epoch>=1),
                key_sha256 TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY(invocation_id) REFERENCES governance_invocation(invocation_id)
              );
              -- This fence is enforced by SQLite, including in a still-running
              -- primary process whose Python source predates owner routing.
              CREATE TRIGGER IF NOT EXISTS owner_route_held_no_new_invocation
                BEFORE INSERT ON governance_invocation
                WHEN EXISTS(
                  SELECT 1 FROM owner_route r
                  JOIN governance_agent a ON a.owner_id=r.owner
                  WHERE a.agent_id=NEW.agent_id AND r.state='held'
                )
                BEGIN SELECT RAISE(ABORT,'Owner route is held'); END;
              CREATE TRIGGER IF NOT EXISTS owner_route_pin_new_invocation
                AFTER INSERT ON governance_invocation
                BEGIN
                  INSERT INTO owner_route_invocation
                    (invocation_id,owner,connection_hash,target_id,
                     route_epoch,key_sha256,created_at)
                  SELECT NEW.invocation_id,r.owner,r.connection_hash,
                         r.target_id,r.epoch,r.key_sha256,NEW.created_at
                  FROM owner_route r
                  JOIN governance_agent a ON a.owner_id=r.owner
                  WHERE a.agent_id=NEW.agent_id AND r.state='enabled';
                END;
              CREATE TRIGGER IF NOT EXISTS owner_route_invocation_no_update
                BEFORE UPDATE ON owner_route_invocation
                BEGIN SELECT RAISE(ABORT,'Owner invocation route pin is immutable'); END;
              CREATE TRIGGER IF NOT EXISTS owner_route_invocation_no_delete
                BEFORE DELETE ON owner_route_invocation
                BEGIN SELECT RAISE(ABORT,'Owner invocation route pin is immutable'); END;
              -- The already-running primary process has no source-level v2
              -- partition. Even if it sees a newly queued v2 row, SQLite
              -- denies a claim or replay before any lease/state mutation.
              -- A dedicated owner worker must add a separately reviewed
              -- fenced claim path before any v2 work can execute.
              CREATE TRIGGER IF NOT EXISTS owner_route_invocation_no_legacy_claim
                BEFORE UPDATE OF state,automation_run_id,lease_token,
                                 lease_expires_at,submitted_at
                ON governance_invocation
                WHEN EXISTS(
                  SELECT 1 FROM owner_route_invocation p
                  WHERE p.invocation_id=OLD.invocation_id
                )
                BEGIN SELECT RAISE(ABORT,'Owner-routed invocation requires dedicated worker'); END;

              CREATE TABLE IF NOT EXISTS governance_gateway_session_route (
                session_id TEXT PRIMARY KEY,
                binding_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY(session_id) REFERENCES governance_gateway_session(session_id)
              );
              CREATE TRIGGER IF NOT EXISTS gateway_session_route_no_update
                BEFORE UPDATE ON governance_gateway_session_route
                BEGIN SELECT RAISE(ABORT,'Gateway route binding is immutable'); END;
              CREATE TRIGGER IF NOT EXISTS gateway_session_route_no_delete
                BEFORE DELETE ON governance_gateway_session_route
                BEGIN SELECT RAISE(ABORT,'Gateway route binding is immutable'); END;
            '''


# The old primary never opens a source-pinned private v2 ledger. Its shared
# SQLite trigger remains byte-for-byte intact above. A fresh private ledger
# omits only that trigger so a separately guarded worker can advance pinned
# invocations. Existing shared ledgers cannot be silently converted because
# the route-only startup readback rejects an installed extra trigger.
_PRIVATE_CLAIM_START = ROUTE_SCHEMA_SQL.index(
    '              -- The already-running primary process has no source-level v2'
)
_PRIVATE_CLAIM_END = ROUTE_SCHEMA_SQL.index(
    '              CREATE TABLE IF NOT EXISTS governance_gateway_session_route',
    _PRIVATE_CLAIM_START,
)
PRIVATE_WORKER_ROUTE_SCHEMA_SQL = (
    ROUTE_SCHEMA_SQL[:_PRIVATE_CLAIM_START] + ROUTE_SCHEMA_SQL[_PRIVATE_CLAIM_END:]
)


def _unresolved_original_for_owner(db, owner):
    """A route cutover cannot absorb a primary original or uncertain call."""
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    if not {'governance_agent', 'governance_invocation'} <= tables:
        raise RouteDenied('Core owner and invocation tables are unavailable')
    if db.execute(
        """SELECT 1 FROM governance_invocation i
           JOIN governance_agent a ON a.agent_id=i.agent_id
           WHERE a.owner_id=? AND i.state NOT IN
           ('completed','failed','blocked','cancelled','handed_off','verified')
           LIMIT 1""", (owner,),
    ).fetchone():
        return True
    if {'governance_gateway_call', 'governance_gateway_session'} <= tables:
        return db.execute(
            """SELECT 1 FROM governance_gateway_call c
               JOIN governance_gateway_session s ON s.session_id=c.session_id
               JOIN governance_invocation i ON i.invocation_id=s.invocation_id
               JOIN governance_agent a ON a.agent_id=i.agent_id
               WHERE a.owner_id=? AND c.state!='completed' LIMIT 1""",
            (owner,),
        ).fetchone() is not None
    return False


class OwnerRouteRegistry:
    """Durable owner/connection route with immutable target and epoch CAS.

    The caller creates a private 0700 directory. This class creates one 0600
    database, but does not decide who is authorized to call its operator method.
    """

    def __init__(self, database: Path | None = None):
        # Production registration and gateway admission must use one ledger
        # inode. The optional argument is only an assertion of that path.
        from open_webui.utils import agentic_governance as ledger

        expected = Path(ledger.path())
        self.database = expected if database is None else Path(database)
        if (not expected.is_absolute() or expected.resolve() != expected
                or self.database != expected
                or not self.database.is_absolute()
                or self.database.resolve() != self.database):
            raise RouteDenied('Owner route registry must be the Core gateway ledger')
        parent = self.database.parent
        info = parent.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RouteDenied('Route registry parent must be private and owned')
        if not self.database.exists():
            fd = os.open(self.database, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        info = self.database.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise RouteDenied('Route registry file must be private and owned')
        with self._db() as db:
            ensure_route_schema(db)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.database.as_uri() + '?mode=rw', uri=True, timeout=15, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA synchronous=FULL')
            yield db
        finally:
            db.close()

    def get(self, owner):
        if not _id(owner, OWNER):
            raise RouteDenied('Invalid route owner')
        with self._db() as db:
            db.execute('BEGIN')
            row = db.execute('SELECT * FROM owner_route WHERE owner=?', (owner,)).fetchone()
            return dict(row) if row else None

    def by_connection(self, connection_hash):
        if not _id(connection_hash, HASH):
            raise RouteDenied('Invalid verified provider connection')
        with self._db() as db:
            db.execute('BEGIN')
            row = db.execute('SELECT * FROM owner_route WHERE connection_hash=?', (connection_hash,)).fetchone()
            if row is None or row['state'] != 'enabled':
                raise RouteDenied('Unknown or held provider connection')
            return dict(row)

    def operator_cas(self, *, owner, connection_hash, target_id, key_sha256,
                     state, expected_epoch, command_id):
        """Provision held at epoch 0, or update state under exact epoch CAS.

        The target, connection and key never change for an existing owner. This
        preserves admitted sessions on their original target and key. Use a new
        owner identity for a different target; do not migrate uncertain work.
        """
        if not (_id(owner, OWNER) and _id(connection_hash, HASH)
                and _id(target_id, TARGET) and _id(key_sha256, HASH)
                and _id(command_id, COMMAND)
                and state in {'held', 'enabled'}
                and type(expected_epoch) is int and expected_epoch >= 0):
            raise RouteDenied('Exact bounded owner route command required')
        if expected_epoch == 0 and state != 'held':
            raise RouteDenied('A new owner route must first be held')
        body = {
            'owner': owner, 'connection_hash': connection_hash, 'target_id': target_id,
            'key_sha256': key_sha256, 'state': state, 'expected_epoch': expected_epoch,
            'command_id': command_id,
        }
        body_sha = _sha(_json(body).encode())
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            previous = db.execute('SELECT * FROM owner_route_command WHERE command_id=?', (command_id,)).fetchone()
            if previous:
                if previous['body_sha256'] != body_sha:
                    raise RouteDenied('Route command identity changed')
                row = db.execute('SELECT * FROM owner_route WHERE owner=?', (owner,)).fetchone()
                if row is None or row['epoch'] != previous['resulting_epoch']:
                    raise RouteDenied('Original route command no longer describes current state')
                db.execute('COMMIT')
                return dict(row)
            old = db.execute('SELECT * FROM owner_route WHERE owner=?', (owner,)).fetchone()
            if (old is None or (state == 'enabled' and old['state'] != 'enabled')):
                if _unresolved_original_for_owner(db, owner):
                    raise RouteDenied('Unresolved primary original prevents owner route cutover')
            if old is None:
                if expected_epoch != 0:
                    raise RouteDenied('Unknown owner route epoch')
                new_epoch = 1
                try:
                    db.execute('INSERT INTO owner_route VALUES(?,?,?,?,?,?)',
                               (owner, connection_hash, target_id, new_epoch, state, key_sha256))
                except sqlite3.IntegrityError:
                    raise RouteDenied('Verified provider connection is already bound') from None
            else:
                if (old['epoch'] != expected_epoch
                        or old['connection_hash'] != connection_hash
                        or old['target_id'] != target_id
                        or old['key_sha256'] != key_sha256):
                    raise RouteDenied('Owner route epoch or immutable target changed')
                new_epoch = expected_epoch + 1
                db.execute('UPDATE owner_route SET epoch=?,state=? WHERE owner=?',
                           (new_epoch, state, owner))
            db.execute('INSERT INTO owner_route_command VALUES(?,?,?,?,?)',
                       (command_id, body_sha, owner, new_epoch, int(time.time())))
            row = dict(db.execute('SELECT * FROM owner_route WHERE owner=?', (owner,)).fetchone())
            db.execute('COMMIT')
            return row

    def sign_admission(self, *, owner, connection_hash, session_id,
                       scope_digest, admission_digest, private_key, now=None):
        """Sign one admitted session after the Core has persisted exact admission."""
        if not isinstance(private_key, Ed25519PrivateKey):
            raise RouteDenied('Ed25519 signing key required')
        row = self.get(owner)
        if row is None or row['state'] != 'enabled':
            raise RouteDenied('Owner route is not enabled')
        if (row['connection_hash'] != connection_hash
                or not _id(session_id, SESSION)
                or not _id(scope_digest, HASH)
                or not _id(admission_digest, HASH)):
            raise RouteDenied('Admitted owner session does not match route')
        public = private_key.public_key()
        if row['key_sha256'] != key_sha256(public):
            raise RouteDenied('Route signing key differs from its pin')
        issued_at = int(time.time() if now is None else now)
        if issued_at < 0:
            raise RouteDenied('Invalid route issue time')
        binding = {
            'protocol_version': 2, 'owner': owner,
            'connection_hash': connection_hash, 'target_id': row['target_id'],
            'route_epoch': row['epoch'], 'session_id': session_id,
            'scope_digest': scope_digest, 'admission_digest': admission_digest,
            'issued_at': issued_at, 'key_sha256': row['key_sha256'],
        }
        signature = private_key.sign(DOMAIN + _json(binding).encode('utf-8')).hex()
        return {'binding': binding, 'signature_ed25519': signature}


OFFER_KEYS = {
    'protocol_version', 'owner', 'connection_hash', 'target_id',
    'route_epoch', 'session_id', 'scope_digest', 'proof_digest',
    'proof_id', 'issued_at', 'expires_at', 'key_sha256',
}


def sign_route_offer(db, *, proof, connection_hash, target_id, private_key):
    """Sign a target/epoch offer for one read-only Core proof snapshot."""
    if not isinstance(proof, dict) or not isinstance(private_key, Ed25519PrivateKey):
        raise RouteDenied('Exact Core proof and route signer required')
    scope = proof.get('scope')
    owner = scope.get('owner') if isinstance(scope, dict) else None
    if (not _id(owner, OWNER) or not _id(connection_hash, HASH)
            or not _id(target_id, TARGET)
            or proof.get('scope_digest') != _sha(_json(scope).encode())
            or not _id(proof.get('gateway_session_id'), SESSION)
            or not _id(proof.get('proof_id'), COMMAND)
            or type(proof.get('issued_at')) is not int
            or type(proof.get('expires_at')) is not int):
        raise RouteDenied('Original scope proof is not route-bindable')
    row = db.execute('SELECT * FROM owner_route WHERE owner=?', (owner,)).fetchone()
    invocation = pinned_invocation_route(db, scope.get('invocation_id'))
    if (row is None or invocation is None or row['state'] != 'enabled'
            or row['connection_hash'] != connection_hash
            or row['target_id'] != target_id
            or row['key_sha256'] != key_sha256(private_key.public_key())
            or any(invocation[key] != row[key] for key in (
                'owner', 'connection_hash', 'target_id', 'key_sha256'))
            or invocation['route_epoch'] != row['epoch']):
        raise RouteDenied('Original owner route or invocation pin is unavailable')
    offer = {
        'protocol_version': 2, 'owner': owner,
        'connection_hash': connection_hash, 'target_id': target_id,
        'route_epoch': row['epoch'],
        'session_id': proof['gateway_session_id'],
        'scope_digest': proof['scope_digest'],
        'proof_digest': _sha(_json(proof).encode()),
        'proof_id': proof['proof_id'], 'issued_at': proof['issued_at'],
        'expires_at': proof['expires_at'], 'key_sha256': row['key_sha256'],
    }
    return {
        'offer': offer,
        'signature_ed25519': private_key.sign(
            OFFER_DOMAIN + _json(offer).encode()
        ).hex(),
    }


def verify_route_offer(value, *, proof, public_key, owner, connection_hash,
                       target_id, fresh=True, now=None):
    """Verify signed owner/target/epoch proof without granting an action."""
    if (not isinstance(proof, dict)
            or not isinstance(public_key, Ed25519PublicKey)
            or not isinstance(value, dict)
            or set(value) != {'offer', 'signature_ed25519'}):
        raise RouteDenied('Signed owner route offer is missing')
    offer = value['offer']
    sig = value['signature_ed25519']
    if (not isinstance(offer, dict) or set(offer) != OFFER_KEYS
            or offer['protocol_version'] != 2
            or type(offer['route_epoch']) is not int or offer['route_epoch'] < 1
            or type(offer['issued_at']) is not int
            or type(offer['expires_at']) is not int
            or not isinstance(sig, str)
            or re.fullmatch(r'[a-f0-9]{128}', sig) is None):
        raise RouteDenied('Signed owner route offer shape is invalid')
    expected = {
        'owner': owner, 'connection_hash': connection_hash,
        'target_id': target_id, 'session_id': proof.get('gateway_session_id'),
        'scope_digest': proof.get('scope_digest'),
        'proof_digest': _sha(_json(proof).encode()),
        'proof_id': proof.get('proof_id'),
        'issued_at': proof.get('issued_at'),
        'expires_at': proof.get('expires_at'),
        'key_sha256': key_sha256(public_key),
    }
    if any(offer.get(key) != item for key, item in expected.items()):
        raise RouteDenied('Signed owner route offer differs from original proof')
    current = int(time.time() if now is None else now)
    if offer['issued_at'] > current + 5 or (fresh and offer['expires_at'] <= current):
        raise RouteDenied('Signed owner route offer is stale')
    try:
        public_key.verify(
            bytes.fromhex(sig), OFFER_DOMAIN + _json(offer).encode()
        )
    except InvalidSignature:
        raise RouteDenied('Signed owner route offer is invalid') from None
    return offer



def pinned_invocation_route(db, invocation_id):
    """Read the immutable transaction-bound route of one new original."""
    if not _id(invocation_id, COMMAND):
        raise RouteDenied('Invalid owner invocation identity')
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='owner_route_invocation'"
    ).fetchone() is None:
        return None
    row = db.execute(
        'SELECT * FROM owner_route_invocation WHERE invocation_id=?',
        (invocation_id,),
    ).fetchone()
    return dict(row) if row else None


def owner_route_registered(db, owner):
    """A registered owner must never silently fall back to v1 admission."""
    if not _id(owner, OWNER):
        raise RouteDenied('Invalid route owner')
    return db.execute('SELECT 1 FROM owner_route WHERE owner=?', (owner,)).fetchone() is not None


def pinned_admission_route(db, session_id):
    if not _id(session_id, SESSION):
        raise RouteDenied('Invalid admitted session')
    row = db.execute(
        'SELECT binding_json FROM governance_gateway_session_route WHERE session_id=?',
        (session_id,),
    ).fetchone()
    return json.loads(row['binding_json']) if row else None


def pin_admission_in_transaction(db, *, owner, connection_hash, session_id,
                                 scope_digest, admission_digest, target_id,
                                 private_key, expected_epoch=None, now=None):
    """Insert one signed route pin in the same transaction as its session.

    This function accepts only the caller's already-open gateway ledger
    connection. It never opens a second database or signs a later epoch after
    an original session was committed.
    """
    if not db.in_transaction or not isinstance(private_key, Ed25519PrivateKey):
        raise RouteDenied('An authenticated gateway transaction and signer are required')
    if not (_id(owner, OWNER) and _id(connection_hash, HASH)
            and _id(session_id, SESSION) and _id(scope_digest, HASH)
            and _id(admission_digest, HASH) and _id(target_id, TARGET)):
        raise RouteDenied('Exact admitted owner route inputs are required')
    session = db.execute(
        'SELECT invocation_id,scope_json,admission_json,connection_hash FROM governance_gateway_session '
        'WHERE session_id=?', (session_id,),
    ).fetchone()
    if (session is None or session['connection_hash'] != connection_hash
            or _sha(session['scope_json'].encode()) != scope_digest
            or _sha(session['admission_json'].encode()) != admission_digest
            or json.loads(session['scope_json']).get('owner') != owner):
        raise RouteDenied('Route pin differs from the original gateway admission')
    if pinned_admission_route(db, session_id) is not None:
        raise RouteDenied('Original session route is already pinned')
    row = db.execute('SELECT * FROM owner_route WHERE owner=?', (owner,)).fetchone()
    invocation = pinned_invocation_route(db, session['invocation_id'])
    if (row is None or invocation is None or row['state'] != 'enabled'
            or row['connection_hash'] != connection_hash
            or row['target_id'] != target_id
            or row['key_sha256'] != key_sha256(private_key.public_key())
            or any(invocation[key] != row[key] for key in (
                'owner', 'connection_hash', 'target_id', 'key_sha256'))
            or invocation['route_epoch'] != row['epoch']
            or (expected_epoch is not None
                and (type(expected_epoch) is not int or row['epoch'] != expected_epoch))):
        raise RouteDenied('Owner route target, epoch or invocation pin is unavailable')
    issued_at = int(time.time() if now is None else now)
    if issued_at < 0:
        raise RouteDenied('Invalid route issue time')
    binding = {
        'protocol_version': 2, 'owner': owner, 'connection_hash': connection_hash,
        'target_id': target_id, 'route_epoch': row['epoch'],
        'session_id': session_id, 'scope_digest': scope_digest,
        'admission_digest': admission_digest, 'issued_at': issued_at,
        'key_sha256': row['key_sha256'],
    }
    signed = {
        'binding': binding,
        'signature_ed25519': private_key.sign(
            DOMAIN + _json(binding).encode('utf-8')
        ).hex(),
    }
    db.execute(
        'INSERT INTO governance_gateway_session_route VALUES(?,?,?)',
        (session_id, _json(signed), issued_at),
    )
    return signed


def verify_admission_route(value, *, public_key, owner, connection_hash,
                           session_id, target_id, scope_digest,
                           admission_digest, max_issued_at=None):
    """Verify a pinned session route; callers must also check Core ledger/lease.

    Epoch is intentionally not compared to current registry state: a held
    route cannot reroute or replay an already admitted uncertain operation.
    """
    if not isinstance(public_key, Ed25519PublicKey) or not isinstance(value, dict) or set(value) != {
        'binding', 'signature_ed25519',
    }:
        raise RouteDenied('Signed route binding is missing')
    binding = value['binding']
    sig = value['signature_ed25519']
    if (not isinstance(binding, dict) or set(binding) != BINDING_KEYS
            or binding['protocol_version'] != 2
            or type(binding['route_epoch']) is not int or binding['route_epoch'] < 1
            or type(binding['issued_at']) is not int or binding['issued_at'] < 0
            or not _id(binding['owner'], OWNER)
            or not _id(binding['connection_hash'], HASH)
            or not _id(binding['target_id'], TARGET)
            or not _id(binding['session_id'], SESSION)
            or not _id(binding['scope_digest'], HASH)
            or not _id(binding['admission_digest'], HASH)
            or not _id(binding['key_sha256'], HASH)
            or not isinstance(sig, str) or not re.fullmatch(r'[a-f0-9]{128}', sig)):
        raise RouteDenied('Signed route binding shape is invalid')
    expected = {
        'owner': owner, 'connection_hash': connection_hash, 'session_id': session_id,
        'target_id': target_id, 'scope_digest': scope_digest,
        'admission_digest': admission_digest, 'key_sha256': key_sha256(public_key),
    }
    for key, check in expected.items():
        if not isinstance(check, str) or not hmac.compare_digest(binding[key], check):
            raise RouteDenied('Signed route binding belongs to another original')
    if max_issued_at is not None and binding['issued_at'] > max_issued_at:
        raise RouteDenied('Signed route binding is from the future')
    try:
        public_key.verify(bytes.fromhex(sig), DOMAIN + _json(binding).encode('utf-8'))
    except InvalidSignature:
        raise RouteDenied('Signed route binding is invalid') from None
    return binding

V1_CALL_KEYS = {
    'connection_hash', 'client_session_hash', 'session_id',
    'call_id', 'operation', 'arguments',
}
V2_CALL_KEYS = V1_CALL_KEYS | {'route_binding'}


def verify_v2_call_envelope(body, headers, *, edge_secret, public_key,
                            pinned_route, admission, scope, target_id, now=None):
    """Authenticate a v2 call before invoking the unchanged operation engine.

    The caller must read pinned_route, admission and scope from the same
    admitted Core ledger transaction. No model argument supplies those values.
    A v1 six-field body has no route_binding and is always denied by this path.
    """
    if not isinstance(body, dict) or set(body) != V2_CALL_KEYS:
        raise RouteDenied('Signed v2 target and epoch are required')
    if (not _id(body['connection_hash'], HASH)
            or not _id(body['client_session_hash'], HASH)
            or not _id(body['session_id'], SESSION)
            or not _id(body['call_id'], SESSION)
            or not isinstance(body['operation'], str)
            or re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:-]{0,79}', body['operation']) is None
            or not isinstance(body['arguments'], dict)):
        raise RouteDenied('Invalid v2 call envelope')
    raw = _json(body).encode('utf-8')
    if len(raw) > 300_000:
        raise RouteDenied('Gateway request exceeds its existing transport bound')
    if (not isinstance(edge_secret, str) or len(edge_secret) < 32
            or not isinstance(headers, dict)):
        raise RouteDenied('Authenticated owner edge is unavailable')
    normalized = {key.lower(): value for key, value in headers.items()}
    stamp = str(normalized.get('x-abit-gateway-time', ''))
    if not re.fullmatch(r'[0-9]{10}', stamp):
        raise RouteDenied('Authenticated owner edge time is missing')
    observed = str(normalized.get('x-abit-gateway-signature', ''))
    if not re.fullmatch(r'[a-f0-9]{64}', observed):
        raise RouteDenied('Authenticated owner edge signature is missing')
    current = int(time.time() if now is None else now)
    if abs(current - int(stamp)) > 30:
        raise RouteDenied('Authenticated owner edge signature expired')
    expected = hmac.new(
        edge_secret.encode(), (stamp + '\n' + _json(body)).encode('utf-8'), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(observed, expected):
        raise RouteDenied('Authenticated owner edge signature is invalid')
    if (not isinstance(admission, dict) or not isinstance(scope, dict)
            or admission.get('scope') != scope
            or scope.get('owner') is None
            or not isinstance(pinned_route, dict)
            or _json(body['route_binding']) != _json(pinned_route)):
        raise RouteDenied('Call route differs from exact original admission')
    verify_admission_route(
        pinned_route, public_key=public_key, owner=scope['owner'],
        connection_hash=body['connection_hash'], session_id=body['session_id'],
        target_id=target_id, scope_digest=_sha(_json(scope).encode('utf-8')),
        admission_digest=_sha(_json(admission).encode('utf-8')),
        max_issued_at=current + 5,
    )
    return {key: body[key] for key in V1_CALL_KEYS}
