import hashlib
import hmac
import json
import re
import time
from decimal import Decimal

from registry_bridge.errors import (
    AuthenticationFailed, Conflict, InvalidMessage, NotFound, RegistryError,
)
from registry_bridge.feeds import receiver
from registry_bridge.feeds.message import (
    DIGEST, canonical, decode_json, identifier, integer, parse_message,
    strict_object, text,
)
from registry_bridge.ledger import audit

DEFAULT_REPLAY_WINDOW = 300
MAX_EVENTS_PER_REQUEST = 1000
MIN_SECRET_LENGTH = 8
MAX_SECRET_LENGTH = 256
SENT_AT = re.compile(r'[0-9]+(\.[0-9]+)?\Z')
NOTIFIER = 'notifier'


def _public_key(row):
    return {
        'key_id': row['key_id'],
        'source': row['source'],
        'state': row['state'],
        'secret_sha256': row['secret_sha256'],
        'created_at': row['created_at'],
        'revoked_at': row['revoked_at'],
    }


def add_key(store, key_id, source, secret, *, actor='operator'):
    key_id = identifier(key_id, 'key_id')
    source = identifier(source, 'source')
    secret = text(secret, 'secret', MAX_SECRET_LENGTH)
    if len(secret) < MIN_SECRET_LENGTH:
        raise InvalidMessage('Secret is too short', context={'minimum': MIN_SECRET_LENGTH})
    fingerprint = hashlib.sha256(secret.encode('utf-8')).hexdigest()
    with store.transaction():
        existing = store.one('SELECT * FROM notification_keys WHERE key_id=?', (key_id,))
        if existing:
            if existing['state'] == 'revoked':
                raise Conflict('Revoked key IDs cannot be registered again', context={'key_id': key_id})
            if existing['source'] == source and existing['secret_sha256'] == fingerprint:
                return _public_key(existing)
            raise Conflict('Key ID is already bound to different material', context={'key_id': key_id})
        active = store.scalar(
            "SELECT COUNT(*) FROM notification_keys WHERE source=? AND state='active'", (source,),
        )
        if active >= 2:
            raise Conflict('Key rotation allows at most two active keys per source', context={'source': source})
        store.execute(
            'INSERT INTO notification_keys(key_id,source,secret,secret_sha256,state,created_at) VALUES(?,?,?,?,?,?)',
            (key_id, source, secret, fingerprint, 'active', store.clock()),
        )
        audit.append(store, 'notify.key_added', actor, {
            'key_id': key_id, 'source': source, 'secret_sha256': fingerprint,
        })
        return _public_key(store.one('SELECT * FROM notification_keys WHERE key_id=?', (key_id,)))


def revoke_key(store, key_id, *, actor='operator'):
    key_id = identifier(key_id, 'key_id')
    with store.transaction():
        row = store.one('SELECT * FROM notification_keys WHERE key_id=?', (key_id,))
        if row is None:
            raise NotFound('Key is not registered', context={'key_id': key_id})
        if row['state'] == 'revoked':
            return _public_key(row)
        store.execute(
            "UPDATE notification_keys SET state='revoked',revoked_at=? WHERE key_id=?",
            (store.clock(), key_id),
        )
        audit.append(store, 'notify.key_revoked', actor, {'key_id': key_id, 'source': row['source']})
        return _public_key(store.one('SELECT * FROM notification_keys WHERE key_id=?', (key_id,)))


def list_keys(store, source=None):
    if source is not None:
        identifier(source, 'source')
        rows = store.all(
            'SELECT * FROM notification_keys WHERE source=? ORDER BY created_at,key_id', (source,),
        )
    else:
        rows = store.all('SELECT * FROM notification_keys ORDER BY source,created_at,key_id')
    return [_public_key(row) for row in rows]


def _auth_failure(store, key_id, reason, message):
    safe_key = key_id[:128] if isinstance(key_id, str) else None
    audit.append(store, 'notify.auth_failed', NOTIFIER, {'key_id': safe_key, 'reason': reason})
    raise AuthenticationFailed(message, context={'reason': reason})


def _authenticate(store, raw, key_id, sent_at, signature):
    if not all(isinstance(value, str) and value for value in (key_id, sent_at, signature)):
        _auth_failure(store, key_id, 'missing_headers', 'Authentication headers are missing or not text')
    key = store.one('SELECT * FROM notification_keys WHERE key_id=?', (key_id,))
    if key is None:
        _auth_failure(store, key_id, 'unknown_key', 'Key ID is not registered')
    if key['state'] != 'active':
        _auth_failure(store, key_id, 'key_revoked', 'Key has been revoked')
    if not DIGEST.fullmatch(signature):
        _auth_failure(store, key_id, 'bad_signature', 'Signature does not verify')
    expected = hmac.new(
        key['secret'].encode('utf-8'), sent_at.encode('utf-8') + b'.' + raw, hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        _auth_failure(store, key_id, 'bad_signature', 'Signature does not verify')
    return key


def _parse_sent_at(store, key_id, sent_at):
    if not SENT_AT.fullmatch(sent_at):
        _auth_failure(store, key_id, 'bad_sent_at', 'Send time is not decimal Unix seconds')
    return Decimal(sent_at)


def _hints(value):
    if not isinstance(value, dict):
        return None, None
    event_id = value.get('event_id')
    issuer = value.get('issuer')
    event_id = event_id[:128] if isinstance(event_id, str) else None
    issuer = issuer[:128] if isinstance(issuer, str) else None
    return event_id, issuer


def _store_item(store, request_pk, index, status, event_id, issuer, *, error=None, conflict_id=None):
    store.execute(
        'INSERT INTO notification_items(request_pk,item_index,event_id,issuer,status,error,conflict_id) '
        'VALUES(?,?,?,?,?,?,?)',
        (request_pk, index, event_id, issuer, status,
         canonical(error) if error is not None else None, conflict_id),
    )


def _accept_event(store, request_pk, index, value, drain_limit):
    try:
        message = parse_message(value)
    except RegistryError as exc:
        event_id, issuer = _hints(value)
        _store_item(store, request_pk, index, 'rejected', event_id, issuer, error=exc.as_dict())
        return 'rejected'
    try:
        result = receiver.receive(store, message, drain=True, limit=drain_limit)
    except RegistryError as exc:
        _store_item(store, request_pk, index, 'rejected', message.event_id, message.issuer, error=exc.as_dict())
        return 'rejected'
    status = result['status']
    _store_item(
        store, request_pk, index, status, message.event_id, message.issuer,
        conflict_id=result.get('conflict_id'),
    )
    return status


def accept(store, raw, *, key_id, sent_at, signature,
           window=DEFAULT_REPLAY_WINDOW, now=None, drain_limit=1000):
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if not isinstance(raw, (bytes, bytearray)):
        raise InvalidMessage('Notification body must be bytes')
    raw = bytes(raw)
    integer(window, 'window', 0, 604800)
    integer(drain_limit, 'drain_limit', 1, 100000)
    if now is None:
        now = time.time()
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise InvalidMessage('now must be a Unix timestamp')
    key = _authenticate(store, raw, key_id, sent_at, signature)
    sent = _parse_sent_at(store, key_id, sent_at)
    if abs(Decimal(str(now)) - sent) > window:
        _auth_failure(store, key_id, 'stale_timestamp', 'Send time is outside the replay window')
    value = decode_json(raw)
    strict_object(value, {'request_id', 'events'}, {'request_id', 'events'}, 'notification')
    request_id = identifier(value['request_id'], 'request_id')
    events = value['events']
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS_PER_REQUEST:
        raise InvalidMessage('Notification requires one to one thousand events')
    source = key['source']
    content_sha256 = hashlib.sha256(raw).hexdigest()
    reused = False
    conflict = None
    with store.transaction():
        existing = store.one(
            'SELECT * FROM notification_requests WHERE source=? AND request_id=?', (source, request_id),
        )
        if existing is not None:
            if existing['content_sha256'] == content_sha256:
                reused = True
            else:
                store.execute(
                    'INSERT OR IGNORE INTO notification_request_conflicts'
                    '(source,request_id,incoming_sha256,existing_sha256,received_at) VALUES(?,?,?,?,?)',
                    (source, request_id, content_sha256, existing['content_sha256'], store.clock()),
                )
                audit.append(store, 'notify.conflict', NOTIFIER, {
                    'source': source, 'request_id': request_id,
                    'existing_sha256': existing['content_sha256'], 'incoming_sha256': content_sha256,
                })
                conflict = {
                    'source': source, 'request_id': request_id,
                    'existing_sha256': existing['content_sha256'], 'incoming_sha256': content_sha256,
                }
        else:
            cursor = store.execute(
                'INSERT INTO notification_requests(source,request_id,content_sha256,sent_at,key_id,received_at) '
                'VALUES(?,?,?,?,?,?)',
                (source, request_id, content_sha256, sent_at, key_id, store.clock()),
            )
            request_pk = cursor.lastrowid
            counts = {'accepted': 0, 'duplicate': 0, 'conflict': 0, 'rejected': 0}
            for index, event_value in enumerate(events):
                counts[_accept_event(store, request_pk, index, event_value, drain_limit)] += 1
            audit.append(store, 'notify.received', NOTIFIER, {
                'source': source, 'request_id': request_id,
                'content_sha256': content_sha256, 'counts': counts,
            })
    if conflict is not None:
        raise Conflict('Request ID was already used with different content', context=conflict)
    return receipt(store, source, request_id, reused=reused)


def receipt(store, source, request_id, *, reused=False):
    source = identifier(source, 'source')
    request_id = identifier(request_id, 'request_id')
    request = store.one(
        'SELECT * FROM notification_requests WHERE source=? AND request_id=?', (source, request_id),
    )
    if request is None:
        raise NotFound('Notification receipt does not exist', context={
            'source': source, 'request_id': request_id,
        })
    rows = store.all(
        'SELECT * FROM notification_items WHERE request_pk=? ORDER BY item_index', (request['request_pk'],),
    )
    summary = {
        'total': len(rows), 'accepted': 0, 'duplicate': 0, 'conflict': 0,
        'rejected': 0, 'applied': 0, 'pending': 0,
    }
    items = []
    for row in rows:
        item = {
            'index': row['item_index'],
            'event_id': row['event_id'],
            'issuer': row['issuer'],
            'status': row['status'],
            'disposition': None,
            'rejection': None,
            'conflict_id': row['conflict_id'],
            'error': json.loads(row['error']) if row['error'] else None,
        }
        summary[row['status']] += 1
        if row['status'] in ('accepted', 'duplicate'):
            event = store.one('SELECT disposition,rejection FROM events WHERE event_id=?', (row['event_id'],))
            if event is not None:
                item['disposition'] = event['disposition']
                item['rejection'] = json.loads(event['rejection']) if event['rejection'] else None
        elif row['status'] == 'rejected':
            item['disposition'] = 'rejected'
        if item['disposition'] in ('applied', 'pending'):
            summary[item['disposition']] += 1
        items.append(item)
    return {
        'source': source,
        'request_id': request_id,
        'content_sha256': request['content_sha256'],
        'key_id': request['key_id'],
        'sent_at': request['sent_at'],
        'received_at': request['received_at'],
        'reused': reused,
        'items': items,
        'summary': summary,
    }


def list_conflicts(store, source=None, limit=100):
    integer(limit, 'limit', 1, 10000)
    if source is not None:
        identifier(source, 'source')
        return store.all(
            'SELECT * FROM notification_request_conflicts WHERE source=? '
            'ORDER BY received_at,request_id LIMIT ?',
            (source, limit),
        )
    return store.all(
        'SELECT * FROM notification_request_conflicts ORDER BY received_at,source,request_id LIMIT ?',
        (limit,),
    )
