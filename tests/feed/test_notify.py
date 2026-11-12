import hashlib
import hmac
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from registry_bridge.errors import (
    AuthenticationFailed, Conflict, InvalidMessage, NotFound,
)
from registry_bridge.feeds import notify, receiver
from registry_bridge.feeds.message import canonical
from registry_bridge.ledger import audit, issuers, projection
from registry_bridge.ledger.storage import Store
from registry_bridge.server import NotificationServer
from registry_bridge.service import RegistryService
from tests.support import LedgerCase, registration, transition

SECRET_A = 'primary-secret-1'
SECRET_B = 'primary-secret-2'
SECRET_C = 'primary-secret-3'


def body(request_id, events):
    return canonical({'request_id': request_id, 'events': events}).encode('utf-8')


def sign(raw, secret, sent_at, key_id='key-a'):
    return {
        'key_id': key_id,
        'sent_at': str(sent_at),
        'signature': hmac.new(
            secret.encode(), str(sent_at).encode() + b'.' + raw, hashlib.sha256,
        ).hexdigest(),
    }


class NotifyCase(LedgerCase):
    def setUp(self):
        super().setUp()
        notify.add_key(self.store, 'key-a', 'exchange', SECRET_A)
        self.now = int(self.clock.now.timestamp())

    def accept(self, raw, secret=SECRET_A, key_id='key-a', sent_at=None, window=300):
        sent_at = self.now if sent_at is None else sent_at
        return notify.accept(
            self.store, raw, now=self.now, window=window, **sign(raw, secret, sent_at, key_id),
        )


class IntakeTests(NotifyCase):
    def test_accept_applies_and_receipt_is_queryable(self):
        raw = body('req-1', [registration(), transition(2, 2, 'suspend')])
        result = self.accept(raw)
        self.assertFalse(result['reused'])
        self.assertEqual(result['source'], 'exchange')
        self.assertEqual([item['status'] for item in result['items']], ['accepted', 'accepted'])
        self.assertEqual([item['disposition'] for item in result['items']], ['applied', 'applied'])
        self.assertEqual(result['summary']['applied'], 2)
        queried = notify.receipt(self.store, 'exchange', 'req-1')
        self.assertEqual(queried['content_sha256'], result['content_sha256'])
        self.assertEqual(queried['items'], result['items'])
        self.assertEqual(projection.current(self.store, 'north', 'asset1')['state'], 'suspended')
        with self.assertRaises(NotFound):
            notify.receipt(self.store, 'exchange', 'req-ghost')

    def test_pending_predecessor_becomes_applied_in_same_receipt(self):
        first = self.accept(body('req-gap', [transition(2, 2, 'suspend')]))
        self.assertEqual(first['items'][0]['status'], 'accepted')
        self.assertEqual(first['items'][0]['disposition'], 'pending')
        self.assertEqual(issuers.progress(self.store, 'north')['last_sequence'], 0)
        self.accept(body('req-fill', [registration()]))
        refreshed = notify.receipt(self.store, 'exchange', 'req-gap')
        self.assertEqual(refreshed['items'][0]['disposition'], 'applied')
        self.assertEqual(refreshed['summary']['applied'], 1)

    def test_mixed_issuers_and_bad_line_are_isolated(self):
        raw = body('req-mixed', [
            transition(2, 2, 'suspend'),
            registration(1, issuer='south', holder='holder2'),
            {'invalid': '保留坏行'},
        ])
        result = self.accept(raw)
        items = result['items']
        self.assertEqual(items[0]['status'], 'accepted')
        self.assertEqual(items[0]['disposition'], 'pending')
        self.assertEqual(items[1]['disposition'], 'applied')
        self.assertEqual(items[2]['status'], 'rejected')
        self.assertEqual(items[2]['disposition'], 'rejected')
        self.assertEqual(items[2]['error']['code'], 'invalid_message')
        self.assertEqual(projection.current(self.store, 'south', 'asset1')['state'], 'active')
        self.assertEqual(projection.current(self.store, 'north', 'asset1'), None)
        self.accept(body('req-fill', [registration()]))
        refreshed = notify.receipt(self.store, 'exchange', 'req-mixed')
        self.assertEqual(refreshed['items'][0]['disposition'], 'applied')
        self.assertEqual(refreshed['items'][1]['disposition'], 'applied')
        self.assertEqual(refreshed['items'][2]['disposition'], 'rejected')

    def test_domain_rejection_reason_is_queryable(self):
        self.accept(body('req-1', [registration()]))
        result = self.accept(body('req-2', [transition(2, 4, 'amend')]))
        item = result['items'][0]
        self.assertEqual(item['status'], 'accepted')
        self.assertEqual(item['disposition'], 'rejected')
        self.assertEqual(item['rejection']['code'], 'stale_revision')
        queried = notify.receipt(self.store, 'exchange', 'req-2')
        self.assertEqual(queried['items'][0]['rejection']['code'], 'stale_revision')

    def test_event_identity_conflict_is_recorded_per_item(self):
        self.accept(body('req-1', [registration()]))
        altered = registration()
        altered['payload']['title'] = 'Conflicting title'
        result = self.accept(body('req-2', [altered]))
        item = result['items'][0]
        self.assertEqual(item['status'], 'conflict')
        self.assertIsNotNone(item['conflict_id'])
        self.assertIsNone(item['disposition'])
        self.assertNotEqual(
            projection.current(self.store, 'north', 'asset1')['title'], 'Conflicting title',
        )

    def test_redelivery_after_lost_response_reuses_receipt(self):
        raw = body('req-1', [registration()])
        first = self.accept(raw)
        events_before = self.store.scalar('SELECT COUNT(*) FROM events')
        audit_before = audit.verify(self.store)['entries']
        second = self.accept(raw, sent_at=self.now + 5)
        self.assertTrue(second['reused'])
        self.assertEqual(second['content_sha256'], first['content_sha256'])
        self.assertEqual(second['items'], first['items'])
        self.assertEqual(second['received_at'], first['received_at'])
        self.assertEqual(second['sent_at'], first['sent_at'])
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM events'), events_before)
        self.assertEqual(audit.verify(self.store)['entries'], audit_before)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 1)

    def test_same_request_id_different_content_is_retained_conflict(self):
        first = self.accept(body('req-1', [registration()]))
        other = body('req-1', [registration(2, event='north:event9')])
        with self.assertRaises(Conflict) as failure:
            self.accept(other)
        context = failure.exception.context
        self.assertEqual(context['existing_sha256'], first['content_sha256'])
        self.assertNotEqual(context['incoming_sha256'], context['existing_sha256'])
        receipt = notify.receipt(self.store, 'exchange', 'req-1')
        self.assertEqual(len(receipt['items']), 1)
        self.assertIsNone(receiver.event(self.store, 'north:event9'))
        conflicts = notify.list_conflicts(self.store)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]['request_id'], 'req-1')
        with self.assertRaises(Conflict):
            self.accept(other)
        self.assertEqual(len(notify.list_conflicts(self.store)), 1)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 1)

    def test_request_id_is_scoped_per_source(self):
        notify.add_key(self.store, 'key-b', 'partner', SECRET_B)
        raw = body('req-1', [registration(1, issuer='south', holder='holder2')])
        self.accept(raw)
        other = self.accept(raw, secret=SECRET_B, key_id='key-b')
        self.assertFalse(other['reused'])
        self.assertEqual(other['source'], 'partner')
        self.assertEqual(other['items'][0]['status'], 'duplicate')
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 2)


class SignatureTests(NotifyCase):
    def test_signature_covers_send_time_and_raw_bytes(self):
        raw = body('req-1', [registration()])
        headers = sign(raw, SECRET_A, self.now)
        with self.assertRaises(AuthenticationFailed):
            notify.accept(self.store, raw + b' ', now=self.now, **headers)
        with self.assertRaises(AuthenticationFailed):
            notify.accept(
                self.store, raw, key_id='key-a', sent_at=str(self.now + 1),
                signature=headers['signature'], now=self.now,
            )
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM events'), 0)

    def test_unknown_key_wrong_secret_and_malformed_headers(self):
        raw = body('req-1', [registration()])
        with self.assertRaises(AuthenticationFailed) as unknown:
            self.accept(raw, key_id='ghost')
        self.assertEqual(unknown.exception.context['reason'], 'unknown_key')
        with self.assertRaises(AuthenticationFailed) as wrong:
            self.accept(raw, secret='attacker-secret')
        self.assertEqual(wrong.exception.context['reason'], 'bad_signature')
        forged = sign(raw, SECRET_A, self.now)
        forged['signature'] = forged['signature'].upper()
        with self.assertRaises(AuthenticationFailed):
            notify.accept(self.store, raw, now=self.now, **forged)
        with self.assertRaises(AuthenticationFailed) as missing:
            notify.accept(self.store, raw, key_id='key-a', sent_at='', signature='x' * 64)
        self.assertEqual(missing.exception.context['reason'], 'missing_headers')
        garbage = sign(raw, SECRET_A, 'not-a-time')
        with self.assertRaises(AuthenticationFailed) as bad_time:
            notify.accept(self.store, raw, now=self.now, **garbage)
        self.assertEqual(bad_time.exception.context['reason'], 'bad_sent_at')

    def test_replay_window_constrains_send_time_only(self):
        raw = body('req-1', [registration()])
        with self.assertRaises(AuthenticationFailed) as stale:
            self.accept(raw, sent_at=self.now - 301)
        self.assertEqual(stale.exception.context['reason'], 'stale_timestamp')
        with self.assertRaises(AuthenticationFailed):
            self.accept(raw, sent_at=self.now + 301)
        result = self.accept(raw, sent_at=self.now - 299)
        self.assertEqual(result['items'][0]['disposition'], 'applied')
        raw2 = body('req-2', [transition(2, 2, 'suspend')])
        with self.assertRaises(AuthenticationFailed):
            self.accept(raw2, sent_at=self.now - 10, window=5)
        self.assertEqual(self.accept(raw2, sent_at=self.now - 10, window=60)['summary']['applied'], 1)

    def test_rotation_allows_two_keys_and_revocation_is_immediate(self):
        notify.add_key(self.store, 'key-b', 'exchange', SECRET_B)
        with self.assertRaises(Conflict):
            notify.add_key(self.store, 'key-c', 'exchange', SECRET_C)
        raw = body('req-1', [registration()])
        self.accept(raw, secret=SECRET_B, key_id='key-b')
        revoked = notify.revoke_key(self.store, 'key-a')
        self.assertEqual(revoked['state'], 'revoked')
        self.assertIsNotNone(revoked['revoked_at'])
        with self.assertRaises(AuthenticationFailed) as failure:
            self.accept(body('req-2', [transition(2, 2, 'suspend')]))
        self.assertEqual(failure.exception.context['reason'], 'key_revoked')
        self.assertEqual(notify.revoke_key(self.store, 'key-a')['state'], 'revoked')
        with self.assertRaises(Conflict):
            notify.add_key(self.store, 'key-a', 'exchange', SECRET_A)
        notify.add_key(self.store, 'key-c', 'exchange', SECRET_C)
        self.assertEqual(
            [row['key_id'] for row in notify.list_keys(self.store, 'exchange')],
            ['key-a', 'key-b', 'key-c'],
        )
        self.assertEqual(
            [row['state'] for row in notify.list_keys(self.store, 'exchange')],
            ['revoked', 'active', 'active'],
        )

    def test_redelivery_after_revocation_needs_rotated_key(self):
        raw = body('req-1', [registration()])
        first = self.accept(raw)
        notify.add_key(self.store, 'key-b', 'exchange', SECRET_B)
        notify.revoke_key(self.store, 'key-a')
        with self.assertRaises(AuthenticationFailed):
            self.accept(raw)
        rotated = self.accept(raw, secret=SECRET_B, key_id='key-b')
        self.assertTrue(rotated['reused'])
        self.assertEqual(rotated['content_sha256'], first['content_sha256'])
        self.assertEqual(rotated['items'], first['items'])

    def test_failed_auth_leaves_no_business_trace_and_logs_no_secret(self):
        raw = body('req-1', [registration()])
        with self.assertRaises(AuthenticationFailed):
            notify.accept(self.store, raw, now=self.now, **sign(raw, 'attacker-secret', self.now))
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM events'), 0)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 0)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_items'), 0)
        entries = audit.page(self.store, limit=1000)
        failures = [entry for entry in entries if entry['action'] == 'notify.auth_failed']
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]['details']['reason'], 'bad_signature')
        self.assertNotIn(SECRET_A, canonical(entries))
        self.assertNotIn('attacker-secret', canonical(entries))
        self.assertNotIn(SECRET_A, canonical(notify.list_keys(self.store)))
        self.assertTrue(audit.verify(self.store)['ok'])


class RestartTests(NotifyCase):
    def test_receipt_survives_restart_and_matches_persisted_events(self):
        first = self.accept(body('req-gap', [transition(2, 2, 'suspend')]))
        self.assertEqual(first['items'][0]['disposition'], 'pending')
        self.store.close()
        self.store = Store(self.path, clock=self.clock)
        restored = notify.receipt(self.store, 'exchange', 'req-gap')
        self.assertEqual(restored['items'][0]['disposition'], 'pending')
        self.assertEqual(restored['received_at'], first['received_at'])
        self.assertEqual(restored['content_sha256'], first['content_sha256'])
        self.accept(body('req-fill', [registration()]))
        self.store.close()
        self.store = Store(self.path, clock=self.clock)
        final = notify.receipt(self.store, 'exchange', 'req-gap')
        persisted = self.store.one("SELECT disposition FROM events WHERE event_id='north:event2'")
        self.assertEqual(final['items'][0]['disposition'], 'applied')
        self.assertEqual(final['items'][0]['disposition'], persisted['disposition'])
        keys = notify.list_keys(self.store)
        self.assertEqual([row['key_id'] for row in keys], ['key-a'])


class ServiceWiringTests(NotifyCase):
    def test_notification_operations_are_exposed(self):
        service = RegistryService(self.store)
        key = service.call('notification.key_add', {
            'key_id': 'key-b', 'source': 'partner', 'secret': SECRET_B,
        })
        self.assertNotIn('secret', key)
        self.assertEqual(key['state'], 'active')
        raw = body('req-9', [registration(1, issuer='south', holder='holder2')])
        headers = sign(raw, SECRET_B, int(time.time()), 'key-b')
        result = service.call('notification.accept', {'body': raw.decode(), **headers})
        self.assertEqual(result['items'][0]['disposition'], 'applied')
        receipt = service.call('notification.receipt', {'source': 'partner', 'request_id': 'req-9'})
        self.assertEqual(receipt['summary']['applied'], 1)
        listing = service.call('notification.keys', {'source': 'partner'})
        self.assertEqual([row['key_id'] for row in listing], ['key-b'])
        service.call('notification.key_revoke', {'key_id': 'key-b'})
        with self.assertRaises(AuthenticationFailed):
            service.call('notification.accept', {'body': raw.decode(), **headers})
        self.assertEqual(service.call('notification.conflicts'), [])


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'ledger.db'
        self.store = Store(self.path, check_same_thread=False)
        issuers.add(self.store, 'north', 'Synthetic North')
        issuers.add(self.store, 'south', 'Synthetic South')
        notify.add_key(self.store, 'demo', 'exchange', 'local-synthetic-secret')
        self.server = NotificationServer(('127.0.0.1', 0), self.store, window=300)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.store.close()
        self.temp.cleanup()

    def request(self, method, path, raw=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            connection.request(method, path, body=raw, headers=headers or {})
            response = connection.getresponse()
            data = response.read()
            return response.status, json.loads(data.decode('utf-8'))
        finally:
            connection.close()

    def post(self, raw, secret='local-synthetic-secret', key_id='demo', sent_at=None):
        sent_at = int(time.time()) if sent_at is None else sent_at
        headers = sign(raw, secret, sent_at, key_id)
        return self.request('POST', '/notifications', raw, {
            'Content-Type': 'application/json',
            'X-Key-Id': headers['key_id'],
            'X-Sent-At': headers['sent_at'],
            'X-Signature': headers['signature'],
        })

    def test_post_then_query_receipt(self):
        raw = body('req-http', [registration(), {'invalid': '坏行'}])
        status, reply = self.post(raw)
        self.assertEqual(status, 200)
        result = reply['result']
        self.assertEqual([item['status'] for item in result['items']], ['accepted', 'rejected'])
        status, queried = self.request('GET', '/receipts/exchange/req-http')
        self.assertEqual(status, 200)
        self.assertEqual(queried['result']['content_sha256'], result['content_sha256'])
        self.assertEqual(queried['result']['items'], result['items'])
        status, _ = self.request('GET', '/receipts/exchange/req-ghost')
        self.assertEqual(status, 404)
        status, _ = self.request('GET', '/healthz')
        self.assertEqual(status, 200)
        status, _ = self.request('GET', '/unknown')
        self.assertEqual(status, 404)

    def test_auth_conflict_and_format_status_codes(self):
        raw = body('req-1', [registration()])
        status, reply = self.post(raw, secret='wrong-secret-value')
        self.assertEqual(status, 401)
        self.assertEqual(reply['error']['code'], 'authentication_failed')
        status, _ = self.request('POST', '/notifications', raw, {'Content-Type': 'application/json'})
        self.assertEqual(status, 401)
        status, _ = self.post(raw)
        self.assertEqual(status, 200)
        status, reply = self.post(body('req-1', [registration(2, event='north:event9')]))
        self.assertEqual(status, 409)
        self.assertEqual(reply['error']['code'], 'conflict')
        status, queried = self.request('GET', '/receipts/exchange/req-1')
        self.assertEqual(len(queried['result']['items']), 1)
        malformed = b'{not json'
        headers = sign(malformed, 'local-synthetic-secret', int(time.time()))
        status, _ = self.request('POST', '/notifications', malformed, {
            'X-Key-Id': 'demo', 'X-Sent-At': headers['sent_at'], 'X-Signature': headers['signature'],
        })
        self.assertEqual(status, 400)
        stale = body('req-2', [registration(2, event='north:event8')])
        status, _ = self.post(stale, sent_at=int(time.time()) - 3600)
        self.assertEqual(status, 401)
        self.assertIsNone(receiver.event(self.store, 'north:event8'))

    def test_concurrent_same_request_yields_single_receipt(self):
        raw = body('req-concurrent', [registration(), transition(2, 2, 'suspend')])
        outcomes = []
        threads = [
            threading.Thread(target=lambda: outcomes.append(self.post(raw)))
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual([status for status, _ in outcomes], [200] * 8)
        reused = [reply['result']['reused'] for _, reply in outcomes]
        self.assertEqual(reused.count(False), 1)
        self.assertEqual(reused.count(True), 7)
        self.assertEqual(len({reply['result']['content_sha256'] for _, reply in outcomes}), 1)
        self.assertEqual(len({canonical(reply['result']['items']) for _, reply in outcomes}), 1)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 1)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM events'), 2)
        self.assertEqual(
            self.store.scalar("SELECT COUNT(*) FROM events WHERE disposition='applied'"), 2,
        )

    def test_concurrent_conflicting_requests_keep_first(self):
        bodies = [body('req-race', [registration(1, event=f'north:race{index}')]) for index in range(6)]
        outcomes = []
        threads = [
            threading.Thread(target=lambda raw=raw: outcomes.append(self.post(raw)))
            for raw in bodies
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        codes = sorted(status for status, _ in outcomes)
        self.assertEqual(codes, [200, 409, 409, 409, 409, 409])
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 1)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_request_conflicts'), 5)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM events'), 1)

    def test_lost_response_redelivery_finds_same_receipt(self):
        raw = body('req-lost', [registration()])
        headers = sign(raw, 'local-synthetic-secret', int(time.time()))
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        connection.request('POST', '/notifications', raw, {
            'Content-Type': 'application/json',
            'X-Key-Id': 'demo',
            'X-Sent-At': headers['sent_at'],
            'X-Signature': headers['signature'],
        })
        connection.close()
        for _ in range(200):
            if self.store.scalar('SELECT COUNT(*) FROM notification_requests'):
                break
            time.sleep(0.01)
        status, reply = self.post(raw)
        self.assertEqual(status, 200)
        self.assertTrue(reply['result']['reused'])
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM notification_requests'), 1)
        self.assertEqual(self.store.scalar('SELECT COUNT(*) FROM events'), 1)
        status, queried = self.request('GET', '/receipts/exchange/req-lost')
        self.assertEqual(queried['result']['items'][0]['disposition'], 'applied')

    def test_receipt_consistent_after_server_restart(self):
        raw = body('req-restart', [transition(2, 2, 'suspend')])
        status, reply = self.post(raw)
        self.assertEqual(status, 200)
        self.assertEqual(reply['result']['items'][0]['disposition'], 'pending')
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.store.close()
        self.store = Store(self.path, check_same_thread=False)
        self.server = NotificationServer(('127.0.0.1', 0), self.store, window=300)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        status, queried = self.request('GET', '/receipts/exchange/req-restart')
        self.assertEqual(status, 200)
        self.assertEqual(queried['result']['items'][0]['disposition'], 'pending')
        status, _ = self.post(body('req-fill', [registration()]))
        self.assertEqual(status, 200)
        status, final = self.request('GET', '/receipts/exchange/req-restart')
        self.assertEqual(final['result']['items'][0]['disposition'], 'applied')
