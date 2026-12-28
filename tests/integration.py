"""Black-box relayd tests. Run from the project root, optionally with RELAYD_BIN."""

import base64
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest


HOST = '127.0.0.1'
TIMEOUT = 5
MESSAGES = '/v1/messages'
SUBS = '/v1/subscriptions'


@contextmanager
def server(**settings):
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='relay-test-') as directory:
        db = os.path.join(directory, 'relay.sqlite')
        env = dict(os.environ, PORT=str(port), BIND_ADDR=HOST, DATABASE_PATH=db,
                   LOG_LEVEL='warn', MAX_MESSAGE_BYTES='4194304', MESSAGE_TTL_DAYS='1',
                   MAX_CONNECTIONS='64', RATE_LIMIT_PER_MINUTE='600', REQUEST_TIMEOUT_SECONDS='10')
        env.update(settings)
        proc = subprocess.Popen([os.getenv('RELAYD_BIN', './relayd')], env=env)
        try:
            deadline = time.monotonic() + TIMEOUT
            while proc.poll() is None:
                try:
                    # A bare connection does not consume the IP request budget.
                    with socket.create_connection((HOST, port), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
            if proc.returncode is None:
                yield port, db
        finally:
            if proc.poll() is not None:
                raise AssertionError(f'relayd exited before SIGTERM: {proc.returncode}')
            proc.terminate()
            try:
                status = proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise AssertionError('relayd failed to stop on SIGTERM')
            if status != 0:
                raise AssertionError(f'relayd exit after SIGTERM: {status}, expected 0')


def random_b64(size):
    return base64.b64encode(os.urandom(size)).decode('ascii')


def envelope(sender, size=32):
    # Opaque test bytes; actual encryption and decryption are covered by test-crypto.
    return dict(v=1, sender=sender['device_id'], nonce=random_b64(12),
                ciphertext=random_b64(size), ts=int(time.time()), msg_id=random_b64(16))


class RelayCase(unittest.TestCase):
    def request(self, method, path, device=None, body=None, status=200, headers=None):
        headers = dict(headers or {})
        if device:
            headers['Authorization'] = 'Bearer ' + device['token']
        if body is not None:
            headers['Content-Type'] = 'application/json'
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
        with closing(http.client.HTTPConnection(HOST, self.port, timeout=TIMEOUT)) as conn:
            conn.request(method, path, body, headers)
            with conn.getresponse() as response:
                raw = response.read()
                self.assertEqual(response.status, status, f'{method} {path}: {response.status} != {status}')
                result = json.loads(raw)
                if status >= 400:
                    self.assertTrue(result['error']['code'])
                    self.assertTrue(result['error']['message'])
                return result

    def register(self, name, app=None):
        data = dict(app_id=app or self._testMethodName, name=name, public_key=random_b64(32))
        device = self.request('POST', '/v1/devices', body=data, status=201)
        self.assertEqual(device['app_id'], data['app_id'])
        self.assertEqual(device['name'], name)
        for field in ('device_id', 'group_id', 'token'):
            self.assertTrue(device[field])
        device['public_key'] = data['public_key']
        return device

    def code(self, owner):
        result = self.request('POST', '/v1/pairing-codes', owner)
        self.assertRegex(result['code'], r'^[0-9]{6}$')
        self.assertGreater(result['expires_at'], time.time())
        return result['code']

    def redeem(self, device, code, status=200):
        return self.request('POST', f'/v1/pairing-codes/{code}/redeem', device, status=status)

    def paired(self, count=2):
        owner = self.register('owner')
        devices = [owner]
        for i in range(1, count):
            device = self.register(f'peer-{i}')
            result = self.redeem(device, self.code(owner))
            self.assertEqual(result['group_id'], owner['group_id'])
            devices.append(device)
        return devices

    def send(self, sender, count=1, **body):
        result = self.request('POST', MESSAGES, sender, body)
        self.assertEqual(result['queued'], count)
        ids = result['message_ids']
        self.assertEqual(len(ids), count)
        self.assertEqual(len(set(ids)), count)
        return ids

    def direct(self, sender, target):
        return self.send(sender, to_device_id=target['device_id'], envelope=envelope(sender))[0]

    def pull(self, device, since=0, limit=100):
        result = self.request('GET', f'{MESSAGES}?since={since}&limit={limit}', device)
        messages = result['messages']
        self.assertEqual(result['next_cursor'], messages[-1]['id'] if messages else since)
        return messages

    def check_delivery(self, msg, sender, target, env, topic=None):
        self.assertEqual(msg['sender_id'], sender['device_id'])
        self.assertEqual(msg['recipient_id'], target['device_id'])
        self.assertEqual(msg['topic'], topic)
        self.assertEqual(msg['envelope'], env)
        self.assertGreater(msg['expires_at'], msg['created_at'])


class Integration(RelayCase):
    @classmethod
    def setUpClass(cls):
        instance = server()
        cls.port, cls.db = instance.__enter__()
        cls.addClassCleanup(instance.__exit__, None, None, None)

    def health(self):
        self.assertEqual(self.request('GET', '/healthz'), {'status': 'ok'})

    def test_health_ready_version(self):
        self.health()
        self.assertEqual(self.request('GET', '/readyz'), {'status': 'ok'})
        self.assertEqual(self.request('GET', '/version'), {'name': 'relayd', 'version': '1.0.0'})

    def test_registration_validation(self):
        valid = dict(app_id='demo', name='device', public_key=random_b64(32))
        for field in valid:
            with self.subTest(missing=field):
                body = valid.copy()
                del body[field]
                self.request('POST', '/v1/devices', body=body, status=400)
        for key in ('not-base64!', random_b64(31), random_b64(33)):
            with self.subTest(key=key):
                self.request('POST', '/v1/devices', body=dict(valid, public_key=key), status=400)

    def test_authentication(self):
        self.request('GET', '/v1/devices/me', status=401)
        self.request('GET', MESSAGES, {'token': '0' * 64}, status=401)
        device = self.register('owner')
        me = self.request('GET', '/v1/devices/me', device)
        self.assertEqual(me['device_id'], device['device_id'])
        self.assertEqual(me['public_key'], device['public_key'])
        self.assertNotIn('token', me)

    def test_pairing_single_use_and_peers(self):
        a, b, c = [self.register(name) for name in 'abc']
        self.assertEqual(self.request('GET', '/v1/peers', a)['peers'], [])
        code = self.code(a)
        self.assertEqual(self.redeem(b, code)['group_id'], a['group_id'])
        self.redeem(c, code, 404)
        for owner, peer in ((a, b), (b, a)):
            row, = self.request('GET', '/v1/peers', owner)['peers']
            self.assertEqual(row['group_id'], a['group_id'])
            for field in ('device_id', 'public_key', 'name', 'app_id'):
                self.assertEqual(row[field], peer[field])
            self.assertNotIn('token', row)
        self.request('POST', MESSAGES, a, dict(to_device_id=c['device_id'], envelope=envelope(a)), 404)

    def test_five_wrong_codes(self):
        a, b, c = [self.register(name) for name in 'abc']
        code = self.code(a)
        for i in range(1, 6):
            wrong = f'{(int(code) + i) % 1000000:06d}'
            self.redeem(b, wrong, 404)
            if i < 5:
                self.redeem(c, wrong, 404)
        self.redeem(b, code, 404)
        self.assertEqual(self.request('GET', '/v1/peers', b)['peers'], [])
        self.assertEqual(self.redeem(c, code)['group_id'], a['group_id'])

    def test_pairing_code_five_invalid_redemptions(self):
        a, b = self.register('owner'), self.register('other')
        code = self.code(a)
        for _ in range(5):
            self.redeem(a, code, 400)
        self.redeem(b, code, 404)

    def test_pairing_failure_reset_and_expiry(self):
        a, b, c = [self.register(name) for name in 'abc']
        code = self.code(a)
        wrong = f'{(int(code) + 1) % 1000000:06d}'
        for _ in range(4):
            self.redeem(b, wrong, 404)
        self.redeem(b, code)
        self.redeem(b, wrong, 404)
        self.redeem(b, self.code(c))
        for _ in range(5):
            self.redeem(b, code, 404)  # Already consumed.
        fresh = self.code(a)
        self.redeem(b, fresh, 404)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('UPDATE pairing_failures SET expires_at=0 WHERE device_id=?', (b['device_id'],))
        self.assertEqual(self.redeem(b, fresh)['group_id'], a['group_id'])

    def test_direct(self):
        a, b, c = self.paired(3)
        env = envelope(a)
        ids = self.send(a, to_device_id=b['device_id'], envelope=env)
        msg, = self.pull(b)
        self.assertEqual(ids, [msg['id']])
        self.check_delivery(msg, a, b, env)
        self.assertEqual(self.pull(a), [])
        self.assertEqual(self.pull(c), [])

    def check_fanout(self, a, b, c, **route):
        common = envelope(a)
        first = self.send(a, 2, **route, envelope=common)
        items = [dict(to=d['device_id'], envelope=envelope(a)) for d in (b, c)]
        second = self.send(a, 2, **route, envelopes=items)
        received = [self.pull(d) for d in (b, c)]
        for device, item, (single, individual) in zip((b, c), items, received):
            self.check_delivery(single, a, device, common, route.get('topic'))
            self.check_delivery(individual, a, device, item['envelope'], route.get('topic'))
        for ids, rows in zip((first, second), zip(*received)):
            self.assertCountEqual(ids, [row['id'] for row in rows])
        self.assertEqual(self.pull(a), [])

    def test_broadcast(self):
        self.check_fanout(*self.paired(3), broadcast=True)

    def test_subscriptions_and_topic(self):
        a, b, c, d = [self.register(name) for name in 'abcd']
        for device in (a, b, c, d):
            self.request('POST', SUBS, device, {'topic': 'news'})
            self.assertEqual(self.request('GET', SUBS, device)['topics'], ['news'])
        self.request('POST', SUBS + '/unsubscribe', d, {'topic': 'news'})
        self.assertEqual(self.request('GET', SUBS, d)['topics'], [])
        self.check_fanout(a, b, c, topic='news')
        self.assertEqual(self.pull(d), [])

    def test_app_isolation(self):
        a, b = self.register('a'), self.register('b')
        other = self.register('other', 'foreign')
        code = self.code(a)
        self.redeem(other, code, 404)
        self.redeem(b, code)
        self.assertEqual(self.request('GET', '/v1/peers', other)['peers'], [])
        peer, = self.request('GET', '/v1/peers', a)['peers']
        self.assertEqual(peer['device_id'], b['device_id'])
        for sender, target in ((a, other), (other, a)):
            body = dict(to_device_id=target['device_id'], envelope=envelope(sender))
            self.request('POST', MESSAGES, sender, body, 404)
        for device in (b, other):
            self.request('POST', SUBS, device, {'topic': 'shared'})
        items = [dict(to=d['device_id'], envelope=envelope(a)) for d in (b, other)]
        self.request('POST', MESSAGES, a, dict(topic='shared', envelopes=items), 404)
        self.assertEqual(self.pull(b), [])
        self.send(a, topic='shared', envelope=envelope(a))
        self.send(a, broadcast=True, envelope=envelope(a))
        self.assertEqual(len(self.pull(b)), 2)
        self.assertEqual(self.pull(other), [])

    def test_offline_pagination(self):
        a, b = self.paired()
        ids = [self.direct(a, b) for _ in range(5)]
        cursor = 0
        for expected in (ids[:2], ids[2:4], ids[4:]):
            page = self.pull(b, cursor, 2)
            self.assertEqual([m['id'] for m in page], expected)
            cursor = page[-1]['id']
        self.assertEqual(self.pull(b, cursor, 2), [])

    def test_ack_idempotent(self):
        a, b = self.paired()
        first, second = self.direct(a, b), self.direct(a, b)
        path = f'{MESSAGES}/{first}/ack'
        self.request('POST', path, a)
        self.assertEqual([m['id'] for m in self.pull(b)], [first, second])
        for _ in range(2):
            self.assertEqual(self.request('POST', path, b), {'ok': True})
            self.assertEqual([m['id'] for m in self.pull(b)], [second])

    def test_ttl(self):
        a, b = self.paired()
        expired, live = self.direct(a, b), self.direct(a, b)
        self.assertEqual([m['id'] for m in self.pull(b)], [expired, live])
        with closing(sqlite3.connect(self.db)) as db, db:
            result = db.execute('UPDATE messages SET expires_at=? WHERE id=?',
                                (int(time.time()) - 1, expired))
            self.assertEqual(result.rowcount, 1)
        self.assertEqual([m['id'] for m in self.pull(b)], [live])

    def test_plaintext_rejected(self):
        a, b = self.paired()
        for key in ('payload', 'plaintext', 'text'):
            for nested in (False, True):
                with self.subTest(key=key, nested=nested):
                    body = dict(to_device_id=b['device_id'], envelope=envelope(a))
                    target = body['envelope'] if nested else body
                    target[key] = 'not allowed'
                    self.request('POST', MESSAGES, a, body, 400)
        self.assertEqual(self.pull(b), [])

    def test_incomplete_envelope(self):
        a, b = self.paired()
        for key in ('v', 'nonce', 'ciphertext'):
            with self.subTest(missing=key):
                env = envelope(a)
                del env[key]
                self.request('POST', MESSAGES, a, dict(to_device_id=b['device_id'], envelope=env), 400)
        self.assertEqual(self.pull(b), [])

    def ws_headers(self):
        return {'Connection': 'Upgrade', 'Upgrade': 'websocket',
                'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': random_b64(16)}

    def test_ws_unauthorized(self):
        self.request('GET', '/v1/ws', headers=self.ws_headers(), status=401)

    def read_frame(self, stream, opcode):
        def exact(n):
            data = stream.read(n)
            self.assertEqual(len(data), n, 'truncated WebSocket frame')
            return data

        first, size = exact(2)
        self.assertEqual(first, 0x80 | opcode)
        self.assertFalse(size & 0x80, 'masked server frame')
        if size in (126, 127):
            size = int.from_bytes(exact(2 if size == 126 else 8), 'big')
        self.assertLessEqual(size, 65536)
        return exact(size)

    def test_ws_push_and_pong(self):
        a, b = self.paired()
        headers = self.ws_headers()
        key = headers['Sec-WebSocket-Key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
        headers['Authorization'] = 'Bearer ' + b['token']
        with closing(http.client.HTTPConnection(HOST, self.port, timeout=TIMEOUT)) as conn:
            conn.request('GET', '/v1/ws', headers=headers)
            # Keep the upgrade and frames on one buffered reader.
            with conn.sock.makefile('rb') as stream:
                self.assertEqual(stream.readline(1024).split()[:2], [b'HTTP/1.1', b'101'])
                reply = http.client.parse_headers(stream)
                self.assertEqual(reply['Upgrade'].lower(), 'websocket')
                self.assertEqual(reply['Connection'].lower(), 'upgrade')
                self.assertEqual(reply['Sec-WebSocket-Accept'], accept)
                env = envelope(a)
                ids = self.send(a, to_device_id=b['device_id'], envelope=env)
                frame = json.loads(self.read_frame(stream, 1))
                self.assertEqual(frame['type'], 'message')
                self.assertEqual([frame['message']['id']], ids)
                self.check_delivery(frame['message'], a, b, env)
                ping = os.urandom(8)
                mask = os.urandom(4)
                masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(ping))
                conn.sock.sendall(bytes([0x89, 0x80 | len(ping)]) + mask + masked)
                self.assertEqual(self.read_frame(stream, 10), ping)

    def bad_http(self, data, status=400, eof=False):
        try:
            with socket.create_connection((HOST, self.port), timeout=TIMEOUT) as sock:
                sock.sendall(data)
                if eof:
                    sock.shutdown(socket.SHUT_WR)
                if status is not None:
                    with http.client.HTTPResponse(sock) as reply:
                        reply.begin()
                        self.assertEqual(reply.status, status)
                        reply.read()
        finally:
            self.health()

    def test_garbage_bytes(self):
        self.bad_http(b'\xff\x00\x01\xfe\r\n\r\n')

    def test_long_header(self):
        self.bad_http(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Large: '
                      + b'x' * 17000 + b'\r\n\r\n', 413)

    def test_bad_json(self):
        try:
            self.request('POST', '/v1/devices', body=b'{"app_id":', status=400)
        finally:
            self.health()

    def test_false_content_length(self):
        self.bad_http(b'POST /v1/devices HTTP/1.1\r\nHost: localhost\r\nContent-Length: 123\r\n\r\n{}',
                      eof=True)

    def test_partial_disconnect(self):
        self.bad_http(b'POST /v1/devices HTTP/1.1\r\nHost: local', status=None)


class Limits(RelayCase):
    def test_message_too_large(self):
        with server(MAX_MESSAGE_BYTES='512') as (self.port, _):
            a, b = self.paired()
            msg_id = self.direct(a, b)
            body = dict(to_device_id=b['device_id'], envelope=envelope(a, 512))
            self.request('POST', MESSAGES, a, body, 413)
            self.assertEqual([m['id'] for m in self.pull(b)], [msg_id])

    def test_rate_limit(self):
        with server(RATE_LIMIT_PER_MINUTE='2') as (self.port, _):
            for status in (200, 200, 429):
                self.request('GET', '/healthz', status=status)


if __name__ == '__main__':
    unittest.main(verbosity=2)
