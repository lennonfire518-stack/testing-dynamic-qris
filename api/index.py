import hashlib, hmac, json, os, uuid
import urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, quote, urlparse


def call(method, path, body=None, extra=None):
    base = os.environ.get('KARUHUN_BASE_URL', 'https://kqris.web.id').rstrip('/')
    headers = {
        'x-api-key': os.environ['KARUHUN_API_KEY'],
        'Content-Type': 'application/json',
        'User-Agent': 'karuhun-qris-test/1.0',
        **(extra or {}),
    }
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=9) as r:
            status, text = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read()
    except Exception as e:
        return 502, {'success': False, 'message': str(e)}
    try:
        return status, json.loads(text)
    except ValueError:
        return 502, {'success': False, 'message': text[:300].decode(errors='replace')}


class handler(BaseHTTPRequestHandler):
    def reply(self, status, data):
        out = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def action(self):
        return parse_qs(urlparse(self.path).query).get('action', [''])[0]

    def authorized(self):
        password = os.environ.get('TEST_PASSWORD')
        if not password or not os.environ.get('KARUHUN_API_KEY'):
            self.reply(500, {'success': False, 'message': 'Env KARUHUN_API_KEY / TEST_PASSWORD belum diisi di Vercel'})
            return False
        # Browser mengirim password dalam bentuk encodeURIComponent
        expected = quote(password, safe="!'()*-._~")
        given = self.headers.get('x-test-password', '')
        if not hmac.compare_digest(given.encode(), expected.encode()):
            self.reply(401, {'success': False, 'message': 'Password salah'})
            return False
        return True

    def do_GET(self):
        if self.action() != 'account':
            return self.reply(404, {'success': False})
        if self.authorized():
            self.reply(*call('GET', '/v1/account'))

    def do_POST(self):
        length = int(self.headers.get('content-length') or 0)
        if length > 100000:
            return self.reply(413, {'success': False})
        raw = self.rfile.read(length)
        action = self.action()

        if action == 'webhook':
            secret = os.environ.get('KARUHUN_WEBHOOK_SECRET', '')
            expected = 'sha256=' + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
            given = self.headers.get('x-karuhun-signature', '')
            if not secret or not hmac.compare_digest(given.encode(), expected.encode()):
                return self.reply(401, {'success': False})
            print('Webhook OK:', raw.decode(errors='replace'), flush=True)
            return self.reply(200, {'success': True})

        if not self.authorized():
            return
        try:
            data = json.loads(raw)
            if action == 'check':
                return self.reply(*call('POST', '/v1/payment/check', {'token': str(data.get('token', ''))}))
            if action == 'create':
                amount = data.get('amount')
                if type(amount) is not int or amount < 1:
                    return self.reply(400, {'success': False, 'message': 'Nominal harus angka bulat lebih dari 0'})
                body = {'amount': amount, 'description': str(data.get('description') or 'Test pembayaran')[:500]}
                if data.get('provider'):
                    body['provider'] = str(data['provider'])
                return self.reply(*call('POST', '/v1/transaction', body, {'Idempotency-Key': str(uuid.uuid4())}))
        except (ValueError, AttributeError):
            return self.reply(400, {'success': False, 'message': 'JSON tidak valid'})
        self.reply(404, {'success': False})
