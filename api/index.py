from flask import Flask, request, jsonify
from pymongo import MongoClient
from bson import ObjectId
import os, time, json, urllib.request, re

app = Flask(__name__)

MONGO_URI = os.environ.get(
    'MONGO_URI',
    'mongodb+srv://npmcyber_db_user:Cqpdovk1Jrdnir9H@cluster0.fdkbu5l.mongodb.net/?retryWrites=true&w=majority'
)
DB_NAME = os.environ.get('DB_NAME', 'onetime_chat')
ADMIN_PIN = os.environ.get('ADMIN_PIN', '5201314')
EDIT_WINDOW = 60 * 60  # 60 minutes

client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
db = client[DB_NAME]
users = db['users']
messages = db['messages']

users.create_index('name')
messages.create_index([('user_id', 1), ('created_at', 1)])
messages.create_index([('user_id', 1), ('edited_at', 1)])


# ==========================================
#   HELPERS
# ==========================================
def admin_ok():
    if request.cookies.get('admin_pin', '').strip() == ADMIN_PIN:
        return True
    return request.headers.get('X-Admin-Pin', '').strip() == ADMIN_PIN


def msg_dict(m):
    return {
        'id': str(m['_id']),
        'user_id': m['user_id'],
        'sender': m['sender'],
        'text': m['text'],
        'is_onetime': m.get('is_onetime', 0),
        'created_at': m['created_at'],
        'expires_at': m.get('expires_at'),
        'reply_to': m.get('reply_to'),
        'edited': m.get('edited', False),
        'edited_at': m.get('edited_at')
    }


def build_reply_to(reply_id):
    if not reply_id:
        return None
    try:
        parent = messages.find_one({'_id': ObjectId(reply_id)})
        if parent:
            return {
                'id': str(parent['_id']),
                'text': parent['text'][:120],
                'sender': parent['sender']
            }
    except Exception:
        pass
    return None


def get_client_ip():
    xff = request.headers.get('x-forwarded-for', '')
    if xff:
        return xff.split(',')[0].strip()
    return request.headers.get('x-real-ip') or request.remote_addr or ''


def parse_ua(ua):
    ua_l = (ua or '').lower()
    browser = 'Unknown'
    if 'edg' in ua_l: browser = 'Edge'
    elif 'chrome' in ua_l: browser = 'Chrome'
    elif 'firefox' in ua_l: browser = 'Firefox'
    elif 'safari' in ua_l: browser = 'Safari'
    elif 'opera' in ua_l or 'opr' in ua_l: browser = 'Opera'

    os_name = 'Unknown'
    if 'windows' in ua_l: os_name = 'Windows'
    elif 'mac os' in ua_l or 'macintosh' in ua_l: os_name = 'macOS'
    elif 'iphone' in ua_l or 'ipad' in ua_l: os_name = 'iOS'
    elif 'android' in ua_l: os_name = 'Android'
    elif 'linux' in ua_l: os_name = 'Linux'

    return {'browser': browser, 'os': os_name}


def geo_lookup(ip):
    if not ip or ip.startswith(('127.', '192.168.', '10.', '172.', '::1', 'localhost')):
        return {'country': 'Local', 'city': 'Local Network', 'region': '', 'isp': ''}
    try:
        req = urllib.request.Request(
            f'https://ipapi.co/{ip}/json/',
            headers={'User-Agent': 'onetime-chat/1.0'}
        )
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.loads(r.read().decode())
            if 'error' not in data:
                return {
                    'country': data.get('country_name', ''),
                    'region': data.get('region', ''),
                    'city': data.get('city', ''),
                    'isp': data.get('org', '')
                }
    except Exception:
        pass
    return {}


def touch_user(uid):
    try:
        u = users.find_one({'_id': ObjectId(uid)}, {'last_seen': 1})
        if not u:
            return
        if time.time() - u.get('last_seen', 0) > 30:
            users.update_one({'_id': ObjectId(uid)}, {'$set': {'last_seen': time.time()}})
    except Exception:
        pass


def long_poll_query(uid, since_ts, wait):
    """Wait up to `wait` seconds for new messages or edits after `since_ts`."""
    deadline = time.time() + wait
    while time.time() < deadline:
        now_ts = time.time()
        rows = list(messages.find({
            'user_id': uid,
            '$or': [
                {'created_at': {'$gt': since_ts}},
                {'edited_at': {'$gte': since_ts}}
            ],
            '$and': [
                {'$or': [{'expires_at': None}, {'expires_at': {'$gt': now_ts}}]}
            ]
        }).sort('created_at', 1).limit(50))
        if rows:
            return rows
        time.sleep(0.25)
    return []


# ==========================================
#   HEALTH
# ==========================================
@app.route('/api/health')
def health():
    try:
        client.admin.command('ping')
        return jsonify({'ok': True, 'db': 'connected', 'name': DB_NAME})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


# ==========================================
#   ADMIN PIN
# ==========================================
@app.route('/api/verify-pin', methods=['POST'])
def verify_pin():
    data = request.get_json(silent=True) or {}
    pin = (data.get('pin') or '').strip()
    if pin != ADMIN_PIN:
        return jsonify({'ok': False, 'error': 'wrong pin'}), 401
    resp = jsonify({'ok': True})
    is_https = request.is_secure
    resp.set_cookie('admin_pin', pin, max_age=60*60*24*30, httponly=True,
                    samesite='None' if is_https else 'Lax', secure=is_https)
    return resp


@app.route('/api/admin/logout', methods=['POST'])
def admin_logout():
    resp = jsonify({'ok': True})
    resp.delete_cookie('admin_pin')
    return resp


# ==========================================
#   USER API
# ==========================================
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400

    # ✅ NAME UNIQUENESS — case-insensitive
    existing = users.find_one({
        'name': {'$regex': f'^{re.escape(name)}$', '$options': 'i'}
    })
    if existing:
        return jsonify({
            'error': f'"{name}" name already taken! Onno name try koro.',
            'code': 'name_taken'
        }), 409

    ip = get_client_ip()
    device = data.get('device', {}) or {}
    ua_info = parse_ua(device.get('ua', '') or request.headers.get('User-Agent', ''))
    geo = geo_lookup(ip)

    doc = {
        'name': name,
        'created_at': time.time(),
        'last_seen': time.time(),
        'ip': ip,
        'device': {
            'ua': device.get('ua', ''),
            'platform': device.get('platform', ''),
            'language': device.get('language', ''),
            'screen': device.get('screen', ''),
            'timezone': device.get('timezone', ''),
            'type': device.get('type', 'Unknown'),
            'browser': ua_info['browser'],
            'os': ua_info['os']
        },
        'geo': geo
    }

    result = users.insert_one(doc)
    uid = str(result.inserted_id)
    resp = jsonify({'user_id': uid, 'name': name})

    is_https = request.is_secure
    resp.set_cookie('uid', uid, max_age=60*60*24*30,
                    samesite='None' if is_https else 'Lax', secure=is_https)
    return resp


@app.route('/api/me')
def me():
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    try:
        u = users.find_one({'_id': ObjectId(uid)})
    except Exception:
        return jsonify({'error': 'invalid'}), 401
    if not u:
        return jsonify({'error': 'not found'}), 404
    return jsonify({'id': str(u['_id']), 'name': u['name']})


@app.route('/api/messages', methods=['GET', 'POST'])
def user_messages():
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    try:
        if not users.find_one({'_id': ObjectId(uid)}):
            return jsonify({'error': 'not found'}), 404
    except Exception:
        return jsonify({'error': 'invalid'}), 401

    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        text = (data.get('text') or '').strip()
        onetime = int(data.get('is_onetime', 0))
        reply_id = data.get('reply_to')
        if not text:
            return jsonify({'error': 'empty'}), 400
        now = time.time()
        doc = {
            'user_id': uid, 'sender': 'user', 'text': text,
            'is_onetime': onetime, 'created_at': now,
            'expires_at': (now + 10) if onetime else None,
            'reply_to': build_reply_to(reply_id),
            'edited': False, 'edited_at': None
        }
        result = messages.insert_one(doc)
        doc['_id'] = result.inserted_id
        return jsonify({'message': msg_dict(doc)})

    touch_user(uid)

    # === LONG-POLLING ===
    since = request.args.get('since', '')
    wait = min(int(request.args.get('wait', '0') or 0), 8)

    if since and wait > 0:
        try:
            since_ts = float(since)
        except ValueError:
            since_ts = 0
        rows = long_poll_query(uid, since_ts, wait)
        return jsonify({'messages': [msg_dict(m) for m in rows]})

    # Full fetch
    now = time.time()
    query = {'user_id': uid,
             '$or': [{'expires_at': None}, {'expires_at': {'$gt': now}}]}
    rows = list(messages.find(query).sort('created_at', 1))
    return jsonify({'messages': [msg_dict(m) for m in rows]})


# ==========================================
#   ✏️ EDIT MESSAGE
# ==========================================
@app.route('/api/messages/<mid>', methods=['PATCH'])
def edit_message(mid):
    uid = request.cookies.get('uid')
    is_admin = admin_ok()
    if not uid and not is_admin:
        return jsonify({'error': 'unauthorized'}), 401

    data = request.get_json(silent=True) or {}
    text = (data.get('text') or '').strip()
    if not text:
        return jsonify({'error': 'empty'}), 400

    try:
        m = messages.find_one({'_id': ObjectId(mid)})
    except Exception:
        return jsonify({'error': 'invalid'}), 400
    if not m:
        return jsonify({'error': 'not found'}), 404

    now = time.time()
    if is_admin:
        if m['sender'] != 'admin':
            return jsonify({'error': 'cannot edit'}), 403
    else:
        if m['sender'] != 'user' or m['user_id'] != uid:
            return jsonify({'error': 'cannot edit'}), 403
        if now - m['created_at'] > EDIT_WINDOW:
            return jsonify({'error': 'too old to edit'}), 403

    messages.update_one(
        {'_id': ObjectId(mid)},
        {'$set': {'text': text, 'edited': True, 'edited_at': now}}
    )
    return jsonify({'ok': True})


# ==========================================
#   🗑️ DELETE MESSAGE (user own)
# ==========================================
@app.route('/api/messages/<mid>', methods=['DELETE'])
def user_delete_message(mid):
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    try:
        m = messages.find_one({'_id': ObjectId(mid)})
    except Exception:
        return jsonify({'error': 'invalid'}), 400
    if not m:
        return jsonify({'error': 'not found'}), 404
    if m['user_id'] != uid or m['sender'] != 'user':
        return jsonify({'error': 'cannot delete'}), 403
    messages.delete_one({'_id': ObjectId(mid)})
    return jsonify({'ok': True})


# ==========================================
#   ADMIN API
# ==========================================
@app.route('/api/admin/users')
def admin_users():
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401

    user_list = list(users.find().sort('created_at', -1).limit(200))
    out = []
    now = time.time()
    for u in user_list:
        uid = str(u['_id'])
        last_msg = messages.find_one({'user_id': uid}, sort=[('created_at', -1)])
        last_admin = messages.find_one(
            {'user_id': uid, 'sender': 'admin'}, sort=[('created_at', -1)])
        if last_admin:
            unread = messages.count_documents({
                'user_id': uid, 'sender': 'user',
                'created_at': {'$gt': last_admin['created_at']}
            })
        else:
            unread = messages.count_documents({'user_id': uid, 'sender': 'user'})

        last_seen = u.get('last_seen', 0)
        out.append({
            'id': uid,
            'name': u['name'],
            'created_at': u['created_at'],
            'unread': unread,
            'last_msg': last_msg['text'] if last_msg else None,
            'online': (now - last_seen) < 60,
            'last_seen': last_seen,
            'ip': u.get('ip', ''),
            'device': u.get('device', {}),
            'geo': u.get('geo', {})
        })
    return jsonify(out)


@app.route('/api/admin/messages/<uid>', methods=['GET', 'POST'])
def admin_messages(uid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401

    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        text = (data.get('text') or '').strip()
        onetime = int(data.get('is_onetime', 0))
        reply_id = data.get('reply_to')
        if not text:
            return jsonify({'error': 'empty'}), 400
        now = time.time()
        doc = {
            'user_id': uid, 'sender': 'admin', 'text': text,
            'is_onetime': onetime, 'created_at': now,
            'expires_at': (now + 10) if onetime else None,
            'reply_to': build_reply_to(reply_id),
            'edited': False, 'edited_at': None
        }
        result = messages.insert_one(doc)
        doc['_id'] = result.inserted_id
        return jsonify({'message': msg_dict(doc)})

    # === LONG-POLLING ===
    since = request.args.get('since', '')
    wait = min(int(request.args.get('wait', '0') or 0), 8)

    if since and wait > 0:
        try:
            since_ts = float(since)
        except ValueError:
            since_ts = 0
        rows = long_poll_query(uid, since_ts, wait)
        return jsonify({'messages': [msg_dict(m) for m in rows]})

    # Full fetch
    now = time.time()
    query = {'user_id': uid,
             '$or': [{'expires_at': None}, {'expires_at': {'$gt': now}}]}
    rows = list(messages.find(query).sort('created_at', 1))
    return jsonify({'messages': [msg_dict(m) for m in rows]})


@app.route('/api/admin/messages/<mid>', methods=['DELETE'])
def admin_delete_message(mid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401
    try:
        result = messages.delete_one({'_id': ObjectId(mid)})
    except Exception:
        return jsonify({'error': 'invalid'}), 400
    if result.deleted_count == 0:
        return jsonify({'error': 'not found'}), 404
    return jsonify({'ok': True})


@app.route('/api/admin/users/<uid>/messages', methods=['DELETE'])
def admin_delete_all_messages(uid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401
    result = messages.delete_many({'user_id': uid})
    return jsonify({'ok': True, 'deleted': result.deleted_count})


@app.route('/api/admin/users/<uid>', methods=['DELETE'])
def admin_delete_user(uid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401
    try:
        users.delete_one({'_id': ObjectId(uid)})
    except Exception:
        return jsonify({'error': 'invalid'}), 400
    messages.delete_many({'user_id': uid})
    return jsonify({'ok': True})
