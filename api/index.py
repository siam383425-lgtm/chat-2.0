from flask import Flask, request, jsonify
from pymongo import MongoClient
from bson import ObjectId
from werkzeug.security import generate_password_hash, check_password_hash
import os, time, json, urllib.request, re

app = Flask(__name__)

MONGO_URI = os.environ.get(
    'MONGO_URI',
    'mongodb+srv://npmcyber_db_user:Cqpdovk1Jrdnir9H@cluster0.fdkbu5l.mongodb.net/?retryWrites=true&w=majority'
)
DB_NAME = os.environ.get('DB_NAME', 'onetime_chat')
ADMIN_PIN = os.environ.get('ADMIN_PIN', '5201314')
EDIT_WINDOW = 60 * 60

client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
db = client[DB_NAME]
users = db['users']
messages = db['messages']
typing_col = db['typing']

users.create_index('name')
messages.create_index([('user_id', 1), ('created_at', 1)])
messages.create_index([('user_id', 1), ('edited_at', 1)])
messages.create_index([('user_id', 1), ('read_at', 1)])


# ==========================================
#   HELPERS
# ==========================================
def admin_ok():
    if request.cookies.get('admin_pin', '').strip() == ADMIN_PIN:
        return True
    return request.headers.get('X-Admin-Pin', '').strip() == ADMIN_PIN


def msg_dict(m):
    return {
        'id': str(m['_id']), 'user_id': m['user_id'], 'sender': m['sender'],
        'text': m['text'], 'is_onetime': m.get('is_onetime', 0),
        'created_at': m['created_at'], 'expires_at': m.get('expires_at'),
        'reply_to': m.get('reply_to'), 'edited': m.get('edited', False),
        'edited_at': m.get('edited_at'), 'read_at': m.get('read_at')
    }


def build_reply_to(reply_id):
    if not reply_id:
        return None
    try:
        parent = messages.find_one({'_id': ObjectId(reply_id)})
        if parent:
            return {'id': str(parent['_id']), 'text': parent['text'][:120],
                    'sender': parent['sender']}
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
        req = urllib.request.Request(f'https://ipapi.co/{ip}/json/',
                                     headers={'User-Agent': 'onetime-chat/1.0'})
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.loads(r.read().decode())
            if 'error' not in data:
                return {'country': data.get('country_name', ''),
                        'region': data.get('region', ''),
                        'city': data.get('city', ''),
                        'isp': data.get('org', '')}
    except Exception:
        pass
    return {}


def touch_user(uid):
    try:
        u = users.find_one({'_id': ObjectId(uid)}, {'last_seen': 1})
        if u and time.time() - u.get('last_seen', 0) > 30:
            users.update_one({'_id': ObjectId(uid)}, {'$set': {'last_seen': time.time()}})
    except Exception:
        pass


def mark_read(uid, reader):
    try:
        sender = 'admin' if reader == 'user' else 'user'
        messages.update_many(
            {'user_id': uid, 'sender': sender, 'read_at': None},
            {'$set': {'read_at': time.time()}}
        )
    except Exception:
        pass


def is_typing(key):
    doc = typing_col.find_one({'_id': key})
    return bool(doc and doc.get('typing_until', 0) > time.time())


def long_poll_query(uid, since_ts, wait):
    deadline = time.time() + wait
    while time.time() < deadline:
        now_ts = time.time()
        rows = list(messages.find({
            'user_id': uid,
            '$or': [
                {'created_at': {'$gt': since_ts}},
                {'edited_at': {'$gte': since_ts}},
                {'read_at': {'$gte': since_ts}}
            ],
            '$and': [{'$or': [{'expires_at': None}, {'expires_at': {'$gt': now_ts}}]}]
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
#   🔐 REGISTER / LOGIN — Name + 4-digit PIN
# ==========================================
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    pin = (data.get('pin') or '').strip()

    if not name:
        return jsonify({'error': 'Name required'}), 400

    # PIN validation
    if not pin or len(pin) != 4 or not pin.isdigit():
        return jsonify({'error': 'PIN must be exactly 4 digits'}), 400

    # Look for existing user (case-insensitive)
    existing = users.find_one({
        'name': {'$regex': f'^{re.escape(name)}$', '$options': 'i'}
    })

    resumed = False

    if existing:
        stored_hash = existing.get('pin_hash')

        if not stored_hash:
            # 🎁 Old user (before PIN system) — claim with new PIN
            users.update_one(
                {'_id': existing['_id']},
                {'$set': {
                    'pin_hash': generate_password_hash(pin),
                    'name': name,  # preserve current casing
                    'last_seen': time.time()
                }}
            )
            uid = str(existing['_id'])
            resumed = True
        else:
            # 🔐 Existing user with PIN — verify
            if check_password_hash(stored_hash, pin):
                users.update_one(
                    {'_id': existing['_id']},
                    {'$set': {'last_seen': time.time()}}
                )
                uid = str(existing['_id'])
                resumed = True
            else:
                return jsonify({
                    'error': f'"{name}" name already taken. PIN wrong!',
                    'code': 'wrong_pin'
                }), 401
    else:
        # 🆕 New user — create
        ip = get_client_ip()
        device = data.get('device', {}) or {}
        ua_info = parse_ua(device.get('ua', '') or request.headers.get('User-Agent', ''))
        geo = geo_lookup(ip)

        doc = {
            'name': name,
            'pin_hash': generate_password_hash(pin),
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
                'browser': ua_info['browser'], 'os': ua_info['os']
            },
            'geo': geo,
            'gps': None
        }
        result = users.insert_one(doc)
        uid = str(result.inserted_id)
        resumed = False

    resp = jsonify({'user_id': uid, 'name': name, 'resumed': resumed})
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


# ==========================================
#   GPS
# ==========================================
@app.route('/api/update-location', methods=['POST'])
def update_location():
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    data = request.get_json(silent=True) or {}
    lat = data.get('lat')
    lng = data.get('lng')
    if lat is None or lng is None:
        return jsonify({'error': 'lat/lng required'}), 400
    try:
        users.update_one(
            {'_id': ObjectId(uid)},
            {'$set': {'gps': {'lat': float(lat), 'lng': float(lng), 'at': time.time()}}}
        )
    except Exception:
        return jsonify({'error': 'invalid'}), 400
    return jsonify({'ok': True})


# ==========================================
#   TYPING
# ==========================================
@app.route('/api/typing', methods=['POST'])
def user_typing():
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    typing_col.update_one(
        {'_id': 'admin'},
        {'$set': {'typing_until': time.time() + 4}}, upsert=True
    )
    return jsonify({'ok': True})


@app.route('/api/admin/typing/<uid>', methods=['POST'])
def admin_typing(uid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401
    typing_col.update_one(
        {'_id': f'user_{uid}'},
        {'$set': {'typing_until': time.time() + 4}}, upsert=True
    )
    return jsonify({'ok': True})


@app.route('/api/typing-status/<key>')
def typing_status(key):
    return jsonify({'typing': is_typing(key)})


# ==========================================
#   USER MESSAGES
# ==========================================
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
            'edited': False, 'edited_at': None, 'read_at': None
        }
        result = messages.insert_one(doc)
        doc['_id'] = result.inserted_id
        return jsonify({'message': msg_dict(doc)})

    touch_user(uid)
    mark_read(uid, 'user')

    since = request.args.get('since', '')
    wait = min(int(request.args.get('wait', '0') or 0), 8)

    if since and wait > 0:
        try:
            since_ts = float(since)
        except ValueError:
            since_ts = 0
        rows = long_poll_query(uid, since_ts, wait)
        return jsonify({'messages': [msg_dict(m) for m in rows]})

    now = time.time()
    query = {'user_id': uid,
             '$or': [{'expires_at': None}, {'expires_at': {'$gt': now}}]}
    rows = list(messages.find(query).sort('created_at', 1))
    return jsonify({'messages': [msg_dict(m) for m in rows]})


# ==========================================
#   EDIT (admin + user paths)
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
    can_edit = False

    if is_admin and m['sender'] == 'admin':
        can_edit = True

    if uid and uid == m['user_id'] and m['sender'] == 'user':
        if now - m['created_at'] <= EDIT_WINDOW:
            can_edit = True
        else:
            return jsonify({'error': 'too old to edit (60 min limit)'}), 403

    if not can_edit:
        return jsonify({'error': 'cannot edit this message'}), 403

    messages.update_one(
        {'_id': ObjectId(mid)},
        {'$set': {'text': text, 'edited': True, 'edited_at': now}}
    )
    return jsonify({'ok': True})


# ==========================================
#   DELETE (user own)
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
#   ADMIN USERS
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
                'created_at': {'$gt': last_admin['created_at']},
                'read_at': None
            })
        else:
            unread = messages.count_documents({
                'user_id': uid, 'sender': 'user', 'read_at': None
            })

        last_seen = u.get('last_seen', 0)
        out.append({
            'id': uid, 'name': u['name'], 'created_at': u['created_at'],
            'unread': unread,
            'last_msg': last_msg['text'] if last_msg else None,
            'online': (now - last_seen) < 60,
            'last_seen': last_seen,
            'ip': u.get('ip', ''), 'device': u.get('device', {}),
            'geo': u.get('geo', {}), 'gps': u.get('gps'),
            'typing': is_typing(f'user_{uid}'),
            'has_pin': bool(u.get('pin_hash'))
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
            'edited': False, 'edited_at': None, 'read_at': None
        }
        result = messages.insert_one(doc)
        doc['_id'] = result.inserted_id
        return jsonify({'message': msg_dict(doc)})

    mark_read(uid, 'admin')

    since = request.args.get('since', '')
    wait = min(int(request.args.get('wait', '0') or 0), 8)

    if since and wait > 0:
        try:
            since_ts = float(since)
        except ValueError:
            since_ts = 0
        rows = long_poll_query(uid, since_ts, wait)
        return jsonify({'messages': [msg_dict(m) for m in rows]})

    now = time.time()
    query = {'user_id': uid,
             '$or': [{'expires_at': None}, {'expires_at': {'$gt': now}}]}
    rows = list(messages.find(query).sort('created_at', 1))
    return jsonify({'messages': [msg_dict(m) for m in rows]})


# ==========================================
#   ADMIN DELETE
# ==========================================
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


# ==========================================
#   ADMIN RESET USER PIN
# ==========================================
@app.route('/api/admin/users/<uid>/reset-pin', methods=['POST'])
def admin_reset_pin(uid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401
    try:
        users.update_one(
            {'_id': ObjectId(uid)},
            {'$unset': {'pin_hash': ''}}
        )
    except Exception:
        return jsonify({'error': 'invalid'}), 400
    return jsonify({'ok': True})
