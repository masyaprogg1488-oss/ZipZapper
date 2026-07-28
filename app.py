
import platform

def acquire_file_lock(fd):
    system = platform.system().lower()
    if system == 'windows':
        import msvcrt
        try:
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        except OSError:
            pass
    else:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            pass

def release_file_lock(fd):
    system = platform.system().lower()
    if system == 'windows':
        import msvcrt
        try:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass

import bleach
import os, time, json, uuid, logging, ssl, secrets, threading, html, mimetypes, re, sys, shutil, zipfile, io, urllib.parse, hashlib, tarfile, queue, copy, ipaddress, tempfile
from functools import wraps
from datetime import timedelta
from flask import Flask, request, jsonify, send_from_directory, Response, render_template, abort, session, send_file, redirect, url_for, g, make_response
from werkzeug.exceptions import HTTPException
from OpenSSL import crypto
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64 as b64lib
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import cv2
from redis import Redis
from flask_session import Session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from bootstrap import is_trusted_client_ip, build_access_urls, gather_ip_names

try:
    import rarfile
    HAS_RAR = True
except ImportError:
    HAS_RAR = False

try:
    import py7zr
    HAS_7Z = True
except ImportError:
    HAS_7Z = False

log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')
DATA_DIR = os.path.join(BASE_DIR, 'server_data')
NOTES_DIR = os.path.join(BASE_DIR, 'notes_data')
NOTES_IMG_DIR = os.path.join(NOTES_DIR, 'files')
VIDEO_PREVIEWS_DIR = os.path.join(DATA_DIR, 'video_previews')
STICKERS_DIR = os.path.join(DATA_DIR, 'stickers')

UPLOAD_STATE_DIR = os.path.join(DATA_DIR, 'upload_states')
PRESENCE_ONLINE_TTL = int(os.getenv('PRESENCE_ONLINE_TTL', '12'))
PRESENCE_IDLE_AFTER = int(os.getenv('PRESENCE_IDLE_AFTER', '90'))

for d in [UPLOAD_DIR, DATA_DIR, NOTES_IMG_DIR, VIDEO_PREVIEWS_DIR, UPLOAD_STATE_DIR, STICKERS_DIR]:
    os.makedirs(d, exist_ok=True)

file_handler = logging.FileHandler(os.path.join(DATA_DIR, 'error.log'), encoding='utf-8')
file_handler.setLevel(logging.ERROR)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
file_handler.setFormatter(formatter)
log.addHandler(file_handler)
app.logger.addHandler(file_handler)

def auto_secure_env_keys():
    env_file = os.path.join(BASE_DIR, '.env')
    
    if os.path.exists(env_file):
        with open(env_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    os.environ[k.strip()] = v.strip()
                    
    keys_map = {
        'ZIPZAPPER_FLASK_SECRET_KEY': os.path.join(DATA_DIR, 'flask_secret.key'),
        'ZIPZAPPER_FILE_SERIALIZER_KEY': os.path.join(DATA_DIR, 'file_serializer.key'),
        'ZIPZAPPER_DB_KEY': os.path.join(DATA_DIR, 'db.key')
    }
    
    for env_name, file_path in keys_map.items():
        if os.environ.get(env_name) is None and os.path.exists(file_path):
            with open(file_path, 'r', encoding='utf-8') as f:
                key_val = f.read().strip()
            
            if key_val:
                with open(env_file, 'a', encoding='utf-8') as ef:
                    ef.write(f"{env_name}={key_val}\n")
                os.environ[env_name] = key_val
                os.remove(file_path)
                print(f"[SECURE] Ключ {env_name} успешно перенесен в .env и удален из БД.")
                
    if not os.environ.get('ZIPZAPPER_FLASK_SECRET_KEY'):
        val = secrets.token_hex(32)
        os.environ['ZIPZAPPER_FLASK_SECRET_KEY'] = val
        with open(env_file, 'a', encoding='utf-8') as ef:
            ef.write(f"ZIPZAPPER_FLASK_SECRET_KEY={val}\n")
        try:
            os.chmod(env_file, 0o600)
        except Exception:
            pass
        
    if not os.environ.get('ZIPZAPPER_FILE_SERIALIZER_KEY'):
        val = secrets.token_hex(32)
        os.environ['ZIPZAPPER_FILE_SERIALIZER_KEY'] = val
        with open(env_file, 'a', encoding='utf-8') as ef:
            ef.write(f"ZIPZAPPER_FILE_SERIALIZER_KEY={val}\n")
        try:
            os.chmod(env_file, 0o600)
        except Exception:
            pass
        
    if not os.environ.get('ZIPZAPPER_DB_KEY'):
        val = Fernet.generate_key().decode('utf-8')
        os.environ['ZIPZAPPER_DB_KEY'] = val
        with open(env_file, 'a', encoding='utf-8') as ef:
            ef.write(f"ZIPZAPPER_DB_KEY={val}\n")
        try:
            os.chmod(env_file, 0o600)
        except Exception:
            pass


    if not os.environ.get('REDIS_URL'):
        val = f"redis://127.0.0.1:6379/{secrets.randbelow(16)}"
        os.environ['REDIS_URL'] = val
        with open(env_file, 'a', encoding='utf-8') as ef:
            ef.write(f"REDIS_URL={val}\n")
        try:
            os.chmod(env_file, 0o600)
        except Exception:
            pass


auto_secure_env_keys()

app.secret_key = os.environ.get('ZIPZAPPER_FLASK_SECRET_KEY')
file_secret = os.environ.get('ZIPZAPPER_FILE_SERIALIZER_KEY')
serializer = URLSafeTimedSerializer(file_secret)
fernet = Fernet(os.environ.get('ZIPZAPPER_DB_KEY').encode('utf-8'))

DEFAULT_BIND_PORT = 47821
BIND_ADDR = os.getenv('BIND_ADDR', '0.0.0.0')
BIND_PORT = int(os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))
REDIS_URL = os.getenv('REDIS_URL', '')
LAN_MODE = os.getenv('LAN_MODE', '0').lower() in ('1', 'true', 'yes')
CHUNK_SIZE_MB = int(os.getenv('CHUNK_SIZE_MB', str(32 if LAN_MODE else 5)))
CHUNK_SIZE_BYTES = CHUNK_SIZE_MB * 1024 * 1024
E2EE_SLOT_OVERHEAD = 12 + 16
ENCRYPTED_CHUNK_SLOT = CHUNK_SIZE_BYTES + E2EE_SLOT_OVERHEAD
STREAM_BUFFER_SIZE = int(os.getenv('STREAM_BUFFER_SIZE', str(1024 * 1024)))
PARALLEL_UPLOADS = int(os.getenv('PARALLEL_UPLOADS', '8' if LAN_MODE else '6'))
MOBILE_CHUNK_SIZE_MB = int(os.getenv('MOBILE_CHUNK_SIZE_MB', '8' if LAN_MODE else '5'))
MOBILE_PARALLEL_UPLOADS = int(os.getenv('MOBILE_PARALLEL_UPLOADS', '2'))
E2EE_REQUIRED = os.getenv('E2EE_REQUIRED', '0').lower() in ('1', 'true', 'yes')
SHARED_VAULT = os.getenv('SHARED_VAULT', '1').lower() in ('1', 'true', 'yes')
VAULT_KEY_FILE = os.path.join(DATA_DIR, 'vault_aes.key')
FILE_TOKEN_MAX_AGE = int(os.getenv('FILE_TOKEN_MAX_AGE', str(31536000)))
SESSION_LIFETIME_HOURS = int(os.getenv('SESSION_LIFETIME_HOURS', '168'))
SESSION_LIFETIME_SEC = SESSION_LIFETIME_HOURS * 3600
PENDING_LOGIN_TTL_SEC = int(os.getenv('PENDING_LOGIN_TTL_SEC', '600'))
LOGIN_DENY_COOLDOWN_SEC = int(os.getenv('LOGIN_DENY_COOLDOWN_SEC', '86400'))
TRUSTED_DEVICE_DAYS = int(os.getenv('TRUSTED_DEVICE_DAYS', '30'))
TRUSTED_DEVICE_COOKIE = 'zz_td'
MAX_SSE_PER_USER = int(os.getenv('MAX_SSE_PER_USER', str(20 if LAN_MODE else '3')))
CERT_PATH = os.getenv('CERT_PATH', os.path.join(BASE_DIR, 'cert.pem'))
KEY_PATH = os.getenv('KEY_PATH', os.path.join(BASE_DIR, 'key.pem'))

MAX_CHUNKS_PER_UPLOAD = int(os.getenv('MAX_CHUNKS_PER_UPLOAD', '50000'))
MAX_UPLOAD_SESSIONS_PER_USER = int(os.getenv('MAX_UPLOAD_SESSIONS_PER_USER', '128' if LAN_MODE else '4'))
MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT = int(os.getenv('MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT', '256' if LAN_MODE else '96'))
SYNC_MIN_INTERVAL_SEC = float(os.getenv('SYNC_MIN_INTERVAL_SEC', '0' if LAN_MODE else '2.5'))
SYNC_GRACE_AFTER_LOGIN_SEC = float(os.getenv('SYNC_GRACE_AFTER_LOGIN_SEC', '5'))
MAX_SYNC_FILES_RETURN = int(os.getenv('MAX_SYNC_FILES_RETURN', '2000'))
MAX_SYNC_NOTES_RETURN = int(os.getenv('MAX_SYNC_NOTES_RETURN', '500'))
MAX_CHAT_HISTORY_LIMIT = int(os.getenv('MAX_CHAT_HISTORY_LIMIT', '80'))
MAX_COMMENTS_PAGE = int(os.getenv('MAX_COMMENTS_PAGE', '30'))
STALE_PART_MAX_AGE_SEC = int(os.getenv('STALE_PART_MAX_AGE_HOURS', '48')) * 3600
UPLOAD_STATE_COMPLETE_TTL_SEC = int(os.getenv('UPLOAD_STATE_COMPLETE_TTL_SEC', '3600'))
MAX_CHUNK_BODY_BYTES = ENCRYPTED_CHUNK_SLOT + (512 * 1024)

upload_chunks_inflight = 0
upload_inflight_lock = threading.Lock()
user_upload_sessions = {}
user_upload_sessions_lock = threading.Lock()
_upload_part_locks = {}
_upload_part_locks_guard = threading.Lock()
user_last_sync = {}
user_last_sync_lock = threading.Lock()

app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=SESSION_LIFETIME_HOURS)
app.config['SESSION_COOKIE_SECURE'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
if LAN_MODE:
    # Keep a finite (generous) cap even in LAN mode to avoid trivial memory-exhaustion DoS.
    app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_UPLOAD_BYTES', str(16 * 1024 * 1024 * 1024)))
else:
    app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_UPLOAD_BYTES', str(2048 * 1024 * 1024)))



try:
    redis_cli = Redis.from_url(REDIS_URL)
    app.config['SESSION_TYPE'] = 'redis'
    app.config['SESSION_REDIS'] = redis_cli
    Session(app)
except Exception as e:
    app.logger.error(f"Redis session init failed: {e}")
    print(f"ERROR: Failed to connect to Redis at {REDIS_URL}: {e}")
    sys.exit(1)

limiter_storage = REDIS_URL if REDIS_URL else 'memory://'
limiter = Limiter(get_remote_address, app=app, storage_uri=limiter_storage)

TRUSTED_PROXY = os.getenv('TRUSTED_PROXY', '0').lower() in ('1', 'true', 'yes')

SITES = {}
for i in range(1, 4):
    h = os.getenv(f'SITE{i}_HOST', '').strip()
    r = os.getenv(f'SITE{i}_ROOT', '').strip()
    if h and r:
        SITES[h.split(':')[0]] = os.path.abspath(r)

USERS_FILE = os.path.join(DATA_DIR, 'users.dat')
NOTES_FILE = os.path.join(DATA_DIR, 'notes.dat')
NOTEBOOKS_FILE = os.path.join(DATA_DIR, 'notebooks.dat')
META_FILE = os.path.join(DATA_DIR, 'metadata.dat')
INVITES_FILE = os.path.join(DATA_DIR, 'invites.dat')
GHOST_BIN_FILE = os.path.join(DATA_DIR, 'ghost_bin.dat')
CHAT_FILE = os.path.join(DATA_DIR, 'chat.dat')
KEYS_FILE = os.path.join(DATA_DIR, 'keys.dat')
TYPING_FILE = os.path.join(DATA_DIR, 'typing.dat')

USER_REGEX = r'^[a-zA-Z0-9_\-\u0400-\u04FF!@#%]+$'
AUTH_USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9\u0400-\u04FF\-_!@#%]+$')
AUTH_PASSWORD_REGEX = re.compile(r'^[\x21-\x7E\u0400-\u04FF]+$')
AUTH_FIELD_REGEX = AUTH_USERNAME_REGEX
USERNAME_MAX_LEN = 16
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 128
HUB_ENGINE = 'zipzapper-vault'
MAX_CHAT_TEXT_LEN = 300
MAX_COMMENT_LEN = 300

ph = PasswordHasher()
DUMMY_HASH = ph.hash(secrets.token_hex(16))

db_lock = threading.RLock()
_db_cache_lock = threading.RLock()
_db_cache = {}

failed_logins = {}
login_lock = threading.Lock()

global_online_status = {}
global_last_active = {}
user_spam_tracker = {}
GLOBAL_RELOAD_TIME = 0

DURATION_UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}


def parse_admin_duration(raw):
    """Parse admin duration tokens: 5s, 10m, 1h, 2d → seconds."""
    if not raw:
        return None
    s = str(raw).strip().lower()
    m = re.match(r'^(\d+)(s|m|h|d)$', s)
    if not m:
        return None
    return int(m.group(1)) * DURATION_UNITS[m.group(2)]


def format_duration_human(seconds):
    if seconds < 60:
        return f"{int(seconds)}s"
    if seconds < 3600:
        return f"{int(seconds // 60)}m"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h"
    return f"{int(seconds // 86400)}d"


def user_moderation_public(users):
    now = time.time()
    out = {}
    for username, rec in users.items():
        muted_until = float(rec.get('muted_until') or 0)
        out[username] = {
            'banned': bool(rec.get('banned')),
            'ban_reason': (rec.get('ban_reason') or '').strip()[:300],
            'muted': muted_until > now,
            'muted_until': muted_until if muted_until > now else 0,
            'mute_reason': (rec.get('mute_reason') or '').strip()[:300],
            'is_admin': bool(rec.get('is_admin')),
        }
    return out


def my_moderation_state(user_rec):
    now = time.time()
    muted_until = float(user_rec.get('muted_until') or 0)
    return {
        'banned': bool(user_rec.get('banned')),
        'ban_reason': (user_rec.get('ban_reason') or '').strip()[:300],
        'muted': muted_until > now,
        'muted_until': muted_until,
        'mute_reason': (user_rec.get('mute_reason') or '').strip()[:300],
        'is_admin': bool(user_rec.get('is_admin')),
    }


def dm_chat_id(user_a, user_b):
    pair = sorted([user_a, user_b])
    return f"{pair[0]}_{pair[1]}"


def resolve_username_case(name, users_db=None):
    """Match username ignoring case against the users database."""
    if not name:
        return name
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if name in users_db:
        return name
    lower = str(name).lower()
    for u in users_db:
        if str(u).lower() == lower:
            return u
    return name


def validate_auth_username(username):
    u = (username or '').strip()
    if not u or len(u) > USERNAME_MAX_LEN:
        return False
    return AUTH_USERNAME_REGEX.fullmatch(u) is not None


def validate_auth_password(password):
    p = password or ''
    if not p or len(p) < PASSWORD_MIN_LEN or len(p) > PASSWORD_MAX_LEN:
        return False
    return AUTH_PASSWORD_REGEX.fullmatch(p) is not None


PASSWORD_MIN_STRENGTH = 'medium'
WEAK_PASSWORD_EXACT = frozenset({
    'password', 'password1', 'password12', 'password123', 'password1234',
    '12345678', '123456789', '1234567890', 'qwerty12', 'qwertyui', 'admin123',
    'letmein1', 'welcome1', 'пароль12', 'пароль123',
})


def _pw_has_letter(password):
    return bool(re.search(r'[a-zA-Z\u0400-\u04FF]', password))


def _pw_has_digit(password):
    return bool(re.search(r'\d', password))


def _pw_has_upper(password):
    return bool(re.search(r'[A-Z]', password))


def _pw_has_special(password):
    return bool(re.search(r'[^\w\u0400-\u04FF]', password))


def password_meets_minimum(password):
    """Typical site rule: 8+, letter, digit, uppercase OR special."""
    p = password or ''
    if not validate_auth_password(p):
        return False
    if not _pw_has_letter(p) or not _pw_has_digit(p):
        return False
    if not (_pw_has_upper(p) or _pw_has_special(p)):
        return False
    if p.lower() in WEAK_PASSWORD_EXACT:
        return False
    return True


def _password_looks_repetitive(password):
    """Block obvious patterns from «Strong» (Abababa123, aaa111, 123123)."""
    p = password or ''
    if re.search(r'(.)\1{3,}', p):
        return True
    if re.search(r'(.{2,4})\1{2,}', p, re.IGNORECASE):
        return True
    if re.search(r'(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwert|йцуке|фыва)', p.lower()):
        return True
    if re.search(r'(?:123|321|111|000|999)$', p):
        return True
    if len(p) < 14 and len(set(p)) / len(p) < 0.45:
        return True
    return False


def password_strength_level(password):
    """Returns (level, score): weak | medium | strong."""
    p = password or ''
    if len(p) < PASSWORD_MIN_LEN or len(p) > PASSWORD_MAX_LEN:
        return 'weak', 0
    if not AUTH_PASSWORD_REGEX.fullmatch(p):
        return 'weak', 0
    if p.lower() in WEAK_PASSWORD_EXACT:
        return 'weak', 0

    has_letter = _pw_has_letter(p)
    has_digit = _pw_has_digit(p)
    has_upper = _pw_has_upper(p)
    has_special = _pw_has_special(p)
    plen = len(p)
    repetitive = _password_looks_repetitive(p)

    if not has_letter or not has_digit or not (has_upper or has_special):
        return 'weak', 1

    if has_upper and has_special and plen >= PASSWORD_MIN_LEN and not repetitive:
        return 'strong', 3
    if plen >= 12 and has_upper and has_special and not repetitive:
        return 'strong', 3
    if plen >= 14 and (has_upper or has_special) and not repetitive and len(set(p)) / plen >= 0.5:
        return 'strong', 3

    return 'medium', 2


def validate_sse_stream_access():
    """SSE must be authenticated; CSRF token in query blocks drive-by tab spam."""
    token = (request.args.get('t') or request.args.get('csrf') or '').strip()
    expected = session.get('csrf_token') or ''
    if not token or not expected or not secrets.compare_digest(token, expected):
        return jsonify({'status': 'error', 'msg': 'Invalid SSE token'}), 403
    try:
        if session.get('fp') != get_client_fingerprint():
            return jsonify({'status': 'error', 'msg': 'Session mismatch'}), 403
    except Exception:
        return jsonify({'status': 'error', 'msg': 'Session mismatch'}), 403
    return None


def auth_password_format_msg():
    return (
        f'Пароль: {PASSWORD_MIN_LEN}–{PASSWORD_MAX_LEN} символов — '
        'буквы, цифра и заглавная буква или спецсимвол (!@# и т.д.)'
    )


def auth_password_strength_msg(min_level=None):
    return (
        f'Минимум {PASSWORD_MIN_LEN} символов: буквы, цифра '
        'и хотя бы заглавная буква или спецсимвол'
    )


def validate_password_strength(password, min_level=None):
    min_level = min_level or PASSWORD_MIN_STRENGTH
    if not validate_auth_password(password):
        return False, auth_password_format_msg(), 'weak'
    if not password_meets_minimum(password):
        return False, auth_password_strength_msg(min_level), 'weak'
    level, _score = password_strength_level(password)
    order = {'weak': 0, 'medium': 1, 'strong': 2}
    if order.get(level, 0) < order.get(min_level, 1):
        return False, auth_password_strength_msg(min_level), level
    return True, '', level


def auth_password_policy():
    return {
        'min_len': PASSWORD_MIN_LEN,
        'max_len': PASSWORD_MAX_LEN,
        'min_strength': PASSWORD_MIN_STRENGTH,
        'needs_letter': True,
        'needs_digit': True,
        'needs_upper_or_special': True,
        'charset': 'latin_cyrillic_printable_ascii',
        'format_msg': auth_password_format_msg(),
        'strength_msg': auth_password_strength_msg(),
    }


def detect_server_os():
    import platform
    s = (platform.system() or '').lower()
    if 'windows' in s:
        return 'windows'
    if 'linux' in s:
        return 'linux'
    if 'darwin' in s:
        return 'macos'
    return s or 'other'


def build_hub_identity():
    users = load_db(USERS_FILE, {})
    user_list = [u for u, rec in users.items() if isinstance(rec, dict) and not rec.get('banned')]
    online, idle, _ = get_presence_snapshot()
    online_set = set(online) | set(idle)
    online_count = len([u for u in user_list if u in online_set])
    return {
        'engine': HUB_ENGINE,
        'brand': 'ZipZapper',
        'os': detect_server_os(),
        'users_total': len(user_list),
        'users_online': online_count,
    }


def _ssrf_blocked_ip(ip_obj):
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def assert_ssrf_safe_url(url):
    """Reject URLs that resolve to private/link-local/reserved addresses."""
    import socket
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError('unsupported_scheme')
    host = (parsed.hostname or '').strip()
    if not host:
        raise ValueError('invalid_host')
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    try:
        literal = ipaddress.ip_address(host.split('%')[0])
        if _ssrf_blocked_ip(literal):
            raise ValueError('blocked_address')
    except ValueError as e:
        if str(e) == 'blocked_address':
            raise
        # hostname — resolve below
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError('cannot_resolve') from e
    if not infos:
        raise ValueError('cannot_resolve')
    for info in infos:
        addr = info[4][0].split('%')[0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _ssrf_blocked_ip(ip_obj):
            raise ValueError('blocked_address')


def sanitize_remote_image_url(url, base_parsed=None):
    if not url or not isinstance(url, str):
        return ''
    url = url.strip()
    if url.startswith('/') and base_parsed and base_parsed.scheme and base_parsed.netloc:
        url = f'{base_parsed.scheme}://{base_parsed.netloc}{url}'
    try:
        pu = urllib.parse.urlparse(url)
        # Only allow remote https(/http) images; reject data: URLs (memory / client-render risk).
        if pu.scheme in ('https', 'http') and pu.netloc:
            return url[:2000]
    except Exception:
        pass
    return ''


def _failed_login_get(ip):
    try:
        raw = redis_cli.get(f'fail_login:{ip}')
        if raw:
            return json.loads(raw.decode('utf-8') if isinstance(raw, bytes) else raw)
    except Exception:
        pass
    with login_lock:
        return failed_logins.get(ip)


def _failed_login_set(ip, data):
    try:
        redis_cli.set(f'fail_login:{ip}', json.dumps(data), ex=3600)
    except Exception:
        pass
    with login_lock:
        failed_logins[ip] = data


def _failed_login_pop(ip):
    try:
        redis_cli.delete(f'fail_login:{ip}')
    except Exception:
        pass
    with login_lock:
        failed_logins.pop(ip, None)


def _visible_chat_text(raw):
    """Strip attachment/sticker/forward markup so only human-typed text counts toward limits."""
    s = str(raw or '')
    s = re.sub(r'\[FWD:[^\]]*\]', '', s)
    s = s.replace('[/FWD]', '')
    s = re.sub(r'\n?\[CLOUD_ATTACHMENT:[^\]]+\]', '', s)
    s = re.sub(r'\n?\[CLOUD_NOTE:[^\]]+\]', '', s)
    s = re.sub(r'\n?\[STICKER:[^\]]+\]', '', s)
    s = re.sub(r'\n?\[ATTACHMENT:[^\]]+\]', '', s)
    return s.strip()


def chat_plaintext_len(data, target):
    """Approximate visible text length for limits (global plaintext or DM before E2E)."""
    if target == 'global':
        return len(_visible_chat_text(data.get('text')))
    if data.get('text') and str(data.get('text', '')).strip():
        return len(_visible_chat_text(data.get('text')))
    return 0


def decrypt_meta_field(value):
    if not value:
        return ''
    s = str(value)
    if not s.startswith('gAAAA'):
        return s
    try:
        return fernet.decrypt(s.encode('utf-8')).decode('utf-8')
    except Exception:
        return ''


def comment_row_for_api(row, viewer_username, users_db=None):
    """Expose comment author/date to client; text may stay E2E-encrypted."""
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    author = decrypt_meta_field(row.get('user'))
    is_author = (
        author == viewer_username
        or (author and viewer_username and str(author).lower() == str(viewer_username).lower())
    )
    can_delete = is_author or user_is_admin(viewer_username, users_db)
    can_edit = is_author
    return {
        'user': author,
        'date': decrypt_meta_field(row.get('date')),
        'text': row.get('text', ''),
        'enc': bool(row.get('enc')),
        'can_delete': can_delete,
        'can_edit': can_edit,
        'is_admin': user_is_admin(author, users_db),
    }


def append_dm_call_event(actor, peer, event_kind, duration_sec=None):
    """Store call event in DM history (missed / declined / accepted)."""
    if not actor or not peer or actor == peer:
        return None
    if event_kind not in ('missed', 'declined', 'accepted'):
        return None
    chat_id = dm_chat_id(actor, peer)
    with db_lock:
        chats = load_db(CHAT_FILE, {'global': []})
        if chat_id not in chats:
            chats[chat_id] = []
        if event_kind == 'accepted':
            now = time.time()
            for m in reversed(chats[chat_id][-8:]):
                if m.get('call_event') != 'accepted':
                    continue
                if m.get('call_from') != actor:
                    continue
                if now - float(m.get('ts') or 0) < 120:
                    return m.get('id')
    msg = {
        'id': uuid.uuid4().hex,
        'user': '__system__',
        'time': time.strftime('%H:%M'),
        'ts': time.time(),
        'call_event': event_kind,
        'call_from': actor,
        'call_to': peer,
        'call_duration_sec': max(0, int(duration_sec or 0)) if event_kind == 'accepted' else 0,
        'text': '',
        'reactions': {},
        'read_by': [],
        'pinned': False,
        'edited': False,
    }
    with db_lock:
        chats = load_db(CHAT_FILE, {'global': []})
        if chat_id not in chats:
            chats[chat_id] = []
        chats[chat_id].append(msg)
        save_db(CHAT_FILE, chats)
    sse_manager.notify_all()
    return msg['id']


def perform_total_wipe():
    """Full server reset: data, uploads, TLS material, Redis, session keys in DATA_DIR."""
    global GLOBAL_RELOAD_TIME
    GLOBAL_RELOAD_TIME = time.time()
    with _db_cache_lock:
        _db_cache.clear()
    try:
        redis_cli.flushdb()
        print('[WIPE] Redis database flushed.')
    except Exception as e:
        print(f'[WIPE] Redis flush warning: {e}')
    with db_lock:
        data_files = [
            USERS_FILE, NOTES_FILE, META_FILE, INVITES_FILE, GHOST_BIN_FILE,
            CHAT_FILE, KEYS_FILE, TYPING_FILE, VAULT_KEY_FILE,
            os.path.join(DATA_DIR, 'error.log'),
        ]
        for f in data_files:
            if f and os.path.exists(f):
                try:
                    os.remove(f)
                except Exception:
                    pass
        for name in os.listdir(DATA_DIR):
            path = os.path.join(DATA_DIR, name)
            if os.path.isfile(path) and name.endswith('.key'):
                try:
                    os.remove(path)
                except Exception:
                    pass
        for d in [UPLOAD_DIR, NOTES_IMG_DIR, VIDEO_PREVIEWS_DIR, UPLOAD_STATE_DIR]:
            if os.path.exists(d):
                shutil.rmtree(d, onerror=handle_remove_error)
            os.makedirs(d, exist_ok=True)
        for f, default in [
            (INVITES_FILE, []),
            (CHAT_FILE, {'global': []}),
            (KEYS_FILE, {}),
            (TYPING_FILE, {}),
            (USERS_FILE, {}),
            (NOTES_FILE, []),
            (META_FILE, {}),
            (GHOST_BIN_FILE, []),
        ]:
            save_db(f, default)
    for cert_path in (CERT_PATH, KEY_PATH):
        if cert_path and os.path.exists(cert_path):
            try:
                os.remove(cert_path)
                print(f'[WIPE] Removed {cert_path}')
            except Exception as e:
                print(f'[WIPE] Could not remove {cert_path}: {e}')
    sse_manager.notify_all(json.dumps({'type': 'logout', 'reason': 'wipe'}))
    print('[WIPE] All local data cleared. Restarting process…')
    try:
        os.execv(sys.executable, [sys.executable] + sys.argv)
    except Exception as e:
        print(f'[WIPE] Restart failed ({e}). Stop the server manually and start again.')


class SSEManager:
    def __init__(self):
        pass
        
    def add(self, user):
        return None # managed by generator
        
    def remove(self, user, q):
        pass

    def prune_user(self, user, keep):
        pass
                    
    def notify_all(self, msg='{"type":"refresh"}'):
        if isinstance(msg, dict):
            msg = json.dumps(msg)
        try:
            redis_cli.publish('sse:all', msg)
        except Exception:
            pass

    def notify_user(self, user, msg):
        if isinstance(msg, dict):
            msg = json.dumps(msg)
        try:
            redis_cli.publish(f'sse:{user}', msg)
        except Exception:
            pass
                        
    def get_status(self):
        return 0

sse_manager = SSEManager()

def get_client_fingerprint():
    ua = str(request.user_agent)
    ip = get_real_ip() or ""
    # Strip version-like number groups so routine browser updates (e.g. Chrome 120 -> 121)
    # don't invalidate the session, while still binding to the browser/OS family.
    ua_stable = re.sub(r'[\d.]+', '', ua)
    # Android WebView: Accept-Language may vary; use stable UA-only fingerprint
    if 'ZipZapper-Android' in ua:
        return hashlib.sha256((ua_stable + ip + app.secret_key).encode('utf-8')).hexdigest()
    lang = (request.headers.get('Accept-Language', '') or '').split(',')[0].split(';')[0].strip()
    return hashlib.sha256((ua_stable + lang + ip + app.secret_key).encode('utf-8')).hexdigest()


def validate_session_account():
    """Return None if session user is valid; else (response, status_code). Clears session on failure."""
    if 'user' not in session or 'fp' not in session:
        return jsonify({"status": "error", "msg": "Unauthorized"}), 401
    if session['fp'] != get_client_fingerprint():
        session.clear()
        return jsonify({"status": "error", "msg": "Session hijacked or expired"}), 401
    users = load_db(USERS_FILE, {})
    username = session['user']
    if username not in users:
        session.clear()
        return jsonify({"status": "error", "msg": "Аккаунт удалён"}), 403
    if users[username].get('banned'):
        session.clear()
        reason = (users[username].get('ban_reason') or '').strip()
        msg = 'Вы заблокированы администратором'
        if reason:
            msg = f'{msg}: {reason}'
        return jsonify({"status": "error", "msg": msg, "ban_reason": reason}), 403
    return None


def _flask_session_cookie_name():
    return app.config.get('SESSION_COOKIE_NAME', 'session')


def _flask_session_redis_prefix():
    return app.config.get('SESSION_KEY_PREFIX', 'session:')


def _current_flask_session_cookie_id():
    return request.cookies.get(_flask_session_cookie_name())


def _delete_flask_session_redis(cookie_sid):
    if not cookie_sid:
        return
    try:
        redis_cli.delete(_flask_session_redis_prefix() + cookie_sid)
    except Exception as e:
        app.logger.error(f'Failed to delete flask session {cookie_sid[:8]}…: {e}')


def _user_sessions_redis_key(username):
    return f'zz:user_sess:{username}'


def _parse_client_label(ua_raw):
    ua = str(ua_raw or '').strip()
    if not ua:
        return 'Unknown device'
    os_label = 'Unknown OS'
    browser = ''
    ul = ua.lower()
    if 'zipzapper-android' in ul:
        os_label = 'Android app'
    elif 'android' in ul:
        os_label = 'Android'
    elif 'iphone' in ul or 'ipad' in ul or 'ios' in ul:
        os_label = 'iOS'
    elif 'windows' in ul:
        os_label = 'Windows'
    elif 'mac os' in ul or 'macintosh' in ul:
        os_label = 'macOS'
    elif 'linux' in ul:
        os_label = 'Linux'
    if 'edg/' in ul or 'edge/' in ul:
        browser = 'Edge'
    elif 'firefox/' in ul:
        browser = 'Firefox'
    elif 'chrome/' in ul or 'crios/' in ul:
        browser = 'Chrome'
    elif 'safari/' in ul and 'chrome/' not in ul:
        browser = 'Safari'
    elif 'python-requests' in ul or 'urllib' in ul or 'curl/' in ul:
        browser = 'Script'
    elif 'okhttp' in ul:
        browser = 'App'
    if not browser and 'mozilla/' in ul:
        browser = 'Browser'
    if browser:
        return f'{os_label} · {browser}'
    return os_label if os_label != 'Unknown OS' else 'Unknown device'


def _session_entry_from_request(sid, now=None):
    now = now or time.time()
    ua = str(request.user_agent)
    return {
        'sid': sid,
        'cookie_sid': _current_flask_session_cookie_id() or '',
        'ip': get_real_ip() or '',
        'label': _parse_client_label(ua),
        'ua': ua[:240],
        'fp': get_client_fingerprint()[:12],
        'created_at': now,
        'last_seen': now,
    }


def _prune_stale_user_sessions(username):
    key = _user_sessions_redis_key(username)
    now = time.time()
    try:
        raw = redis_cli.hgetall(key)
        if not raw:
            return
        for sid_b, val_b in raw.items():
            sid = sid_b.decode() if isinstance(sid_b, bytes) else str(sid_b)
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                redis_cli.hdel(key, sid)
                continue
            if now - float(rec.get('last_seen', 0)) > SESSION_LIFETIME_SEC:
                cookie_sid = rec.get('cookie_sid') or ''
                if cookie_sid:
                    _delete_flask_session_redis(cookie_sid)
                redis_cli.hdel(key, sid)
    except Exception as e:
        app.logger.error(f'Prune sessions for {username}: {e}')


def register_user_session(username, sid):
    if not username or not sid:
        return
    _prune_stale_user_sessions(username)
    entry = _session_entry_from_request(sid)
    try:
        redis_cli.hset(_user_sessions_redis_key(username), sid, json.dumps(entry, ensure_ascii=False))
    except Exception as e:
        app.logger.error(f'Register session for {username}: {e}')


def touch_user_session_registry(username, sid):
    if not username or not sid:
        return
    key = _user_sessions_redis_key(username)
    try:
        raw = redis_cli.hget(key, sid)
        if not raw:
            register_user_session(username, sid)
            return
        rec = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
        rec['last_seen'] = time.time()
        redis_cli.hset(key, sid, json.dumps(rec, ensure_ascii=False))
    except Exception as e:
        app.logger.error(f'Touch session for {username}: {e}')


def count_user_active_sessions(username):
    _prune_stale_user_sessions(username)
    try:
        return redis_cli.hlen(_user_sessions_redis_key(username)) or 0
    except Exception:
        return 0


def count_user_sessions_for_2fa(username):
    """Registered sessions within lifetime, including offline (no prune before count)."""
    key = _user_sessions_redis_key(username)
    now = time.time()
    count = 0
    try:
        raw = redis_cli.hgetall(key)
        for sid_b, val_b in (raw or {}).items():
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                continue
            last = float(rec.get('last_seen') or rec.get('created_at') or 0)
            if now - last <= SESSION_LIFETIME_SEC:
                count += 1
    except Exception:
        return 0
    return count


def list_user_sessions(username, current_sid=None):
    _prune_stale_user_sessions(username)
    out = []
    try:
        raw = redis_cli.hgetall(_user_sessions_redis_key(username))
        for sid_b, val_b in (raw or {}).items():
            sid = sid_b.decode() if isinstance(sid_b, bytes) else str(sid_b)
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                continue
            out.append({
                'sid': sid,
                'ip': rec.get('ip') or '',
                'label': rec.get('label') or 'Device',
                'created_at': int(rec.get('created_at', 0)),
                'last_seen': int(rec.get('last_seen', 0)),
                'current': sid == current_sid,
            })
    except Exception as e:
        app.logger.error(f'List sessions for {username}: {e}')
    out.sort(key=lambda x: x.get('last_seen', 0), reverse=True)
    return out


def _notify_security_refresh(username):
    if not username:
        return
    try:
        sse_manager.notify_user(username, {'type': 'refresh'})
    except Exception as e:
        app.logger.error(f'SSE security refresh for {username}: {e}')


def _notify_session_logout(username, reason='revoked', sid=None, ban_reason=None):
    if not username:
        return
    payload = {'type': 'logout', 'reason': reason}
    if sid:
        payload['sid'] = sid
    if ban_reason:
        payload['ban_reason'] = ban_reason
    try:
        sse_manager.notify_user(username, payload)
    except Exception as e:
        app.logger.error(f'SSE logout notify {username}: {e}')


def revoke_user_session(username, sid, skip_cookie_sid=None):
    key = _user_sessions_redis_key(username)
    cookie_sid = None
    try:
        raw = redis_cli.hget(key, sid)
        if raw:
            rec = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
            cookie_sid = rec.get('cookie_sid') or ''
        redis_cli.hdel(key, sid)
    except Exception as e:
        app.logger.error(f'Revoke session {sid} for {username}: {e}')
    if cookie_sid and cookie_sid != skip_cookie_sid:
        _delete_flask_session_redis(cookie_sid)
    _notify_session_logout(username, reason='revoked', sid=sid)


def revoke_all_user_sessions(username, except_sid=None, except_cookie_sid=None):
    try:
        key = _user_sessions_redis_key(username)
        raw = redis_cli.hgetall(key)
        for sid_b, val_b in (raw or {}).items():
            sid = sid_b.decode() if isinstance(sid_b, bytes) else str(sid_b)
            if except_sid and sid == except_sid:
                continue
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                rec = {}
            cookie_sid = rec.get('cookie_sid') or ''
            if cookie_sid and cookie_sid != except_cookie_sid:
                _delete_flask_session_redis(cookie_sid)
            _notify_session_logout(username, reason='revoked', sid=sid)
            redis_cli.hdel(key, sid)
    except Exception as e:
        app.logger.error(f'Revoke all sessions for {username}: {e}')


def user_two_factor_enabled(user_data):
    if not user_data:
        return True
    return user_data.get('two_factor', True) is not False


def _trusted_devices_key(username):
    return f'zz:trusted:{username}'


def _parse_trusted_cookie():
    raw = request.cookies.get(TRUSTED_DEVICE_COOKIE, '')
    if not raw or ':' not in raw:
        return None, None
    username, token = raw.split(':', 1)
    username = username.strip()
    token = token.strip()
    if not username or not token:
        return None, None
    return username, token


def is_trusted_device(username, fp_hash=None):
    uname, token = _parse_trusted_cookie()
    if not uname or not token or uname != username:
        return False
    fp_hash = fp_hash or get_client_fingerprint()
    try:
        raw = redis_cli.hget(_trusted_devices_key(username), token)
        if not raw:
            return False
        rec = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
        if float(rec.get('expires', 0)) < time.time():
            redis_cli.hdel(_trusted_devices_key(username), token)
            return False
        return rec.get('fp') == fp_hash
    except Exception:
        return False


def add_trusted_device(username, label=None):
    token = secrets.token_urlsafe(24)
    now = time.time()
    rec = {
        'fp': get_client_fingerprint(),
        'label': label or _parse_client_label(request.user_agent),
        'created_at': now,
        'expires': now + TRUSTED_DEVICE_DAYS * 86400,
    }
    try:
        redis_cli.hset(_trusted_devices_key(username), token, json.dumps(rec, ensure_ascii=False))
    except Exception as e:
        app.logger.error(f'Add trusted device for {username}: {e}')
        return None
    return token


def _label_is_generic(label):
    if not label or label in ('Device', 'Unknown device'):
        return True
    return str(label).startswith('Unknown')


def _session_labels_by_fp_short(username):
    out = {}
    try:
        raw = redis_cli.hgetall(_user_sessions_redis_key(username))
        for sid_b, val_b in (raw or {}).items():
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                continue
            fp = rec.get('fp') or ''
            if fp:
                out[fp] = rec.get('label') or 'Device'
    except Exception:
        pass
    return out


def list_trusted_devices(username):
    out = []
    now = time.time()
    sess_labels = _session_labels_by_fp_short(username)
    try:
        raw = redis_cli.hgetall(_trusted_devices_key(username))
        for tok_b, val_b in (raw or {}).items():
            token = tok_b.decode() if isinstance(tok_b, bytes) else str(tok_b)
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                redis_cli.hdel(_trusted_devices_key(username), token)
                continue
            if float(rec.get('expires', 0)) < now:
                redis_cli.hdel(_trusted_devices_key(username), token)
                continue
            label = rec.get('label') or 'Device'
            if _label_is_generic(label):
                fp_short = (rec.get('fp') or '')[:12]
                label = sess_labels.get(fp_short) or label
            out.append({
                'token': token[:8] + '…',
                'label': label,
                'created_at': int(rec.get('created_at', 0)),
                'expires': int(rec.get('expires', 0)),
                'current': rec.get('fp') == get_client_fingerprint(),
            })
    except Exception as e:
        app.logger.error(f'List trusted devices for {username}: {e}')
    out.sort(key=lambda x: x.get('created_at', 0), reverse=True)
    return out


def revoke_trusted_device(username, token_prefix):
    if not token_prefix:
        return None
    prefix = str(token_prefix).rstrip('…').strip()
    if not prefix:
        return None
    try:
        raw = redis_cli.hgetall(_trusted_devices_key(username))
        for tok_b in (raw or {}).keys():
            token = tok_b.decode() if isinstance(tok_b, bytes) else str(tok_b)
            if token.startswith(prefix):
                redis_cli.hdel(_trusted_devices_key(username), token)
                return token
    except Exception:
        pass
    return None


def _clear_trusted_device_cookie(resp):
    resp.set_cookie(
        TRUSTED_DEVICE_COOKIE,
        '',
        max_age=0,
        httponly=True,
        secure=app.config.get('SESSION_COOKIE_SECURE', True),
        samesite=app.config.get('SESSION_COOKIE_SAMESITE', 'Lax'),
    )
    return resp


def _pending_login_key(challenge_id):
    return f'zz:login_pending:{challenge_id}'


def _user_pending_logins_key(username):
    return f'zz:user_pending:{username}'


def _login_deny_redis_key(username, ip):
    return f'zz:login_denied:{username}:{ip}'


def _format_login_deny_msg(remaining_sec):
    remaining_sec = max(0, int(remaining_sec))
    if remaining_sec >= 3600:
        hours = remaining_sec // 3600
        mins = (remaining_sec % 3600) // 60
        return f'Вход с этого устройства отклонён. Повторите через {hours} ч {mins} мин.'
    mins = max(1, remaining_sec // 60)
    return f'Вход с этого устройства отклонён. Повторите через {mins} мин.'


def get_login_deny_remaining(username, ip):
    if not username or not ip:
        return 0
    try:
        ttl = redis_cli.ttl(_login_deny_redis_key(username, ip))
        if ttl is None or ttl < 0:
            return 0
        return int(ttl)
    except Exception:
        return 0


def set_login_denied(username, ip, ttl_sec=None):
    if not username or not ip:
        return
    ttl_sec = max(60, int(ttl_sec or LOGIN_DENY_COOLDOWN_SEC))
    try:
        redis_cli.set(_login_deny_redis_key(username, ip), '1', ex=ttl_sec)
    except Exception as e:
        app.logger.error(f'Set login deny for {username}@{ip}: {e}')


def _save_login_challenge(challenge_id, payload, ttl_sec):
    redis_cli.set(
        _pending_login_key(challenge_id),
        json.dumps(payload, ensure_ascii=False),
        ex=max(1, int(ttl_sec)),
    )


def _drop_login_challenge(challenge_id, username=None):
    try:
        if not username:
            raw = redis_cli.get(_pending_login_key(challenge_id))
            if raw:
                rec = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
                username = rec.get('username')
        redis_cli.delete(_pending_login_key(challenge_id))
        if username:
            redis_cli.srem(_user_pending_logins_key(username), challenge_id)
    except Exception as e:
        app.logger.error(f'Drop login challenge {challenge_id}: {e}')


def create_login_challenge(username, ip, ua):
    challenge_id = secrets.token_urlsafe(18)
    code = f'{secrets.randbelow(1000000):06d}'
    now = time.time()
    payload = {
        'username': username,
        'code': code,
        'code_hash': hashlib.sha256(code.encode()).hexdigest(),
        'ip': ip,
        'label': _parse_client_label(ua),
        'ua': str(ua)[:240],
        'created_at': now,
        'expires_at': now + PENDING_LOGIN_TTL_SEC,
        'approved': False,
        'used': False,
    }
    _save_login_challenge(challenge_id, payload, PENDING_LOGIN_TTL_SEC)
    try:
        pending_key = _user_pending_logins_key(username)
        redis_cli.sadd(pending_key, challenge_id)
        redis_cli.expire(pending_key, PENDING_LOGIN_TTL_SEC)
    except Exception as e:
        app.logger.error(f'Track pending login for {username}: {e}')
    return challenge_id, code


def get_login_challenge(challenge_id):
    if not challenge_id:
        return None
    try:
        raw = redis_cli.get(_pending_login_key(challenge_id))
        if not raw:
            return None
        rec = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
        if float(rec.get('expires_at', 0)) < time.time():
            _drop_login_challenge(challenge_id, rec.get('username'))
            return None
        return rec
    except Exception:
        return None


def list_pending_logins_for_user(username):
    out = []
    try:
        pending_key = _user_pending_logins_key(username)
        raw_ids = redis_cli.smembers(pending_key) or []
        for cid_b in raw_ids:
            cid = cid_b.decode() if isinstance(cid_b, bytes) else str(cid_b)
            rec = get_login_challenge(cid)
            if not rec or rec.get('used'):
                redis_cli.srem(pending_key, cid)
                continue
            out.append({
                'challenge_id': cid,
                'code': rec.get('code') or '',
                'ip': rec.get('ip') or '',
                'label': rec.get('label') or 'Device',
                'expires_at': int(rec.get('expires_at', 0)),
                'approved': bool(rec.get('approved')),
            })
    except Exception as e:
        app.logger.error(f'List pending logins for {username}: {e}')
    out.sort(key=lambda x: x.get('expires_at', 0))
    return out


def approve_login_challenge(challenge_id, username):
    rec = get_login_challenge(challenge_id)
    if not rec or rec.get('username') != username:
        return False
    rec['approved'] = True
    ttl = max(30, int(float(rec.get('expires_at', 0)) - time.time()))
    _save_login_challenge(challenge_id, rec, ttl)
    return True


def deny_login_challenge(challenge_id, username):
    rec = get_login_challenge(challenge_id)
    if not rec or rec.get('username') != username:
        return False
    deny_ip = rec.get('ip') or ''
    if deny_ip:
        set_login_denied(username, deny_ip)
    _drop_login_challenge(challenge_id, username)
    return True


def consume_login_challenge(challenge_id, username, code=None, approved_only=False):
    rec = get_login_challenge(challenge_id)
    if not rec or rec.get('username') != username or rec.get('used'):
        return False, 'invalid'
    if approved_only:
        if not rec.get('approved'):
            return False, 'pending'
    elif code:
        if not secrets.compare_digest(rec.get('code_hash', ''), hashlib.sha256(str(code).strip().encode()).hexdigest()):
            return False, 'bad_code'
    else:
        return False, 'invalid'
    _drop_login_challenge(challenge_id, username)
    return True, 'ok'


def _trusted_device_response(token, username):
    resp = make_response(auth_success_response())
    resp.set_cookie(
        TRUSTED_DEVICE_COOKIE,
        f'{username}:{token}',
        max_age=TRUSTED_DEVICE_DAYS * 86400,
        httponly=True,
        secure=app.config.get('SESSION_COOKIE_SECURE', True),
        samesite=app.config.get('SESSION_COOKIE_SAMESITE', 'Lax'),
    )
    return resp


def _start_user_session(username):
    session.clear()
    session.permanent = True
    sid = secrets.token_urlsafe(16)
    session['user'] = username
    session['sid'] = sid
    session['fp'] = get_client_fingerprint()
    session['csrf_token'] = secrets.token_hex(32)
    session['sync_grace_until'] = time.time() + SYNC_GRACE_AFTER_LOGIN_SEC
    session.pop('pending_login', None)
    session.pop('pending_login_user', None)
    with user_last_sync_lock:
        user_last_sync.pop(username, None)
    register_user_session(username, sid)
    _notify_security_refresh(username)


def user_is_admin(username, users_db=None):
    if not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    rec = users_db.get(username) or {}
    return bool(rec.get('is_admin'))


def upload_owner_username(meta_entry):
    if not meta_entry:
        return None
    return meta_entry.get('owner')


def note_owner_username(note):
    if not note:
        return None
    owner = note.get('owner')
    if owner in (None, 'shared'):
        return None
    return owner


def owner_is_banned(owner_username, users_db=None):
    if not owner_username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    rec = users_db.get(owner_username) or {}
    return bool(rec.get('banned'))


def user_owns_upload(meta_entry, username, users_db=None):
    if not meta_entry or not username:
        return False
    owner = meta_entry.get('owner')
    if owner in (None, 'shared'):
        if E2EE_REQUIRED:
            return False
        return bool(meta_entry.get('legacy', True))
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(username, users_db) or username
    return owner_canon == user_canon


def user_can_edit_upload_desc(meta_entry, username, users_db=None):
    """Only the file owner may edit description text (admins excluded)."""
    return user_owns_upload(meta_entry, username, users_db)


def user_can_access_upload(meta_entry, username, users_db=None):
    if not meta_entry or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner = upload_owner_username(meta_entry)
    if owner_is_banned(owner, users_db) and not user_is_admin(username, users_db):
        return False
    if user_is_admin(username, users_db):
        return True
    if SHARED_VAULT:
        return True
    return user_owns_upload(meta_entry, username)


def user_can_modify_upload(meta_entry, username, users_db=None):
    if not meta_entry or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    return user_owns_upload(meta_entry, username)


def user_owns_note(note, username, users_db=None):
    if not note or not username:
        return False
    owner = note.get('owner')
    if owner in (None, 'shared'):
        return not E2EE_REQUIRED
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(username, users_db) or username
    return owner_canon == user_canon


def user_can_access_note(note, username, users_db=None):
    if not note or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner = note_owner_username(note)
    if owner_is_banned(owner, users_db) and not user_is_admin(username, users_db):
        return False
    if user_is_admin(username, users_db):
        return True
    if SHARED_VAULT:
        return True
    return user_owns_note(note, username)


def user_can_modify_note(note, username, users_db=None):
    if not note or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    return user_owns_note(note, username)


def user_owns_notebook(nb, username, users_db=None):
    if not nb or not username:
        return False
    owner = nb.get('owner')
    if owner in (None, 'shared'):
        return not E2EE_REQUIRED
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(username, users_db) or username
    return owner_canon == user_canon


def user_can_modify_notebook(nb, username, users_db=None):
    if not nb or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    return user_owns_notebook(nb, username, users_db)


def user_can_set_note_notebook(note, username, users_db=None):
    if not note or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    return user_owns_note(note, username, users_db)


def user_can_edit_chat_message(msg, username):
    if not msg or not username:
        return False
    return msg.get('user') == username


def user_can_moderate_chat_message(msg, username, users_db=None):
    if not msg or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    return msg.get('user') == username


def user_can_delete_chat_for_everyone(msg, username, target, users_db=None):
    """Global: author or admin. DM: either participant may delete any message."""
    if not msg or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_can_moderate_chat_message(msg, username, users_db):
        return True
    if target and target != 'global':
        peer = resolve_username_case(target, users_db)
        me = resolve_username_case(username, users_db)
        if peer and me and peer != me and peer in users_db:
            return True
    return False


def message_author_banned(msg, users_db=None):
    if not msg:
        return False
    author = msg.get('user')
    return owner_is_banned(author, users_db)


def scrub_message_for_viewer(msg, users_db=None):
    if not msg or not message_author_banned(msg, users_db):
        return msg
    out = dict(msg)
    out['author_banned'] = True
    out['text'] = ''
    out.pop('e2ee', None)
    out.pop('fileToken', None)
    out.pop('fileName', None)
    out.pop('sig', None)
    return out


def build_chat_user_list(me, users_db, chats):
    active = sorted(
        [u for u in users_db if u != me and not users_db[u].get('banned')],
        key=str.lower,
    )
    banned_peers = set()
    for chat_id, msgs in (chats or {}).items():
        if chat_id == 'global' or '_' not in chat_id:
            continue
        parts = chat_id.split('_', 1)
        if len(parts) != 2:
            continue
        a, b = parts
        if me not in (a, b):
            continue
        other = b if a == me else a
        if other in users_db and users_db[other].get('banned'):
            if visible_chat_messages(msgs or [], me):
                banned_peers.add(other)
    banned_sorted = sorted(banned_peers, key=str.lower)
    return active + banned_sorted, banned_sorted


def chat_peer_viewable(target, me, users_db):
    if target == 'global' or target == me:
        return True
    if not target or not re.match(USER_REGEX, target):
        return False
    return target in users_db


def purge_user_data(username):
    """Permanently erase all content owned by username (irreversible)."""
    if not username:
        return

    upload_root = os.path.abspath(UPLOAD_DIR)
    notes_root = os.path.abspath(NOTES_IMG_DIR)
    file_ids_to_wipe = set()
    paths_to_wipe = set()

    if os.path.isdir(UPLOAD_STATE_DIR):
        for fname in os.listdir(UPLOAD_STATE_DIR):
            if not fname.endswith('.json'):
                continue
            state_path = os.path.join(UPLOAD_STATE_DIR, fname)
            try:
                with open(state_path, 'r', encoding='utf-8') as f:
                    st = json.load(f)
                if st.get('owner') != username:
                    continue
                upload_id = st.get('upload_id') or st.get('uploadId') or fname[:-5]
                kind = st.get('kind') or infer_upload_kind(upload_id)
                part_p = upload_part_path(upload_id, kind)
                if part_p and os.path.isfile(part_p):
                    paths_to_wipe.add(part_p)
                fid = st.get('file_id')
                if fid:
                    file_ids_to_wipe.add(fid)
                try:
                    os.remove(state_path)
                except OSError:
                    pass
            except Exception:
                pass

    with db_lock:
        meta = load_db(META_FILE, {})
        for fid, fm in list(meta.items()):
            if fm.get('owner') == username:
                file_ids_to_wipe.add(fid)
                meta.pop(fid, None)
            else:
                comments = fm.get('comments') or []
                fm['comments'] = [
                    c for c in comments
                    if decrypt_meta_field(c.get('user')) != username
                ]
        save_db(META_FILE, meta)

        for fid in file_ids_to_wipe:
            p = os.path.abspath(os.path.join(UPLOAD_DIR, fid))
            if p.startswith(upload_root):
                paths_to_wipe.add(p)
                safe_delete_file_and_preview(p)

        notes_db = load_db(NOTES_FILE, [])
        kept_notes = []
        for note in notes_db:
            if note.get('owner') == username:
                for f in note.get('files', []):
                    p = os.path.abspath(os.path.join(NOTES_IMG_DIR, f))
                    if p.startswith(notes_root):
                        paths_to_wipe.add(p)
                        safe_delete_file_and_preview(p)
                continue
            kept_notes.append(note)
        save_db(NOTES_FILE, kept_notes)

        notebooks = load_db(NOTEBOOKS_FILE, [])
        notebooks = [nb for nb in notebooks if nb.get('owner') != username]
        save_db(NOTEBOOKS_FILE, notebooks)

        chats = load_db(CHAT_FILE, {'global': []})
        for chat_id in list(chats.keys()):
            chats[chat_id] = [m for m in chats.get(chat_id, []) if m.get('user') != username]
            if chat_id != 'global' and '_' in chat_id:
                a, b = chat_id.split('_', 1)
                if username in (a, b) and not chats[chat_id]:
                    chats.pop(chat_id, None)
        save_db(CHAT_FILE, chats)

        keys = load_db(KEYS_FILE, {})
        if username in keys:
            keys.pop(username, None)
            save_db(KEYS_FILE, keys)

        typing = load_db(TYPING_FILE, {})
        changed_typing = False
        for key in list(typing.keys()):
            users_typing = typing.get(key) or []
            if username in users_typing:
                typing[key] = [u for u in users_typing if u != username]
                changed_typing = True
        if changed_typing:
            save_db(TYPING_FILE, typing)

        ghost_bin = load_db(GHOST_BIN_FILE, [])
        if ghost_bin:
            kept_bin = []
            for entry in ghost_bin:
                p = os.path.normpath(entry.get('path') or '')
                if p in paths_to_wipe:
                    continue
                kept_bin.append(entry)
            if len(kept_bin) != len(ghost_bin):
                save_db(GHOST_BIN_FILE, kept_bin)

    for p in paths_to_wipe:
        try:
            if os.path.isfile(p):
                safe_delete_file_and_preview(p)
        except Exception:
            pass


_vault_key_cache = None
_vault_key_cache_lock = threading.Lock()
_file_key_cache = {}
_file_key_cache_lock = threading.Lock()
_FILE_KEY_CACHE_MAX = 512


def get_shared_vault_key_bytes():
    global _vault_key_cache
    with _vault_key_cache_lock:
        if _vault_key_cache is not None:
            return _vault_key_cache
    if not os.path.isfile(VAULT_KEY_FILE):
        key = os.urandom(32)
        with open(VAULT_KEY_FILE, 'wb') as f:
            f.write(key)
        try:
            os.chmod(VAULT_KEY_FILE, 0o600)
        except OSError:
            pass
    with open(VAULT_KEY_FILE, 'rb') as f:
        key = f.read()
    with _vault_key_cache_lock:
        _vault_key_cache = key
    return key


def shared_vault_key_b64():
    import base64
    return base64.b64encode(get_shared_vault_key_bytes()).decode('ascii')


def shared_vault_key_fingerprint():
    import hashlib
    return hashlib.sha256(get_shared_vault_key_bytes()).hexdigest()[:16]


def _e2e_b64dec(value):
    if not value:
        return b''
    return b64lib.b64decode(value)


def _e2e_slot_size(meta):
    cs = int(meta.get('chunk_size') or CHUNK_SIZE_BYTES)
    return int(meta.get('slot_size') or (cs + E2EE_SLOT_OVERHEAD))


def _e2e_total_chunks(meta, enc_size):
    tc = int(meta.get('total_chunks') or 0)
    if tc > 0:
        return tc
    ps = int(meta.get('plain_size') or 0)
    cs = int(meta.get('chunk_size') or CHUNK_SIZE_BYTES)
    if ps > 0 and cs > 0:
        return max(1, (ps + cs - 1) // cs)
    slot = _e2e_slot_size(meta)
    return max(1, (enc_size + slot - 1) // slot) if enc_size > 0 else 1


def _parse_e2ee_meta_form():
    raw = request.form.get('e2ee_meta')
    if not raw:
        return None
    try:
        meta = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return meta if isinstance(meta, dict) and meta else None


def _e2ee_meta_complete(meta):
    if not meta:
        return False
    wk = meta.get('wrapped_key') or {}
    return bool(wk.get('iv') and wk.get('wrapped') and meta.get('enc_name'))


def _format_file_size_str(sz):
    if sz < 1024:
        return f'{sz} B'
    if sz < 1024 ** 2:
        return f'{sz / 1024:.1f} KB'
    if sz < 1024 ** 2 * 1024:
        return f'{sz / (1024 ** 2):.1f} MB'
    if sz < 1024 ** 3 * 1024:
        return f'{sz / (1024 ** 3):.2f} GB'
    return f'{sz / (1024 ** 4):.2f} TB'


def build_client_file_row(file_id, fm_raw=None, username=None):
    """Single file row for sync_all / upload complete (includes vault-decrypted name when possible)."""
    p = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, file_id)))
    if not os.path.isfile(p):
        return None
    fm_raw = fm_raw or {}
    st = os.stat(p)
    mtime_raw = st.st_mtime
    sz = st.st_size
    is_e2ee = bool(fm_raw.get('e2ee'))
    e2ee_meta_row = fm_raw.get('e2ee_meta') or {}
    e2ee_broken = is_e2ee and not _e2ee_meta_complete(e2ee_meta_row)
    name_resolved = False
    display_name = file_id[:8]
    if is_e2ee:
        if SHARED_VAULT and not e2ee_broken:
            dn = decrypt_e2e_display_name(e2ee_meta_row)
            if dn:
                display_name = dn
                name_resolved = True
        if not name_resolved:
            display_name = f'🔒 {file_id[:8]}'
    else:
        enc_name = fm_raw.get('original_name')
        if enc_name:
            try:
                display_name = fernet.decrypt(enc_name.encode('utf-8')).decode('utf-8')
                name_resolved = True
            except Exception:
                display_name = enc_name
    comments = fm_raw.get('comments') or []
    return {
        'id': file_id,
        'name': display_name,
        'size': _format_file_size_str(sz),
        'mtime': time.strftime('%d.%m.%Y %H:%M', time.localtime(mtime_raw)),
        'mtime_raw': mtime_raw,
        'token': encrypt_path('uploads', file_id, username),
        'comments_count': len(comments),
        'e2ee': is_e2ee,
        'e2ee_broken': e2ee_broken,
        'e2ee_meta': e2ee_meta_row if is_e2ee else None,
        'legacy': fm_raw.get('legacy', not is_e2ee),
        'name_resolved': name_resolved,
    }


def _merge_upload_e2ee_meta(state):
    form_meta = _parse_e2ee_meta_form()
    if form_meta:
        state['e2ee_meta'] = form_meta
    return state.get('e2ee_meta') or {}


def _e2e_unwrap_file_key(e2ee_meta):
    wk = e2ee_meta.get('wrapped_key') or {}
    cache_key = (wk.get('iv'), wk.get('wrapped'))
    with _file_key_cache_lock:
        cached = _file_key_cache.get(cache_key)
        if cached is not None:
            return cached
    raw = AESGCM(get_shared_vault_key_bytes()).decrypt(
        _e2e_b64dec(wk.get('iv')),
        _e2e_b64dec(wk.get('wrapped')),
        None,
    )
    with _file_key_cache_lock:
        if len(_file_key_cache) >= _FILE_KEY_CACHE_MAX:
            _file_key_cache.clear()
        _file_key_cache[cache_key] = raw
    return raw


def decrypt_e2e_display_name(e2ee_meta):
    enc = e2ee_meta.get('enc_name')
    if not enc or ':' not in str(enc):
        return None
    ivs, cts = str(enc).split(':', 1)
    pt = AESGCM(get_shared_vault_key_bytes()).decrypt(_e2e_b64dec(ivs), _e2e_b64dec(cts), None)
    return pt.decode('utf-8', errors='replace')


E2EE_STREAM_RANGE_MAX_BYTES = int(
    os.getenv('E2EE_STREAM_RANGE_MAX_BYTES', str(4 * 1024 * 1024 if LAN_MODE else 2 * 1024 * 1024))
)
E2EE_PREVIEW_FULL_MAX_BYTES = int(
    os.getenv('E2EE_PREVIEW_FULL_MAX_BYTES', str(96 * 1024 * 1024 if LAN_MODE else 64 * 1024 * 1024))
)
ARCHIVE_VIEW_MAX_BYTES = int(
    os.getenv('ARCHIVE_VIEW_MAX_BYTES', str(768 * 1024 * 1024 if LAN_MODE else 384 * 1024 * 1024))
)
TORRENT_VIEW_MAX_BYTES = int(os.getenv('TORRENT_VIEW_MAX_BYTES', str(32 * 1024 * 1024)))
TORRENT_TREE_MAX_FILES = int(os.getenv('TORRENT_TREE_MAX_FILES', '5000'))


def _e2e_plain_size(meta, path):
    ps = int(meta.get('plain_size') or 0)
    if ps > 0:
        return ps
    enc_size = os.path.getsize(path)
    cs = int(meta.get('chunk_size') or CHUNK_SIZE_BYTES)
    n = _e2e_total_chunks(meta, enc_size)
    return max(0, (n - 1) * cs + cs)


def _trim_e2e_slot_bytes(enc):
    if not enc:
        return enc
    end = len(enc)
    while end > 28 and enc[end - 1] == 0:
        end -= 1
    return enc[:end]


def _decrypt_e2e_chunk(fh, slot, file_key, idx):
    fh.seek(idx * slot)
    enc = fh.read(slot)
    if not enc or all(b == 0 for b in enc):
        raise ValueError(f'missing chunk {idx}')
    enc = _trim_e2e_slot_bytes(enc)
    if len(enc) < 28:
        raise ValueError(f'missing chunk {idx}')
    return AESGCM(file_key).decrypt(enc[:12], enc[12:], str(idx).encode())


def parse_http_byte_range(range_hdr, total_size, max_chunk_bytes=None):
    """Return (start, end) inclusive for first range spec."""
    cap = max_chunk_bytes or E2EE_STREAM_RANGE_MAX_BYTES
    if total_size <= 0:
        return 0, 0
    default_end = min(total_size - 1, cap - 1)
    if not range_hdr or not str(range_hdr).startswith('bytes='):
        return 0, default_end
    spec = str(range_hdr).split('=', 1)[1].strip().split(',')[0].strip()
    if '-' not in spec:
        return 0, default_end
    a, b = spec.split('-', 1)
    try:
        if a == '':
            suffix = int(b)
            start = max(0, total_size - suffix)
            end = total_size - 1
        elif b == '':
            start = int(a)
            end = min(start + cap - 1, total_size - 1)
        else:
            start = int(a)
            end = min(int(b), total_size - 1)
    except (TypeError, ValueError):
        return 0, default_end
    start = max(0, min(start, total_size - 1))
    end = max(start, min(end, total_size - 1))
    if end - start + 1 > cap:
        end = start + cap - 1
    return start, end


def decrypt_e2e_plain_range(path, e2ee_meta, start, end):
    """Decrypt only plaintext bytes [start, end] inclusive (for HTTP Range streaming)."""
    if not SHARED_VAULT:
        raise ValueError('shared vault disabled')
    meta = e2ee_meta or {}
    plain_size = _e2e_plain_size(meta, path)
    start = max(0, int(start))
    end = int(end)
    if plain_size > 0:
        end = min(end, plain_size - 1)
    if end < start:
        return b'', plain_size
    cs = int(meta.get('chunk_size') or CHUNK_SIZE_BYTES)
    slot = _e2e_slot_size(meta)
    file_key = _e2e_unwrap_file_key(meta)
    i0 = start // cs
    i1 = end // cs
    buf = bytearray()
    with open(path, 'rb') as fh:
        for idx in range(i0, i1 + 1):
            pt = _decrypt_e2e_chunk(fh, slot, file_key, idx)
            base = idx * cs
            seg0 = max(0, start - base)
            seg1 = min(len(pt), end - base + 1)
            buf.extend(pt[seg0:seg1])
    return bytes(buf), plain_size


def decrypt_e2e_file_plain(path, e2ee_meta):
    """Decrypt entire SHARED_VAULT file (downloads)."""
    plain_size = _e2e_plain_size(e2ee_meta or {}, path)
    if plain_size <= 0:
        raise ValueError('unknown plain size')
    return decrypt_e2e_plain_range(path, e2ee_meta, 0, plain_size - 1)[0]


def auth_success_response():
    payload = {'status': 'ok'}
    if SHARED_VAULT:
        payload['shared_vault'] = True
    return jsonify(payload)


def require_upload_access(file_id):
    """Comment/desc/view metadata: owner or any user when SHARED_VAULT."""
    username = session.get('user')
    with db_lock:
        meta = load_db(META_FILE, {})
        fm = meta.get(file_id)
    if fm:
        if not user_can_access_upload(fm, username):
            return jsonify({"status": "error", "msg": "Not found"}), 404
        return None
    path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, file_id)))
    if not is_safe_path(UPLOAD_DIR, path) or not os.path.isfile(path):
        return jsonify({"status": "error", "msg": "Not found"}), 404
    if SHARED_VAULT:
        return None
    return jsonify({"status": "error", "msg": "Not found"}), 404


def require_upload_modify(file_id):
    with db_lock:
        meta = load_db(META_FILE, {})
        fm = meta.get(file_id)
    if not user_can_modify_upload(fm, session.get('user')):
        return jsonify({"status": "error", "msg": "Not found"}), 404
    return None


def require_upload_owner(file_id):
    return require_upload_modify(file_id)


def require_note_modify(note):
    if not note:
        return jsonify({"status": "error", "msg": "Not found"}), 404
    if not user_can_modify_note(note, session.get('user')):
        return jsonify({"status": "error", "msg": "Not found"}), 404
    return None


def require_note_owner(note):
    return require_note_modify(note)


def require_notebook_owner(nb):
    if not nb:
        return jsonify({"status": "error", "msg": "Not found"}), 404
    if not user_can_modify_notebook(nb, session.get('user')):
        return jsonify({"status": "error", "msg": "Forbidden"}), 403
    return None


def is_safe_path(base_dir, path):
    try:
        base = os.path.abspath(base_dir)
        target = os.path.abspath(path)
        if target == base:
            return True
        return os.path.commonpath([base, target]) == base
    except Exception:
        return False

def get_real_ip():
    if TRUSTED_PROXY:
        xff = request.headers.get('X-Forwarded-For', '')
        if xff:
            parts = [p.strip() for p in xff.split(',') if p.strip()]
            if parts:
                return parts[0]
        xr = request.headers.get('X-Real-IP')
        if xr:
            return xr
    return request.remote_addr

def is_private_ip(ip):
    return is_trusted_client_ip(ip)

def lan_rate_exempt():
    return LAN_MODE and is_private_ip(get_real_ip())

def optional_limit(limit_string):
    def decorator(f):
        limited = limiter.limit(limit_string)(f)
        @wraps(f)
        def wrapped(*args, **kwargs):
            if lan_rate_exempt():
                return f(*args, **kwargs)
            return limited(*args, **kwargs)
        return wrapped
    return decorator

def always_limit(limit_string):
    """Rate limit applied even in LAN_MODE (abuse / overload protection)."""
    return limiter.limit(limit_string)

def check_sync_throttle(user):
    if SYNC_MIN_INTERVAL_SEC <= 0:
        return True
    now = time.time()
    with user_last_sync_lock:
        last = user_last_sync.get(user, 0)
        if now - last < SYNC_MIN_INTERVAL_SEC:
            return False
        user_last_sync[user] = now
    return True


def release_sync_throttle(user):
    """Allow immediate retry after a rejected sync (e.g. 429) without waiting full interval."""
    with user_last_sync_lock:
        user_last_sync[user] = 0

def validate_upload_params(chunk_index, total_chunks, encrypted):
    if total_chunks < 1 or total_chunks > MAX_CHUNKS_PER_UPLOAD:
        return 'invalid total_chunks'
    if chunk_index < 0 or chunk_index >= total_chunks:
        return 'invalid chunk_index'
    return None

def get_upload_part_lock(upload_id):
    with _upload_part_locks_guard:
        lock = _upload_part_locks.get(upload_id)
        if lock is None:
            lock = threading.Lock()
            _upload_part_locks[upload_id] = lock
        return lock


def write_upload_chunk_at(temp_path, chunk_offset, file_storage):
    if not os.path.exists(temp_path):
        with open(temp_path, 'wb') as f:
            pass
    with open(temp_path, 'r+b') as out_file:
        acquire_file_lock(out_file.fileno())
        try:
            out_file.seek(chunk_offset)
            bytes_written = 0
            while True:
                chunk = file_storage.read(8192)
                if not chunk:
                    break
                bytes_written += len(chunk)
                if bytes_written > MAX_CHUNK_BODY_BYTES:
                    raise ValueError('chunk too large')
                out_file.write(chunk)
        finally:
            release_file_lock(out_file.fileno())


def merge_upload_received(state, chunk_index):
    received_set = set(
        int(x) for x in state.get('received', []) if str(x).isdigit() or isinstance(x, int)
    )
    received_set.add(int(chunk_index))
    state['received'] = sorted(received_set)
    return received_set


def track_upload_session(user, upload_id):
    now = time.time()
    with user_upload_sessions_lock:
        sessions = user_upload_sessions.setdefault(user, {})
        expired = [k for k, t in sessions.items() if now - t > STALE_PART_MAX_AGE_SEC]
        for k in expired:
            sessions.pop(k, None)
        if upload_id not in sessions and len(sessions) >= MAX_UPLOAD_SESSIONS_PER_USER:
            return False
        sessions[upload_id] = now
    return True

def acquire_upload_chunk_slot():
    global upload_chunks_inflight
    if MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT <= 0:
        return True
    with upload_inflight_lock:
        if upload_chunks_inflight >= MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT:
            return False
        upload_chunks_inflight += 1
    return True

def release_upload_chunk_slot():
    global upload_chunks_inflight
    if MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT <= 0:
        return
    with upload_inflight_lock:
        upload_chunks_inflight = max(0, upload_chunks_inflight - 1)


def _upload_state_file(upload_id):
    safe = re.sub(r'[^a-zA-Z0-9_\-]', '', upload_id or '')
    return os.path.join(UPLOAD_STATE_DIR, f'{safe}.json')


def load_upload_state(upload_id):
    path = _upload_state_file(upload_id)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def save_upload_state(state):
    upload_id = state.get('upload_id')
    if not upload_id:
        return
    path = _upload_state_file(upload_id)
    state['updated'] = time.time()
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(state, f)


def delete_upload_state(upload_id):
    path = _upload_state_file(upload_id)
    try:
        if os.path.isfile(path):
            os.remove(path)
    except OSError:
        pass


def infer_upload_kind(upload_id):
    if not upload_id:
        return 'uploads'
    if upload_id.startswith(('nup_', 'cup_nc_')):
        return 'notes'
    return 'uploads'


def upload_part_path(upload_id, kind=None):
    kind = kind or infer_upload_kind(upload_id)
    base = NOTES_IMG_DIR if kind == 'notes' else UPLOAD_DIR
    path = os.path.normpath(os.path.abspath(os.path.join(base, upload_id + '.part')))
    root = os.path.abspath(base)
    if not path.startswith(root):
        return None
    return path


def upload_vault_for_kind(kind):
    return 'notes' if kind == 'notes' else 'uploads'


def upload_complete_response(state, duplicate=False):
    kind = state.get('kind') or infer_upload_kind(state.get('upload_id', ''))
    file_id = state.get('file_id')
    vault = upload_vault_for_kind(kind)
    payload = {
        'status': 'ok',
        'file_id': file_id,
        'token': encrypt_path(vault, file_id, state.get('owner')),
        'duplicate': duplicate,
    }
    if kind == 'notes':
        payload['ext'] = state.get('ext', '')
    elif file_id:
        with db_lock:
            fm = load_db(META_FILE, {}).get(file_id) or {}
        row = build_client_file_row(file_id, fm, state.get('owner'))
        if row:
            payload['file'] = row
    return jsonify(payload)


def _note_upload_owner_for_file(file_id):
    if not file_id or not re.match(r'^[a-fA-F0-9]+$', file_id):
        return None
    try:
        for fname in os.listdir(UPLOAD_STATE_DIR):
            if not fname.endswith('.json'):
                continue
            st = load_upload_state(fname[:-5])
            if not st or st.get('kind') != 'notes':
                continue
            if st.get('file_id') == file_id and st.get('complete'):
                return st.get('owner')
    except OSError:
        pass
    return None


def _note_file_used_elsewhere(file_id, note_id, notes_db):
    for n in notes_db:
        if note_id and n.get('id') == note_id:
            continue
        if file_id in (n.get('files') or []):
            return True
    return False


def user_may_attach_note_file(file_id, username, note, notes_db=None, users_db=None):
    if not file_id or not username:
        return False
    path = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, file_id)))
    if not is_safe_path(NOTES_IMG_DIR, path) or not os.path.isfile(path):
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    if note and file_id in (note.get('files') or []):
        return True
    if notes_db and _note_file_used_elsewhere(file_id, note.get('id') if note else None, notes_db):
        return False
    uploader = _note_upload_owner_for_file(file_id)
    if not uploader:
        return False
    uploader_canon = resolve_username_case(uploader, users_db) or uploader
    user_canon = resolve_username_case(username, users_db) or username
    return uploader_canon == user_canon


def find_note_by_file_id(file_id, notes_db=None):
    if notes_db is None:
        notes_db = load_db(NOTES_FILE, [])
    for n in notes_db:
        if file_id in (n.get('files') or []):
            return n
    return None


def user_can_access_note_file(file_id, username, users_db=None):
    if SHARED_VAULT:
        return True
    note = find_note_by_file_id(file_id)
    if not note:
        return False
    return user_can_access_note(note, username, users_db)


def mark_upload_complete(state, file_id, ext=None):
    total = int(state.get('total_chunks') or 1)
    state['file_id'] = file_id
    state['complete'] = True
    state.pop('finalizing', None)
    state['received'] = list(range(total))
    if ext is not None:
        state['ext'] = ext
    save_upload_state(state)


def final_upload_path(state):
    file_id = state.get('file_id')
    if not file_id:
        return None
    kind = state.get('kind') or infer_upload_kind(state.get('upload_id', ''))
    base = NOTES_IMG_DIR if kind == 'notes' else UPLOAD_DIR
    path = os.path.normpath(os.path.abspath(os.path.join(base, file_id)))
    root = os.path.abspath(base)
    if not path.startswith(root):
        return None
    return path


def recover_completed_upload_state(state):
    if state.get('complete') and state.get('file_id'):
        return True
    fid = state.get('file_id')
    final_path = final_upload_path(state)
    if not fid or not final_path or not os.path.isfile(final_path):
        return False
    kind = state.get('kind') or infer_upload_kind(state.get('upload_id', ''))
    if kind == 'uploads':
        with db_lock:
            meta = load_db(META_FILE, {})
        if fid not in meta:
            return False
    mark_upload_complete(state, fid, ext=state.get('ext'))
    return True


def touch_user_presence(username, user_active=True):
    now = time.time()
    try:
        pipe = redis_cli.pipeline()
        pipe.zadd('presence:online', {username: now})
        pipe.hset('presence:last_seen', username, str(now))
        if user_active:
            pipe.hset('presence:last_active', username, str(now))
        pipe.zremrangebyscore('presence:online', 0, now - PRESENCE_ONLINE_TTL)
        pipe.execute()
    except Exception:
        global_online_status[username] = now
        if user_active:
            global_last_active[username] = now


def remove_user_presence(username):
    now = time.time()
    try:
        redis_cli.zrem('presence:online', username)
        redis_cli.hset('presence:last_seen', username, str(now))
    except Exception:
        global_online_status.pop(username, None)


def get_presence_snapshot():
    now = time.time()
    online = []
    idle = []
    last_seen = {}
    try:
        redis_cli.zremrangebyscore('presence:online', 0, now - PRESENCE_ONLINE_TTL)
        raw_online = redis_cli.zrangebyscore('presence:online', now - PRESENCE_ONLINE_TTL, '+inf')
        connected = [u.decode('utf-8') if isinstance(u, bytes) else str(u) for u in raw_online]
        last_active = {}
        raw_active = redis_cli.hgetall('presence:last_active')
        for k, v in raw_active.items():
            user = k.decode('utf-8') if isinstance(k, bytes) else str(k)
            try:
                last_active[user] = float(v.decode('utf-8') if isinstance(v, bytes) else v)
            except (TypeError, ValueError):
                pass
        for user in connected:
            la = last_active.get(user, now)
            if now - la >= PRESENCE_IDLE_AFTER:
                idle.append(user)
            else:
                online.append(user)
        raw_seen = redis_cli.hgetall('presence:last_seen')
        for k, v in raw_seen.items():
            user = k.decode('utf-8') if isinstance(k, bytes) else str(k)
            try:
                last_seen[user] = float(v.decode('utf-8') if isinstance(v, bytes) else v)
            except (TypeError, ValueError):
                pass
    except Exception:
        connected = [u for u, t in global_online_status.items() if now - t < PRESENCE_ONLINE_TTL]
        for user in connected:
            la = global_last_active.get(user, global_online_status.get(user, now))
            if now - la >= PRESENCE_IDLE_AFTER:
                idle.append(user)
            else:
                online.append(user)
        last_seen = dict(global_online_status)
    return online, idle, last_seen


_presence_sse_last = 0.0
PRESENCE_SSE_INTERVAL = float(os.getenv('PRESENCE_SSE_INTERVAL', '0.8'))
TYPING_VISIBLE_SEC = float(os.getenv('TYPING_VISIBLE_SEC', '3'))
TYPING_MIN_INTERVAL = float(os.getenv('TYPING_MIN_INTERVAL', '0.35'))


def typing_snapshot_broadcast():
    """Who is typing in each chat (full map — clients hide self)."""
    typing = load_db(TYPING_FILE, {})
    now = time.time()
    out = {}
    for cid, ty in typing.items():
        if not isinstance(ty, dict):
            continue
        users = [u for u, t in ty.items() if now - t < TYPING_VISIBLE_SEC]
        if users:
            out[cid] = users
    return out


def broadcast_presence_sse(force=False):
    """Push online/last_seen to all SSE clients (throttled)."""
    global _presence_sse_last
    now = time.time()
    if not force and (now - _presence_sse_last) < PRESENCE_SSE_INTERVAL:
        return
    _presence_sse_last = now
    online_users, idle_users, last_seen = get_presence_snapshot()
    sse_manager.notify_all(json.dumps({
        'type': 'presence',
        'online': online_users,
        'idle': idle_users,
        'last_seen': last_seen,
    }))


def dm_chat_id(user_a, user_b):
    a, b = sorted([user_a, user_b])
    return f'{a}_{b}'


def chat_target_allowed(target, me, users_db):
    if target == 'global':
        return True
    if target == me:
        return True
    if not target or not re.match(USER_REGEX, target):
        return False
    rec = users_db.get(target)
    if not rec or rec.get('banned'):
        return False
    return True


def msg_hidden_for_user(m, user_id):
    if not m or not user_id:
        return False
    return user_id in (m.get('hiddenFor') or [])


def visible_chat_messages(msgs, user_id):
    if not msgs:
        return []
    return [m for m in msgs if not msg_hidden_for_user(m, user_id)]


def count_chat_unread(chats, user_id, chat_id):
    unread = 0
    for m in visible_chat_messages(chats.get(chat_id, []), user_id):
        if m.get('user') == user_id:
            continue
        read_by = m.get('read_by') or []
        if user_id not in read_by:
            unread += 1
    return unread


def compute_unread_map(chats, user_id, user_list):
    out = {'global': count_chat_unread(chats, user_id, 'global')}
    for peer in user_list:
        if peer == user_id:
            continue
        cid = dm_chat_id(user_id, peer)
        n = count_chat_unread(chats, user_id, cid)
        if n > 0:
            out[peer] = n
    return out


def compute_mention_unread_map(chats, user_id):
    """Unread @mentions visible to the server. DM E2E bodies are opaque here."""
    out = {}
    user_lower = (user_id or '').lower()
    count = 0
    for m in visible_chat_messages(chats.get('global', []), user_id):
        if m.get('user') == user_id:
            continue
        if user_id in (m.get('read_by') or []):
            continue
        text = m.get('text') or ''
        if text.startswith('gAAAA'):
            try:
                text = fernet.decrypt(text.encode('utf-8')).decode('utf-8')
            except Exception:
                text = ''
        mentions = [x.lower() for x in re.findall(r'@([a-zA-Z0-9_\-]+)', text)]
        if 'everyone' in mentions or user_lower in mentions:
            count += 1
    if count:
        out['global'] = count
    return out


def _last_msg_preview_row(m, decrypt_global=False, users_db=None):
    if not m or not isinstance(m, dict):
        return None
    if message_author_banned(m, users_db):
        return {
            'id': m.get('id'),
            'user': m.get('user') or '',
            'ts': m.get('ts') or 0,
            'edited': bool(m.get('edited')),
            'author_banned': True,
            'text': '',
        }
    text = (m.get('text') or '').strip()
    e2ee = m.get('e2ee')
    row = {
        'id': m.get('id'),
        'user': m.get('user') or '',
        'ts': m.get('ts') or 0,
        'edited': bool(m.get('edited')),
    }
    if e2ee:
        # Don't ship huge encrypted blobs (GIF stickers etc.) in chat-list previews
        try:
            e2ee_size = len(json.dumps(e2ee))
        except Exception:
            e2ee_size = 1 << 30
        if e2ee_size <= 65536:
            row['e2ee'] = e2ee
        row['text'] = ''
        return row
    if decrypt_global and text:
        try:
            text = fernet.decrypt(text.encode('utf-8')).decode('utf-8')
        except Exception:
            pass
    row['text'] = (text or '')[:800]
    return row


def compute_last_previews(chats, user_id, user_list, users_db=None):
    out = {}
    g_msgs = visible_chat_messages(chats.get('global') or [], user_id)
    if g_msgs:
        row = _last_msg_preview_row(g_msgs[-1], decrypt_global=True, users_db=users_db)
        if row:
            out['global'] = row
    for peer in user_list:
        if peer == user_id:
            cid = dm_chat_id(user_id, user_id)
            key = user_id
        else:
            cid = dm_chat_id(user_id, peer)
            key = peer
        msgs = visible_chat_messages(chats.get(cid) or [], user_id)
        if not msgs:
            continue
        row = _last_msg_preview_row(msgs[-1], users_db=users_db)
        if row:
            out[key] = row
    return out


def purge_call_signal_queues(*usernames):
    for username in usernames:
        if not username:
            continue
        try:
            redis_cli.delete(f'call:queue:{username}')
        except Exception:
            pass


def drain_call_signals(username, limit=20):
    signals = []
    key = f'call:queue:{username}'
    try:
        for _ in range(limit):
            raw = redis_cli.lpop(key)
            if not raw:
                break
            if isinstance(raw, bytes):
                raw = raw.decode('utf-8')
            signals.append(json.loads(raw))
    except Exception:
        pass
    return signals


_global_call_participants = {}
_global_call_lock = threading.RLock()


def global_call_snapshot():
    with _global_call_lock:
        participants = sorted(_global_call_participants.keys())
    return {'active': len(participants) > 0, 'participants': participants}


def broadcast_global_call_state():
    sse_manager.notify_all({'type': 'global_call', 'state': global_call_snapshot()})


def drain_global_call_signals(username, limit=40):
    signals = []
    key = f'global_call:queue:{username}'
    try:
        for _ in range(limit):
            raw = redis_cli.lpop(key)
            if not raw:
                break
            if isinstance(raw, bytes):
                raw = raw.decode('utf-8')
            signals.append(json.loads(raw))
    except Exception:
        pass
    return signals


def enqueue_global_call_signal(target, payload):
    try:
        redis_cli.lpush(f'global_call:queue:{target}', json.dumps(payload))
        redis_cli.ltrim(f'global_call:queue:{target}', 0, 79)
        redis_cli.expire(f'global_call:queue:{target}', 300)
    except Exception:
        pass


def chunk_stride(encrypted=False):
    return ENCRYPTED_CHUNK_SLOT if encrypted else CHUNK_SIZE_BYTES

def get_cert_fingerprint():
    """SHA-256 of DER certificate."""
    try:
        with open(CERT_PATH, 'rb') as cf:
            cert = crypto.load_certificate(crypto.FILETYPE_PEM, cf.read())
        der = crypto.dump_certificate(crypto.FILETYPE_ASN1, cert)
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return None

def load_db(path, default_val):
    with _db_cache_lock:
        if path in _db_cache:
            import copy
            return copy.deepcopy(_db_cache[path])
    with db_lock:
        if not os.path.exists(path):
            return default_val
        try:
            with open(path, 'rb') as f:
                enc_data = f.read()
                if not enc_data:
                    return default_val
                data = json.loads(fernet.decrypt(enc_data).decode('utf-8'))
                with _db_cache_lock:
                    import copy
                    _db_cache[path] = copy.deepcopy(data)
                return data
        except Exception as e:
            app.logger.error(f"DB Load Error ({path}): {e}")
            return default_val

def save_db(path, data):
    with _db_cache_lock:
        import copy
        _db_cache[path] = copy.deepcopy(data)
    with db_lock:
        temp_path = path + ".tmp"
        retries = 5
        for attempt in range(retries):
            try:
                with open(temp_path, 'wb') as f:
                    raw_bytes = json.dumps(data, ensure_ascii=False).encode('utf-8')
                    f.write(fernet.encrypt(raw_bytes))
                os.replace(temp_path, path)
                break
            except PermissionError as e:
                import time
                if attempt < retries - 1:
                    time.sleep(0.05)
                else:
                    app.logger.error(f"DB Save Error ({path}) after {retries} retries: {e}")
                    if os.path.exists(temp_path):
                        try: os.remove(temp_path)
                        except: pass
                    raise e
            except Exception as e:
                app.logger.error(f"DB Save Error ({path}): {e}")
                if os.path.exists(temp_path):
                    try: os.remove(temp_path)
                    except: pass
                raise e

if not os.path.exists(INVITES_FILE):
    save_db(INVITES_FILE, [])

if not os.path.exists(CHAT_FILE):
    save_db(CHAT_FILE, {"global": []})

if not os.path.exists(KEYS_FILE):
    save_db(KEYS_FILE, {})

if not os.path.exists(TYPING_FILE):
    save_db(TYPING_FILE, {})

def encrypt_path(folder, name, username=None):
    payload = {"f": folder, "n": name}
    if username:
        payload["u"] = username
    return serializer.dumps(payload)


def decrypt_path_payload(token, max_age=None):
    if isinstance(token, str):
        token = token.strip('"\' \t')
    return serializer.loads(token, max_age=max_age)


def decrypt_path(token, max_age=None):
    data = decrypt_path_payload(token, max_age=max_age)
    if isinstance(data, dict):
        return f"{data['f']}:{data['n']}"
    return data


def sanitize_chat_file_token(token, username):
    """Return token only if the user may access the referenced file."""
    if not token or not isinstance(token, str):
        return None
    token = token.strip()
    if not token:
        return None
    try:
        raw = resolve_file_token(token)
        folder, name = raw.split(':', 1)
        if folder == 'uploads':
            fm = load_db(META_FILE, {}).get(name)
            if not fm or not user_can_access_upload(fm, username):
                return None
        elif folder == 'notes':
            if not user_can_access_note_file(name, username):
                return None
        elif folder == 'stickers':
            if not re.fullmatch(r'[0-9a-f]{32}\.(gif|webp|png|jpg|jpeg)', name or '', re.I):
                return None
        else:
            return None
        return token
    except HTTPException:
        return None


def assert_file_token_session(data):
    """Reject tokens issued to another user (skipped in SHARED_VAULT)."""
    if SHARED_VAULT or not isinstance(data, dict):
        return
    owner = data.get('u')
    if not owner:
        return
    user = session.get('user')
    if not user:
        abort(403)
    users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(user, users_db) or user
    if owner_canon != user_canon:
        abort(404)

def decrypt_fresh_file_token(token):
    """Decode a file token and reject expired values instead of refreshing them."""
    try:
        data = decrypt_path_payload(token, max_age=FILE_TOKEN_MAX_AGE)
        assert_file_token_session(data)
        if isinstance(data, dict):
            return f"{data['f']}:{data['n']}"
        return data
    except SignatureExpired:
        abort(403)
    except BadSignature:
        abort(403)


def resolve_file_token(token, *, allow_expired=True):
    """Decode a signed file token from chat/history URLs; ACL checked after decode.

    File tokens are intentionally permanent: a token stays valid as long as its
    signature verifies (i.e. until the server secret key rotates). Tokens are
    embedded in stored chat history, so they must not 'burn out' over time.
    """
    if isinstance(token, str):
        token = token.strip('"\' \t')

    def _decode(max_age):
        data = decrypt_path_payload(token, max_age=max_age)
        assert_file_token_session(data)
        if isinstance(data, dict):
            return f"{data['f']}:{data['n']}"
        return data

    try:
        # max_age=None -> no expiry check; valid while the signature holds.
        return _decode(None)
    except SignatureExpired:
        if not allow_expired:
            abort(410)
        try:
            return _decode(None)
        except (BadSignature, ValueError, TypeError):
            abort(404)
    except BadSignature:
        abort(404)
    except (ValueError, TypeError):
        abort(404)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        err = validate_session_account()
        if err:
            return err
        return f(*args, **kwargs)
    return decorated_function

@app.before_request
def csrf_protect():
    try:
        g.csp_nonce = secrets.token_urlsafe(16)
    except Exception:
        g.csp_nonce = None

    if request.method in ['POST', 'DELETE']:
        token = request.headers.get('X-CSRF-Token')
        if not token or token != session.get('csrf_token'):
            abort(403)


@app.before_request
def touch_active_session_registry():
    if 'user' not in session or 'fp' not in session:
        return
    try:
        if session['fp'] != get_client_fingerprint():
            return
        if 'sid' not in session:
            session['sid'] = secrets.token_urlsafe(16)
            register_user_session(session['user'], session['sid'])
        else:
            touch_user_session_registry(session['user'], session['sid'])
    except Exception:
        pass


@app.context_processor
def inject_csp_nonce():
    try:
        nonce = g.csp_nonce
    except Exception:
        nonce = None
    return {'csp_nonce': nonce}

@app.after_request
def add_security_headers(response):
    response.headers['Access-Control-Allow-Origin'] = 'null'
    if request.path.startswith('/v/'):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Server'] = 'ZipZapper-Vault'

    if request.path.startswith('/zip_'):
        response.headers['Content-Security-Policy'] = "default-src 'none'; media-src 'self'; style-src 'self'; sandbox"
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    else:
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://unpkg.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self';"
    return response

def print_console_help():
    print("\n" + "="*45)
    print(" ZipZapper server ready")
    print("="*45)
    print(" Команды:")
    print("  help                 — Показать меню")
    print("  gen                  — Создать инвайт-код")
    print("  ban [user] [причина] — Бан + выход из сессии")
    print("  unban [user]         — Снять бан")
    print("  mute [user] [время] [причина] — Мут в общем чате (5s, 10m, 1h, 2d)")
    print("  unmute [user]        — Снять мут")
    print("  admin [user]         — Выдать права админа на сайте")
    print("  unadmin [user]       — Снять права админа")
    print("  deluser [user]       — Удалить аккаунт и всю историю (без восстановления)")
    print("  wipe                 — Полная очистка (данные, TLS, Redis) + перезапуск")
    print("  exit                 — Выход")
    print("="*45 + "\n")

def handle_remove_error(func, path, exc_info):
    try:
        os.chmod(path, 0o777)
        func(path)
    except Exception:
        pass

CONSOLE_PROMPT = '> '


def console_manager():
    # Wait until Flask/Werkzeug finished synchronous startup prints on the main thread.
    time.sleep(1.0)
    while True:
        try:
            try: raw_input = input(CONSOLE_PROMPT)
            except (EOFError, KeyboardInterrupt):
                os._exit(0)
                
            cmd_line = raw_input.strip().split()
            if not cmd_line:
                continue
            cmd = cmd_line[0].lower()
            
            if cmd == 'help':
                print_console_help()
                
            elif cmd == 'gen':
                with db_lock:
                    invites = load_db(INVITES_FILE, [])
                    new_code = f"INV-{secrets.token_hex(12).upper()}"
                    invites.append(new_code)
                    save_db(INVITES_FILE, invites)
                print(f"[УСПЕХ]: Сгенерирован инвайт: {new_code}")
                
            elif cmd == 'ban' and len(cmd_line) > 1:
                user_to_ban = cmd_line[1]
                ban_reason = ' '.join(cmd_line[2:]).strip() or 'Нарушение правил'
                if not re.match(USER_REGEX, user_to_ban):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_ban in users:
                        users[user_to_ban]['banned'] = True
                        users[user_to_ban]['ban_reason'] = ban_reason[:500]
                        save_db(USERS_FILE, users)
                        sse_manager.notify_user(user_to_ban, {"type": "logout", "reason": "banned", "ban_reason": ban_reason[:300]})
                        sse_manager.notify_all()
                        print(f"[БАН]: {user_to_ban} — {ban_reason}")
                    else:
                        print(f"[ОШИБКА]: Пользователь {user_to_ban} не найден.")
                    
            elif cmd == 'unban' and len(cmd_line) > 1:
                user_to_unban = cmd_line[1]
                if not re.match(USER_REGEX, user_to_unban):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_unban in users:
                        users[user_to_unban]['banned'] = False
                        users[user_to_unban]['ban_reason'] = ''
                        save_db(USERS_FILE, users)
                        sse_manager.notify_all()
                        print(f"[РАЗБАН]: Пользователь {user_to_unban} разблокирован.")
                    else:
                        print(f"[ОШИБКА]: Пользователь {user_to_unban} не найден.")

            elif cmd == 'admin' and len(cmd_line) > 1:
                user_to_admin = cmd_line[1]
                if not re.match(USER_REGEX, user_to_admin):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_admin in users:
                        users[user_to_admin]['is_admin'] = True
                        save_db(USERS_FILE, users)
                        sse_manager.notify_all()
                        print(f"[АДМИН]: {user_to_admin} — полный доступ к файлам, заметкам и чату.")
                    else:
                        print(f"[ОШИБКА]: Пользователь {user_to_admin} не найден.")

            elif cmd == 'unadmin' and len(cmd_line) > 1:
                user_to_unadmin = cmd_line[1]
                if not re.match(USER_REGEX, user_to_unadmin):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_unadmin in users:
                        users[user_to_unadmin]['is_admin'] = False
                        save_db(USERS_FILE, users)
                        sse_manager.notify_all()
                        print(f"[АДМИН]: Права сняты с {user_to_unadmin}.")
                    else:
                        print(f"[ОШИБКА]: Пользователь {user_to_unadmin} не найден.")

            elif cmd == 'deluser' and len(cmd_line) > 1:
                user_to_del = cmd_line[1]
                if not re.match(USER_REGEX, user_to_del):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_del in users:
                        del users[user_to_del]
                        save_db(USERS_FILE, users)
                purge_user_data(user_to_del)
                sse_manager.notify_user(user_to_del, {"type": "logout", "reason": "deleted"})
                sse_manager.notify_all()
                print(f"[УДАЛЕНО]: Аккаунт {user_to_del} и вся история стёрты безвозвратно.")

            elif cmd == 'mute' and len(cmd_line) > 2:
                user_to_mute = cmd_line[1]
                dur_sec = parse_admin_duration(cmd_line[2])
                mute_reason = ' '.join(cmd_line[3:]).strip() or 'Модерация'
                if not re.match(USER_REGEX, user_to_mute):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                if not dur_sec:
                    print("[ОШИБКА]: Время: 5s, 10m, 1h, 2d")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_mute in users:
                        until = time.time() + dur_sec
                        users[user_to_mute]['muted_until'] = until
                        users[user_to_mute]['mute_reason'] = mute_reason[:500]
                        save_db(USERS_FILE, users)
                        sse_manager.notify_user(user_to_mute, {"type": "moderation", "my_mod": my_moderation_state(users[user_to_mute])})
                        sse_manager.notify_all()
                        print(f"[МУТ]: {user_to_mute} на {format_duration_human(dur_sec)} — {mute_reason}")
                    else:
                        print(f"[ОШИБКА]: Пользователь {user_to_mute} не найден.")

            elif cmd == 'unmute' and len(cmd_line) > 1:
                user_to_unmute = cmd_line[1]
                if not re.match(USER_REGEX, user_to_unmute):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    if user_to_unmute in users:
                        users[user_to_unmute]['muted_until'] = 0
                        users[user_to_unmute]['mute_reason'] = ''
                        save_db(USERS_FILE, users)
                        sse_manager.notify_user(user_to_unmute, {"type": "moderation", "my_mod": my_moderation_state(users[user_to_unmute])})
                        sse_manager.notify_all()
                        print(f"[РАЗМУТ]: {user_to_unmute}")
                    else:
                        print(f"[ОШИБКА]: Пользователь {user_to_unmute} не найден.")

            elif cmd == 'wipe':
                if input(f"{CONSOLE_PROMPT}⚠️ ПОЛНАЯ очистка (данные, TLS, Redis)? Введите YES: ") == 'YES':
                    perform_total_wipe()
                else:
                    print("[ОТМЕНА] Операция отменена.")
                
            elif cmd == 'exit':
                print("[ВЫХОД]: Остановка сервера ZipZapper...")
                os._exit(0)
            else:
                print("[ОШИБКА]: Неизвестная команда или не хватает аргументов. Введите help.")
        except Exception as e:
            app.logger.error(f"Console Manager Error: {e}")
            print(f"[КРИТ В КОНСОЛИ]: {e}")

def regular_trash_cleanup():
    part_scan_counter = 0
    while True:
        try:
            now = time.time()
            with login_lock:
                expired_ips = []
                for ip, data in failed_logins.items():
                    if data['lock_until'] > 0 and data['lock_until'] < now:
                        expired_ips.append(ip)
                    elif data['lock_until'] == 0 and (now - data.get('last_attempt', now)) > 300:
                        expired_ips.append(ip)
                for ip in expired_ips:
                    del failed_logins[ip]

            with db_lock:
                ghost_bin = load_db(GHOST_BIN_FILE, [])
                if ghost_bin:
                    updated_bin = []
                    for file_info in ghost_bin:
                        path = file_info.get('path')
                        if os.path.exists(path):
                            try:
                                os.remove(path)
                            except Exception as e:
                                app.logger.error(f"Ghost Bin Delete Error ({path}): {e}")
                                updated_bin.append(file_info)
                    if len(updated_bin) != len(ghost_bin):
                        save_db(GHOST_BIN_FILE, updated_bin)
            
            part_scan_counter += 1
            if part_scan_counter >= 60:
                part_scan_counter = 0
                for folder in [UPLOAD_DIR, NOTES_IMG_DIR]:
                    if os.path.exists(folder):
                        for f_name in os.listdir(folder):
                            if f_name.endswith('.part'):
                                part_path = os.path.join(folder, f_name)
                                if os.path.isfile(part_path):
                                    if now - os.path.getmtime(part_path) > 3600:
                                        try: os.remove(part_path)
                                        except Exception as e:
                                            app.logger.error(f"Part Clean Error ({part_path}): {e}")
                if os.path.isdir(UPLOAD_STATE_DIR):
                    for f_name in os.listdir(UPLOAD_STATE_DIR):
                        if not f_name.endswith('.json'):
                            continue
                        state_path = os.path.join(UPLOAD_STATE_DIR, f_name)
                        try:
                            with open(state_path, 'r', encoding='utf-8') as sf:
                                st = json.load(sf)
                        except Exception:
                            try:
                                os.remove(state_path)
                            except OSError:
                                pass
                            continue
                        updated = float(st.get('updated') or 0)
                        upload_id = st.get('upload_id') or f_name[:-5]
                        kind = st.get('kind') or infer_upload_kind(upload_id)
                        if st.get('complete'):
                            if now - updated > UPLOAD_STATE_COMPLETE_TTL_SEC:
                                delete_upload_state(upload_id)
                        elif now - updated > STALE_PART_MAX_AGE_SEC:
                            delete_upload_state(upload_id)
                            part_path = upload_part_path(upload_id, kind)
                            if part_path and os.path.isfile(part_path):
                                try:
                                    os.remove(part_path)
                                except OSError as e:
                                    app.logger.error(f"Stale state part clean ({part_path}): {e}")
        except Exception as e:
            app.logger.error(f"Trash Cleanup Error: {e}")
        time.sleep(5)

def video_preview_cache_path(file_id):
    return os.path.join(VIDEO_PREVIEWS_DIR, file_id + ".preview.jpg")


_preview_locks_guard = threading.Lock()
_preview_locks = {}


def _preview_lock_for(file_id):
    with _preview_locks_guard:
        lock = _preview_locks.get(file_id)
        if lock is None:
            lock = threading.Lock()
            _preview_locks[file_id] = lock
        return lock


def generate_video_preview_once(file_id, build_fn):
    """Build preview JPEG at most once per file_id (global, not per user/session)."""
    preview_path = video_preview_cache_path(file_id)
    if os.path.exists(preview_path):
        return preview_path
    lock = _preview_lock_for(file_id)
    with lock:
        if os.path.exists(preview_path):
            return preview_path
        try:
            build_fn()
        except Exception as e:
            app.logger.error(f"Video preview build error ({file_id}): {e}")
    return preview_path if os.path.exists(preview_path) else None


def schedule_video_preview_once(file_id, build_fn):
    if os.path.exists(video_preview_cache_path(file_id)):
        return
    threading.Thread(
        target=lambda: generate_video_preview_once(file_id, build_fn),
        daemon=True,
    ).start()


def _probe_webm_duration_scan(file_path):
    """Read WebM/Matroska Duration element from file bytes (voice messages)."""
    try:
        import struct
        with open(file_path, 'rb') as f:
            data = f.read()
        for i in range(max(0, len(data) - 11)):
            if data[i] != 0x44 or data[i + 1] != 0x89:
                continue
            if data[i + 2] == 0x88 and i + 11 <= len(data):
                dur = struct.unpack('>d', data[i + 3:i + 11])[0]
                if 0 < dur < 86400:
                    return dur
            if data[i + 2] == 0x84 and i + 7 <= len(data):
                dur = struct.unpack('>f', data[i + 3:i + 7])[0]
                if 0 < dur < 86400:
                    return dur
    except Exception as e:
        app.logger.debug(f"_probe_webm_duration_scan({file_path}): {e}")
    return None


def probe_upload_audio_duration(file_path):
    """Return audio duration in seconds, or None."""
    if not file_path or not os.path.isfile(file_path):
        return None
    ext = os.path.splitext(file_path)[1].lower()
    try:
        if ext in ('.webm', '.mkv'):
            dur = _probe_webm_duration_scan(file_path)
            if dur:
                return dur
        if ext == '.wav':
            import wave
            with wave.open(file_path, 'rb') as w:
                rate = w.getframerate()
                frames = w.getnframes()
                if rate > 0 and frames > 0:
                    return frames / float(rate)
        if ext in ('.webm', '.mp4', '.m4a', '.mkv', '.avi', '.mov', '.ogg', '.mp3', '.aac', '.flac'):
            import cv2
            cap = cv2.VideoCapture(file_path)
            try:
                if cap.isOpened():
                    fps = float(cap.get(cv2.CAP_PROP_FPS) or 0)
                    count = float(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
                    if fps > 1e-3 and count > 0:
                        dur = count / fps
                        if 0 < dur < 86400:
                            return dur
            finally:
                cap.release()
    except Exception as e:
        app.logger.debug(f"probe_upload_audio_duration({file_path}): {e}")
    return None


def _probe_e2ee_audio_duration(file_id, enc_path, e2ee_meta):
    tmp_path = None
    try:
        plain_size = _e2e_plain_size(e2ee_meta, enc_path)
        if plain_size <= 0 or plain_size > 64 * 1024 * 1024:
            return
        plain = decrypt_e2e_file_plain(enc_path, e2ee_meta)
        ext = '.bin'
        display = decrypt_e2e_display_name(e2ee_meta) or ''
        if display and '.' in display:
            ext = os.path.splitext(display)[1].lower() or ext
        fd, tmp_path = tempfile.mkstemp(suffix=ext)
        try:
            os.write(fd, plain)
        finally:
            os.close(fd)
        dur = probe_upload_audio_duration(tmp_path)
        if not dur or dur <= 0:
            return
        with db_lock:
            meta = load_db(META_FILE, {})
            entry = meta.get(file_id)
            if not entry:
                return
            entry['media_duration_sec'] = round(float(dur), 2)
            save_db(META_FILE, meta)
    except Exception as e:
        app.logger.debug(f"_probe_e2ee_audio_duration({file_id}): {e}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def schedule_audio_duration_probe(file_id, file_path, e2ee_meta=None):
    ext = os.path.splitext(file_path)[1].lower()
    audio_exts = ('.mp3', '.wav', '.ogg', '.m4a', '.webm', '.flac', '.aac', '.opus')
    if ext not in audio_exts:
        return
    if e2ee_meta:
        threading.Thread(
            target=lambda: _probe_e2ee_audio_duration(file_id, file_path, e2ee_meta),
            daemon=True,
        ).start()
        return
    dur = probe_upload_audio_duration(file_path)
    if not dur or dur <= 0:
        return
    with db_lock:
        meta = load_db(META_FILE, {})
        entry = meta.get(file_id)
        if not entry:
            return
        entry['media_duration_sec'] = round(float(dur), 2)
        save_db(META_FILE, meta)


def probe_upload_media_dimensions(file_path):
    """Return (width, height) for image/video uploads, or (None, None)."""
    if not file_path or not os.path.isfile(file_path):
        return None, None
    ext = os.path.splitext(file_path)[1].lower()
    try:
        if ext in ('.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp'):
            from PIL import Image
            with Image.open(file_path) as im:
                w, h = im.size
                if w > 0 and h > 0:
                    return int(w), int(h)
        if ext in ('.mp4', '.webm', '.mkv', '.avi', '.mov', '.m4v'):
            import cv2
            cam = cv2.VideoCapture(file_path)
            try:
                w = int(cam.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
                h = int(cam.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
                if w > 0 and h > 0:
                    return w, h
            finally:
                cam.release()
    except Exception as e:
        app.logger.debug(f"probe_upload_media_dimensions({file_path}): {e}")
    return None, None


def _probe_e2ee_media_dimensions(file_id, enc_path, e2ee_meta):
    tmp_path = None
    try:
        plain_size = _e2e_plain_size(e2ee_meta, enc_path)
        if plain_size <= 0 or plain_size > 32 * 1024 * 1024:
            return
        plain = decrypt_e2e_file_plain(enc_path, e2ee_meta)
        ext = '.bin'
        display = decrypt_e2e_display_name(e2ee_meta) or ''
        if display and '.' in display:
            ext = os.path.splitext(display)[1].lower() or ext
        fd, tmp_path = tempfile.mkstemp(suffix=ext)
        try:
            os.write(fd, plain)
        finally:
            os.close(fd)
        mw, mh = probe_upload_media_dimensions(tmp_path)
        if not mw or not mh:
            return
        with db_lock:
            meta = load_db(META_FILE, {})
            entry = meta.get(file_id)
            if not entry:
                return
            entry['media_w'] = mw
            entry['media_h'] = mh
            save_db(META_FILE, meta)
    except Exception as e:
        app.logger.debug(f"_probe_e2ee_media_dimensions({file_id}): {e}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def schedule_media_dimensions_probe(file_id, file_path, e2ee_meta=None):
    ext = os.path.splitext(file_path)[1].lower()
    media_exts = ('.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.mp4', '.webm', '.mkv', '.avi', '.mov', '.m4v')
    if ext not in media_exts:
        return
    if e2ee_meta:
        threading.Thread(
            target=lambda: _probe_e2ee_media_dimensions(file_id, file_path, e2ee_meta),
            daemon=True,
        ).start()
        return
    mw, mh = probe_upload_media_dimensions(file_path)
    if not mw or not mh:
        return
    with db_lock:
        meta = load_db(META_FILE, {})
        entry = meta.get(file_id)
        if not entry:
            return
        entry['media_w'] = mw
        entry['media_h'] = mh
        save_db(META_FILE, meta)


def _write_video_preview_frame(preview_path, readable_path):
    cam = None
    try:
        cam = cv2.VideoCapture(readable_path)
        success, frame = cam.read()
        if success:
            cv2.imwrite(preview_path, frame, [int(cv2.IMWRITE_JPEG_QUALITY), 70])
    except Exception as e:
        app.logger.error(f"Video preview generation error ({readable_path}): {e}")
    finally:
        if cam is not None:
            cam.release()
    return preview_path if os.path.exists(preview_path) else None


def _build_plain_video_preview(file_id, video_path):
    _write_video_preview_frame(video_preview_cache_path(file_id), video_path)


def get_video_preview_path(video_path):
    file_id = os.path.basename(video_path)
    return generate_video_preview_once(file_id, lambda: _build_plain_video_preview(file_id, video_path))


E2EE_THUMB_MAX_PLAIN_BYTES = int(
    os.getenv('E2EE_THUMB_MAX_PLAIN_BYTES', str(96 * 1024 * 1024))
)


def _build_e2ee_video_preview(file_id, enc_path, e2ee_meta):
    preview_path = video_preview_cache_path(file_id)
    tmp_path = None
    try:
        plain_size = _e2e_plain_size(e2ee_meta, enc_path)
        if plain_size <= 0 or plain_size > E2EE_THUMB_MAX_PLAIN_BYTES:
            return
        plain = decrypt_e2e_file_plain(enc_path, e2ee_meta)
        fd, tmp_path = tempfile.mkstemp(suffix='.mp4')
        try:
            os.write(fd, plain)
        finally:
            os.close(fd)
        _write_video_preview_frame(preview_path, tmp_path)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def ensure_e2ee_video_preview(file_id, enc_path, e2ee_meta):
    return generate_video_preview_once(
        file_id,
        lambda: _build_e2ee_video_preview(file_id, enc_path, e2ee_meta),
    )


def send_cached_video_preview(file_id):
    preview_path = video_preview_cache_path(file_id)
    if preview_path and os.path.exists(preview_path):
        r = send_from_directory(os.path.dirname(preview_path), os.path.basename(preview_path), mimetype='image/jpeg')
        r.headers.update({"Cache-Control": "public, max-age=86400"})
        return r
    return None


def resolve_video_thumb_response(file_id, build_fn=None, wait_seconds=18.0):
    """Serve cached thumb or build once; concurrent callers wait on the same file lock."""
    cached = send_cached_video_preview(file_id)
    if cached:
        return cached
    if build_fn:
        generate_video_preview_once(file_id, build_fn)
        cached = send_cached_video_preview(file_id)
        if cached:
            return cached
    deadline = time.time() + max(0.0, float(wait_seconds))
    while time.time() < deadline:
        cached = send_cached_video_preview(file_id)
        if cached:
            return cached
        time.sleep(0.12)
    return None


def safe_delete_file_and_preview(path):
    base_name = os.path.basename(path)
    preview_path = video_preview_cache_path(base_name)
    paths_to_delete = [path, preview_path]
    with db_lock:
        ghost_bin = load_db(GHOST_BIN_FILE, [])
        original_len = len(ghost_bin)
        for p in paths_to_delete:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    if not any(os.path.normpath(x.get('path')) == os.path.normpath(p) for x in ghost_bin if x.get('path')):
                        ghost_bin.append({'path': p, 'time': int(time.time())})
        if len(ghost_bin) > original_len:
            save_db(GHOST_BIN_FILE, ghost_bin)

@app.route('/')
def index():
    host = request.host.split(':')[0]
    site_root = SITES.get(host)
    if site_root:
        index_path = os.path.join(site_root, 'index.html')
        if os.path.exists(index_path):
            return send_file(index_path)

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    if 'user' not in session:
        return render_template('login.html')

    users = load_db(USERS_FILE, {})
    username = session['user']
    if username not in users or users.get(username, {}).get('banned'):
        session.clear()
        return render_template('login.html')

    return render_template('index.html')

@app.route('/chat')
def chat():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    if 'user' not in session:
        return redirect(url_for('index'))
    users = load_db(USERS_FILE, {})
    if session['user'] not in users or users[session['user']].get('banned'):
        session.clear()
        return redirect(url_for('index'))
    return render_template('chat.html')


@app.route('/api/csrf_token', methods=['GET'])
@login_required
def get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return jsonify({'csrf_token': session['csrf_token']})


def build_webrtc_ice_servers(include_turn=False):
    # Requirement: RTCPeerConnection is created with iceServers: [] (empty array) - no STUN/TURN, only LAN.
    return []
    turn_url = os.getenv('WEBRTC_TURN_URL', '').strip()
    if turn_url:
        turn_entry = {'urls': turn_url}
        turn_user = os.getenv('WEBRTC_TURN_USER', '').strip()
        turn_cred = os.getenv('WEBRTC_TURN_CRED', '').strip()
        if turn_user:
            turn_entry['username'] = turn_user
        if turn_cred:
            turn_entry['credential'] = turn_cred
        servers.append(turn_entry)
    extra = os.getenv('WEBRTC_STUN_URLS', '').strip()
    if extra:
        for u in extra.split(','):
            u = u.strip()
            if u:
                servers.append({'urls': u})
    return servers


@app.route('/api/auth/policy')
@always_limit('120 per minute')
def api_auth_policy():
    return jsonify(auth_password_policy())


@app.route('/api/hub/identity')
@always_limit("120 per minute")
def api_hub_identity():
    return jsonify(build_hub_identity())


@app.route('/api/config')
def api_config():
    err = validate_session_account()
    base = {
        'lan_mode': LAN_MODE,
        'e2ee_required': E2EE_REQUIRED,
        'shared_vault': SHARED_VAULT,
        'vault_fp': shared_vault_key_fingerprint() if SHARED_VAULT else None,
        'brand': 'ZipZapper',
        'hub': build_hub_identity(),
        'webrtc_ice': build_webrtc_ice_servers(include_turn=not err),
    }
    if err:
        return jsonify(base)
    return jsonify({
        **base,
        'chunk_size_mb': CHUNK_SIZE_MB,
        'chunk_size_bytes': CHUNK_SIZE_BYTES,
        'encrypted_chunk_slot': ENCRYPTED_CHUNK_SLOT,
        'parallel_uploads': PARALLEL_UPLOADS,
        'mobile_chunk_size_bytes': MOBILE_CHUNK_SIZE_MB * 1024 * 1024,
        'mobile_parallel_uploads': MOBILE_PARALLEL_UPLOADS,
        'stream_buffer_kb': STREAM_BUFFER_SIZE // 1024,
        'max_sse_per_user': MAX_SSE_PER_USER,
        'sync_min_interval_ms': int(SYNC_MIN_INTERVAL_SEC * 1000),
        'sync_throttle_disabled': SYNC_MIN_INTERVAL_SEC <= 0,
        'upload_chunks_unlimited': MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT <= 0,
        'max_sync_files': MAX_SYNC_FILES_RETURN,
        'max_chat_history_chunk': MAX_CHAT_HISTORY_LIMIT,
        'max_parallel_uploads': PARALLEL_UPLOADS,
        'max_upload_sessions': MAX_UPLOAD_SESSIONS_PER_USER,
        'max_chat_text_len': MAX_CHAT_TEXT_LEN,
        'max_comment_len': MAX_COMMENT_LEN,
        'username_max_len': USERNAME_MAX_LEN,
        'password_min_len': PASSWORD_MIN_LEN,
        'password_max_len': PASSWORD_MAX_LEN,
        'webrtc_ice': build_webrtc_ice_servers(include_turn=True),
    })


@app.route('/api/crypto/vault_key', methods=['GET'])
@login_required
def api_vault_key():
    if not SHARED_VAULT:
        return jsonify({'enabled': False})
    resp = make_response(jsonify({
        'enabled': True,
        'key_b64': shared_vault_key_b64(),
        'vault_fp': shared_vault_key_fingerprint(),
    }))
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


@app.route('/api/network')
@login_required
def api_network():
    return jsonify({
        'bind_addr': BIND_ADDR,
        'port': BIND_PORT,
        'lan_mode': LAN_MODE,
        'urls': build_access_urls(BIND_PORT),
    })


@app.route('/kubeconfig.yaml')
@app.route('/api/kubeconfig')
def api_kubeconfig():
    try:
        from bootstrap import build_kubeconfig_text
        body = build_kubeconfig_text(BIND_PORT)
    except Exception:
        body = (
            f'apiVersion: zipzapper/v1\nkind: Config\ncurrent-context: zipzapper-default\n'
            f'zipzapper:\n  bind_port: {BIND_PORT}\n  scan_ports:\n    - {BIND_PORT}\n    - 5000\n'
        )
    resp = make_response(body)
    resp.headers['Content-Type'] = 'application/yaml; charset=utf-8'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/api/server/fingerprint')
def server_fingerprint():
    fp = get_cert_fingerprint()
    if not fp:
        return jsonify({'error': 'cert_unavailable'}), 500
    return jsonify({'fingerprint': fp, 'algorithm': 'sha256'})


@app.route('/api/pubkey', methods=['POST'])
@login_required
def register_pubkey():
    data = request.get_json() or {}
    pub_enc = data.get('pub_enc')
    pub_sig = data.get('pub_sig')
    if not pub_enc:
        return jsonify({'error': 'missing pub_enc'}), 400
    username = session['user']
    try:
        key = f'pubkey:{username}'
        redis_cli.hset(key, mapping={'pub_enc': pub_enc, **({'pub_sig': pub_sig} if pub_sig else {})})
        redis_cli.expire(key, 60*60*24*365)
    except Exception as e:
        app.logger.error(f"Failed to store pubkey for {username}: {e}")
        return jsonify({'error': 'storage_failure'}), 500
    return jsonify({'status': 'ok'})


@app.route('/api/pubkey/<string:user>', methods=['GET'])
@login_required
def get_pubkey(user):
    users_db = load_db(USERS_FILE, {})
    user = resolve_username_case(user, users_db)
    pub_enc = None
    pub_sig = None
    try:
        key = f'pubkey:{user}'
        if redis_cli.exists(key):
            data = redis_cli.hgetall(key)
            raw = data.get(b'pub_enc')
            if raw:
                pub_enc = raw.decode() if isinstance(raw, bytes) else str(raw)
            raw_sig = data.get(b'pub_sig')
            if raw_sig:
                pub_sig = raw_sig.decode() if isinstance(raw_sig, bytes) else str(raw_sig)
    except Exception as e:
        app.logger.error(f"Failed to read pubkey redis for {user}: {e}")
    if not pub_enc:
        with db_lock:
            legacy_db = load_db(KEYS_FILE, {})
            legacy = legacy_db.get(user)
            if legacy is None:
                want = str(user).lower()
                for k, v in legacy_db.items():
                    if str(k).lower() == want:
                        legacy = v
                        break
        if legacy is not None:
            pub_enc = json.dumps(legacy) if isinstance(legacy, dict) else str(legacy)
    if not pub_enc:
        try:
            want = str(user).lower()
            for key in redis_cli.scan_iter('pubkey:*'):
                u = key.decode().split(':', 1)[1]
                if str(u).lower() != want:
                    continue
                data = redis_cli.hgetall(key)
                raw = data.get(b'pub_enc')
                if raw:
                    pub_enc = raw.decode() if isinstance(raw, bytes) else str(raw)
                    raw_sig = data.get(b'pub_sig')
                    if raw_sig:
                        pub_sig = raw_sig.decode() if isinstance(raw_sig, bytes) else str(raw_sig)
                    break
        except Exception as e:
            app.logger.error(f"Failed pubkey redis scan for {user}: {e}")
    if not pub_enc:
        return jsonify({'error': 'not_found'}), 404
    resp = {'pub_enc': pub_enc}
    if pub_sig:
        resp['pub_sig'] = pub_sig
    return jsonify(resp)


@app.route('/site/<path:fname>')
def site_file(fname):
    host = request.host.split(':')[0]
    site_root = SITES.get(host)
    if not site_root:
        abort(404)
    fp = os.path.abspath(os.path.join(site_root, fname))
    if not is_safe_path(site_root, fp) or not os.path.exists(fp):
        abort(404)
    return send_file(fp)

@always_limit("10 per minute")
@app.route('/login', methods=['POST'])
def login():
    ip = get_real_ip()
    now = time.time()
    
    fl = _failed_login_get(ip)
    if fl and fl.get('lock_until', 0) > now:
        time_left = int(fl['lock_until'] - now)
        return jsonify({"status": "error", "msg": f"Этот IP заблокирован за перебор паролей. Попробуйте через {time_left} сек."}), 429

    data = request.json or {}
    u = data.get('username', '').strip()
    p = data.get('password', '')
    
    users = load_db(USERS_FILE, {})
    
    user_data = users.get(u, {})
    user_exists = bool(user_data)
    pwd_hash = user_data.get('password', DUMMY_HASH)
    
    is_valid_pwd = False
    try:
        is_valid_pwd = ph.verify(pwd_hash, p)
    except VerifyMismatchError:
        is_valid_pwd = False
    
    if user_exists and is_valid_pwd:
        if user_data.get('banned'):
            # Avoid user enumeration: do not reveal that the account exists/is banned.
            reason = (user_data.get('ban_reason') or '').strip()
            app.logger.info(f"Blocked login attempt for banned user '{u}' (reason: {reason or 'n/a'})")
            time.sleep(1.0 + (secrets.randbelow(10) / 10.0))
            return jsonify({"status": "error", "msg": "Неверный логин или пароль"}), 401

        _failed_login_pop(ip)

        deny_left = get_login_deny_remaining(u, ip)
        if deny_left > 0:
            return jsonify({
                'status': 'error',
                'msg': _format_login_deny_msg(deny_left),
                'denied': True,
                'retry_after': deny_left,
            }), 403

        if is_trusted_device(u):
            session.permanent = True
            _start_user_session(u)
            return auth_success_response()

        registered_sessions = count_user_sessions_for_2fa(u)

        if user_two_factor_enabled(user_data) and registered_sessions > 0:
            challenge_id, code = create_login_challenge(u, ip, request.user_agent)
            session.permanent = True
            session['pending_login'] = challenge_id
            session['pending_login_user'] = u
            session['csrf_token'] = session.get('csrf_token') or secrets.token_hex(32)
            sse_manager.notify_user(u, {
                'type': 'login_challenge',
                'challenge_id': challenge_id,
                'code': code,
                'ip': ip,
                'label': _parse_client_label(request.user_agent),
                'expires_at': int(time.time() + PENDING_LOGIN_TTL_SEC),
            })
            return jsonify({
                'status': '2fa_required',
                'challenge_id': challenge_id,
                'has_sessions': True,
                'device_label': _parse_client_label(request.user_agent),
            })

        session.permanent = True
        _start_user_session(u)
        return auth_success_response()
        
    if not fl:
        fl = {"attempts": 0, "lock_until": 0, "last_attempt": now}
    fl['attempts'] = int(fl.get('attempts', 0)) + 1
    fl['last_attempt'] = now

    if fl['attempts'] >= 5:
        fl['lock_until'] = now + 300
        _failed_login_set(ip, fl)
        app.logger.warning(f"IP {ip} blocked due to brute force.")
        return jsonify({"status": "error", "msg": "Слишком много неудачных попыток. IP заблокирован на 5 минут."}), 429
    _failed_login_set(ip, fl)

    time.sleep(1.0 + (secrets.randbelow(10) / 10.0))
    return jsonify({"status": "error", "msg": "Неверный логин или пароль"}), 401

@always_limit("5 per minute")
@app.route('/register', methods=['POST'])
def register():
    ip = get_real_ip()
    now = time.time()
    
    fl = _failed_login_get(ip)
    if fl and fl.get('lock_until', 0) > now:
        time_left = int(fl['lock_until'] - now)
        return jsonify({"status": "error", "msg": f"Слишком много неудачных попыток. Попробуйте через {time_left} сек."}), 429

    data = request.json or {}
    u = data.get('username', '').strip()
    p = data.get('password', '')
    inv = data.get('invite', '').strip()
    
    if not u or not p or not inv:
        return jsonify({"status": "error", "msg": "Заполните все поля"}), 400

    if not validate_auth_username(u):
        return jsonify({
            "status": "error",
            "msg": f"Логин: до {USERNAME_MAX_LEN} символов — латиница, кириллица, цифры и -_!@#%",
        }), 400
    ok_pwd, pwd_msg, _pwd_lvl = validate_password_strength(p)
    if not ok_pwd:
        return jsonify({"status": "error", "msg": pwd_msg}), 400

    if not re.match(USER_REGEX, u):
        return jsonify({"status": "error", "msg": "Недопустимые символы в логине"}), 400

    reserved_names = {'admin', 'root', 'system', 'support'}
    if u.lower() in reserved_names:
        return jsonify({"status": "error", "msg": "Недопустимое имя пользователя"}), 400

    with db_lock:
        invites = load_db(INVITES_FILE, [])
        if inv not in invites:
            rfl = _failed_login_get(ip) or {"attempts": 0, "lock_until": 0, "last_attempt": now}
            rfl['attempts'] = int(rfl.get('attempts', 0)) + 1
            rfl['last_attempt'] = now
            if rfl['attempts'] >= 5:
                rfl['lock_until'] = now + 300
                app.logger.warning(f"IP {ip} blocked due to invalid invites.")
            _failed_login_set(ip, rfl)
            time.sleep(1.0 + (secrets.randbelow(10) / 10.0))
            return jsonify({"status": "error", "msg": "Неверный код приглашения"}), 403

        users = load_db(USERS_FILE, {})
        if u in users:
            return jsonify({"status": "error", "msg": "Пользователь уже существует"}), 400

        users[u] = {
            "password": ph.hash(p),
            "banned": False,
            "ban_reason": "",
            "muted_until": 0,
            "mute_reason": "",
            "is_admin": False,
        }
        save_db(USERS_FILE, users)

        invites.remove(inv)
        save_db(INVITES_FILE, invites)
    
    _failed_login_pop(ip)

    session.permanent = True
    _start_user_session(u)
    return auth_success_response()


@app.route('/api/file/comments/<path:file_id>')
@login_required
def file_comments(file_id):
    try:
        offset = int(request.args.get('offset', 0))
    except:
        offset = 0
    try:
        limit = int(request.args.get('limit', 20))
    except:
        limit = 20
    limit = min(max(limit, 1), MAX_COMMENTS_PAGE)

    with db_lock:
        meta = load_db(META_FILE, {})
        users_db = load_db(USERS_FILE, {})

    if file_id not in meta:
        return jsonify({"total": 0, "comments": []})
    if not user_can_access_upload(meta[file_id], session['user'], users_db):
        return jsonify({"total": 0, "comments": []})

    comments = meta[file_id].get('comments', [])
    total = len(comments)
    viewer = session['user']
    slice_comments = [
        comment_row_for_api(c, viewer, users_db)
        for c in comments[offset: offset + limit]
    ]

    return jsonify({"total": total, "comments": slice_comments})

@app.route('/logout', methods=['POST'])
@login_required
def logout():
    user = session.get('user')
    sid = session.get('sid')
    cookie_sid = _current_flask_session_cookie_id()
    if user:
        remove_user_presence(user)
        broadcast_presence_sse(force=True)
        if sid:
            revoke_user_session(user, sid, skip_cookie_sid=cookie_sid)
    session.clear()
    return jsonify({"status": "ok"})


@always_limit("15 per minute")
@app.route('/login/2fa', methods=['POST'])
def login_2fa():
    data = request.json or {}
    challenge_id = (data.get('challenge_id') or session.get('pending_login') or '').strip()
    code = (data.get('code') or '').strip()
    remember = bool(data.get('remember_device'))
    approved_only = bool(data.get('approved_only'))

    rec = get_login_challenge(challenge_id)
    if not rec:
        return jsonify({'status': 'error', 'msg': 'Код истёк. Войдите снова.'}), 400
    username = rec.get('username')
    if session.get('pending_login') != challenge_id:
        return jsonify({'status': 'error', 'msg': 'Сессия входа недействительна'}), 403

    ip = get_real_ip()
    deny_left = get_login_deny_remaining(username, ip)
    if deny_left > 0:
        session.pop('pending_login', None)
        session.pop('pending_login_user', None)
        _drop_login_challenge(challenge_id, username)
        return jsonify({
            'status': 'error',
            'msg': _format_login_deny_msg(deny_left),
            'denied': True,
            'retry_after': deny_left,
        }), 403

    device_label = (rec.get('label') or '').strip() or None
    ok, reason = consume_login_challenge(
        challenge_id, username,
        code=code if not approved_only else None,
        approved_only=approved_only,
    )
    if not ok:
        if reason == 'bad_code':
            return jsonify({'status': 'error', 'msg': 'Неверный код'}), 401
        if reason == 'pending':
            return jsonify({'status': 'pending'}), 202
        return jsonify({'status': 'error', 'msg': 'Код истёк. Войдите снова.'}), 400

    _start_user_session(username)
    if remember:
        token = add_trusted_device(username, label=device_label)
        if token:
            return _trusted_device_response(token, username)
    return auth_success_response()


@app.route('/login/2fa/status', methods=['GET'])
def login_2fa_status():
    challenge_id = (request.args.get('challenge_id') or session.get('pending_login') or '').strip()
    if not challenge_id or session.get('pending_login') != challenge_id:
        return jsonify({'status': 'error'}), 403
    rec = get_login_challenge(challenge_id)
    if not rec:
        pun = session.get('pending_login_user')
        deny_left = get_login_deny_remaining(pun, get_real_ip()) if pun else 0
        if deny_left > 0:
            session.pop('pending_login', None)
            session.pop('pending_login_user', None)
            return jsonify({
                'status': 'denied',
                'msg': _format_login_deny_msg(deny_left),
                'retry_after': deny_left,
            })
        return jsonify({'status': 'expired'})
    if rec.get('approved'):
        return jsonify({'status': 'approved'})
    if rec.get('used'):
        return jsonify({'status': 'done'})
    return jsonify({'status': 'pending', 'expires_at': int(rec.get('expires_at', 0))})


@app.route('/security')
def security_page():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    if 'user' not in session:
        return redirect(url_for('index'))
    users = load_db(USERS_FILE, {})
    if session['user'] not in users or users[session['user']].get('banned'):
        session.clear()
        return redirect(url_for('index'))
    return render_template('security.html')


@app.route('/api/security/sessions', methods=['GET'])
@login_required
def api_security_sessions():
    me = session['user']
    return jsonify({
        'sessions': list_user_sessions(me, session.get('sid')),
        'trusted_devices': list_trusted_devices(me),
        'two_factor': user_two_factor_enabled(load_db(USERS_FILE, {}).get(me, {})),
    })


@app.route('/api/security/sessions/revoke', methods=['POST'])
@login_required
def api_security_revoke_session():
    data = request.json or {}
    sid = (data.get('sid') or '').strip()
    if not sid:
        return jsonify({'status': 'error', 'msg': 'Missing sid'}), 400
    me = session['user']
    if sid == session.get('sid'):
        revoke_user_session(me, sid)
        session.clear()
        return jsonify({'status': 'ok', 'logout': True})
    revoke_user_session(me, sid)
    return jsonify({'status': 'ok'})


@app.route('/api/security/sessions/revoke_others', methods=['POST'])
@login_required
def api_security_revoke_others():
    me = session['user']
    revoke_all_user_sessions(me, except_sid=session.get('sid'), except_cookie_sid=_current_flask_session_cookie_id())
    return jsonify({'status': 'ok'})


@app.route('/api/security/trusted/revoke', methods=['POST'])
@login_required
def api_security_revoke_trusted():
    data = request.json or {}
    token_prefix = (data.get('token') or '').strip()
    if not token_prefix:
        return jsonify({'status': 'error', 'msg': 'Missing token'}), 400
    me = session['user']
    revoked_token = revoke_trusted_device(me, token_prefix)
    if not revoked_token:
        return jsonify({'status': 'error', 'msg': 'Device not found'}), 404
    _, cur_token = _parse_trusted_cookie()
    was_current = bool(cur_token and cur_token == revoked_token)
    payload = {'status': 'ok', 'current': was_current}
    if was_current:
        return _clear_trusted_device_cookie(make_response(jsonify(payload)))
    return jsonify(payload)


@app.route('/api/security/settings', methods=['POST'])
@login_required
def api_security_settings():
    data = request.json or {}
    me = session['user']
    with db_lock:
        users = load_db(USERS_FILE, {})
        if me not in users:
            return jsonify({'status': 'error', 'msg': 'Not found'}), 404
        if 'two_factor' in data:
            users[me]['two_factor'] = bool(data.get('two_factor'))
        save_db(USERS_FILE, users)
    return jsonify({
        'status': 'ok',
        'two_factor': user_two_factor_enabled(users.get(me, {})),
    })


@app.route('/api/security/login/pending', methods=['GET'])
@login_required
def api_security_login_pending():
    me = session['user']
    return jsonify({'pending': list_pending_logins_for_user(me)})


@app.route('/api/security/login/approve', methods=['POST'])
@login_required
def api_security_approve_login():
    data = request.json or {}
    challenge_id = (data.get('challenge_id') or '').strip()
    if not challenge_id:
        return jsonify({'status': 'error', 'msg': 'Missing challenge_id'}), 400
    me = session['user']
    rec = get_login_challenge(challenge_id)
    if not rec or rec.get('username') != me:
        return jsonify({'status': 'error', 'msg': 'Запрос не найден'}), 404
    if not approve_login_challenge(challenge_id, me):
        return jsonify({'status': 'error', 'msg': 'Не удалось подтвердить'}), 400
    _notify_security_refresh(me)
    return jsonify({'status': 'ok'})


@app.route('/api/security/login/deny', methods=['POST'])
@login_required
def api_security_deny_login():
    data = request.json or {}
    challenge_id = (data.get('challenge_id') or '').strip()
    if not challenge_id:
        return jsonify({'status': 'error', 'msg': 'Missing challenge_id'}), 400
    me = session['user']
    rec = get_login_challenge(challenge_id)
    if not rec or rec.get('username') != me:
        return jsonify({'status': 'error', 'msg': 'Запрос не найден'}), 404
    if not deny_login_challenge(challenge_id, me):
        return jsonify({'status': 'error', 'msg': 'Не удалось отклонить'}), 400
    _notify_security_refresh(me)
    return jsonify({'status': 'ok', 'cooldown_sec': LOGIN_DENY_COOLDOWN_SEC})


@app.route('/api/security/password', methods=['POST'])
@login_required
@always_limit('8 per minute')
def api_security_change_password():
    data = request.json or {}
    old_p = data.get('old_password') if data.get('old_password') is not None else ''
    new_p = data.get('new_password') if data.get('new_password') is not None else ''
    confirm_p = data.get('confirm_password') if data.get('confirm_password') is not None else ''
    if old_p == '' or new_p == '' or confirm_p == '':
        return jsonify({'status': 'error', 'msg': 'Заполните все поля'}), 400
    if new_p != confirm_p:
        return jsonify({'status': 'error', 'msg': 'Новые пароли не совпадают'}), 400
    if old_p == new_p:
        return jsonify({'status': 'error', 'msg': 'Новый пароль должен отличаться от текущего'}), 400
    me = session['user']
    with db_lock:
        users = load_db(USERS_FILE, {})
        rec = users.get(me)
        if not rec:
            return jsonify({'status': 'error', 'msg': 'Not found'}), 404
        try:
            ph.verify(rec.get('password', DUMMY_HASH), old_p)
        except VerifyMismatchError:
            return jsonify({'status': 'error', 'msg': 'Неверный текущий пароль'}), 403
    ok_pwd, pwd_msg, _pwd_lvl = validate_password_strength(new_p)
    if not ok_pwd:
        return jsonify({'status': 'error', 'msg': pwd_msg}), 400
    with db_lock:
        users = load_db(USERS_FILE, {})
        rec = users.get(me)
        if not rec:
            return jsonify({'status': 'error', 'msg': 'Not found'}), 404
        rec['password'] = ph.hash(new_p)
        users[me] = rec
        save_db(USERS_FILE, users)
    return jsonify({
        'status': 'ok',
        'shared_vault': SHARED_VAULT,
        'vault_hint': None if SHARED_VAULT else 'vault_rekey_hint',
    })


@app.route('/sync_all')
@login_required
@optional_limit("600 per minute")
def sync_all():
    user = session['user']

    try:
        files_offset = max(0, int(request.args.get('files_offset', 0)))
    except ValueError:
        files_offset = 0
    try:
        files_limit = min(max(1, int(request.args.get('files_limit', MAX_SYNC_FILES_RETURN))), MAX_SYNC_FILES_RETURN)
    except ValueError:
        files_limit = MAX_SYNC_FILES_RETURN
    try:
        notes_offset = max(0, int(request.args.get('notes_offset', 0)))
    except ValueError:
        notes_offset = 0

    is_pagination = files_offset > 0 or notes_offset > 0
    bootstrap = request.args.get('bootstrap') in ('1', 'true', 'yes')
    in_grace = float(session.get('sync_grace_until') or 0) > time.time()
    if not is_pagination and not bootstrap and not in_grace and not check_sync_throttle(user):
        retry_ms = max(1200, int(SYNC_MIN_INTERVAL_SEC * 1000))
        release_sync_throttle(user)
        return jsonify({"status": "error", "msg": "Sync too frequent", "retry_after_ms": retry_ms}), 429
    try:
        notes_limit = min(max(1, int(request.args.get('notes_limit', MAX_SYNC_NOTES_RETURN))), MAX_SYNC_NOTES_RETURN)
    except ValueError:
        notes_limit = MAX_SYNC_NOTES_RETURN

    files_list = []
    decrypted_meta = {}
    
    with db_lock:
        users_db = load_db(USERS_FILE, {})
        raw_meta = load_db(META_FILE, {})
        ghost_bin = load_db(GHOST_BIN_FILE, [])
        raw_notes = [
            n for n in load_db(NOTES_FILE, [])
            if user_can_access_note(n, user, users_db)
        ]
        
    ghost_paths = [os.path.normpath(x.get('path')) for x in ghost_bin if x.get('path')]

    for file_key, file_data in raw_meta.items():
        if not user_can_access_upload(file_data, user, users_db):
            continue
        decrypted_meta[file_key] = {
            "desc_date": "",
            "desc": "",
            "comments": [],
            "original_name": file_key,
            "owner": file_data.get('owner') or 'shared',
        }
        
        enc_name = file_data.get("original_name", "")
        if enc_name:
            try: decrypted_meta[file_key]["original_name"] = fernet.decrypt(enc_name.encode('utf-8')).decode('utf-8')
            except: decrypted_meta[file_key]["original_name"] = enc_name

        enc_desc_date = file_data.get("desc_date", "")
        if enc_desc_date:
            try: decrypted_meta[file_key]["desc_date"] = fernet.decrypt(enc_desc_date.encode('utf-8')).decode('utf-8')
            except: decrypted_meta[file_key]["desc_date"] = enc_desc_date
        
        enc_desc = file_data.get("desc", "")
        if enc_desc:
            if file_data.get('desc_enc'):
                decrypted_meta[file_key]["desc"] = enc_desc
                decrypted_meta[file_key]["desc_enc"] = True
            else:
                try:
                    decrypted_meta[file_key]["desc"] = fernet.decrypt(enc_desc.encode('utf-8')).decode('utf-8')
                except Exception:
                    decrypted_meta[file_key]["desc"] = ""
                decrypted_meta[file_key]["desc_enc"] = False
        
        decrypted_meta[file_key]["comments_count"] = len(file_data.get('comments', []))
    
    if os.path.exists(UPLOAD_DIR):
        for f in os.listdir(UPLOAD_DIR):
            if f.endswith('.part'): 
                continue
                
            p = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, f)))
            if p in ghost_paths:
                continue
                
            if os.path.isfile(p):
                fm_raw = raw_meta.get(f)
                if not fm_raw or not user_can_access_upload(fm_raw, user, users_db):
                    continue
                fm_raw = raw_meta.get(f, {}) or {}
                row = build_client_file_row(f, fm_raw, user)
                if row:
                    row['comments_count'] = len(decrypted_meta.get(f, {}).get('comments', []))
                    files_list.append(row)
                
    user_notes = []

    for note in raw_notes:
        clean_files = []
        clean_tokens = []
        
        decrypted_note = {
            "id": note.get("id"),
            "owner": note.get("owner") or "shared",
            "title": "[Ошибка расшифровки]",
            "content": "[Ошибка расшифровки]",
            "files": [],
            "tokens": []
        }
        
        decrypted_note['notebook_id'] = note.get('notebook_id') or None
        if note.get('e2ee'):
            decrypted_note['e2ee'] = True
            decrypted_note['title'] = note.get('title', '')
            decrypted_note['content'] = note.get('content', '')
            decrypted_note['e2ee_meta'] = note.get('e2ee_meta', {})
        else:
            try:
                if note.get("title"):
                    decrypted_note["title"] = fernet.decrypt(note.get("title").encode('utf-8')).decode('utf-8')
                else:
                    decrypted_note["title"] = ""
            except: pass
            
            try:
                if note.get("content"):
                    decrypted_note["content"] = fernet.decrypt(note.get("content").encode('utf-8')).decode('utf-8')
                else:
                    decrypted_note["content"] = ""
            except: pass
        
        file_exts = note.get('file_exts', {})
        for fname in note.get('files', []):
            ext_enc = file_exts.get(fname, "")
            ext = ""
            if ext_enc:
                try: ext = fernet.decrypt(ext_enc.encode('utf-8')).decode('utf-8')
                except: pass
            
            display_name = fname if ('.' in fname) else fname + ext
            
            abs_file_path = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, fname)))
            if abs_file_path not in ghost_paths and not fname.endswith('.part'):
                clean_files.append(display_name)
                clean_tokens.append(encrypt_path('notes', fname, user))
                    
        decrypted_note['files'] = clean_files
        decrypted_note['tokens'] = clean_tokens
        user_notes.append(decrypted_note)

    files_list.sort(key=lambda x: x['mtime_raw'], reverse=True)
    files_total = len(files_list)
    files_has_more = files_offset + files_limit < files_total
    files_page = files_list[files_offset: files_offset + files_limit]

    user_notes.reverse()
    notes_total = len(user_notes)
    notes_has_more = notes_offset + notes_limit < notes_total
    notes_page = user_notes[notes_offset: notes_offset + notes_limit]

    raw_notebooks = load_db(NOTEBOOKS_FILE, [])
    notebooks_out = []
    for nb in raw_notebooks:
        if not user_can_access_note(nb, user, users_db):
            continue
        out = {
            "id": nb.get("id"),
            "owner": nb.get("owner") or "shared",
            "parent_id": nb.get("parent_id") or None,
            "name": "[?]",
        }
        if nb.get('e2ee'):
            out['e2ee'] = True
            out['name'] = nb.get('name', '')
        else:
            try:
                out['name'] = fernet.decrypt(nb.get('name', '').encode('utf-8')).decode('utf-8') if nb.get('name') else ''
            except Exception:
                out['name'] = ''
        notebooks_out.append(out)

    return jsonify({
        "user": session['user'].upper(),
        "is_admin": user_is_admin(user, users_db),
        "admin_users": [u for u, r in users_db.items() if r.get('is_admin')],
        "files": files_page,
        "files_total": files_total,
        "files_has_more": files_has_more,
        "files_offset": files_offset,
        "notes": notes_page,
        "notes_total": notes_total,
        "notes_has_more": notes_has_more,
        "notes_offset": notes_offset,
        "notebooks": notebooks_out,
        "metadata": decrypted_meta
    })

@app.route('/upload', methods=['POST'])
@login_required
@optional_limit("100 per minute")
def upload():

    if request.content_length and request.content_length > CHUNK_SIZE_BYTES + 1024 * 1024:
        return jsonify({"status": "error", "msg": "Payload too large"}), 413

    free_space = shutil.disk_usage(UPLOAD_DIR).free
    if free_space < 500 * 1024 * 1024:
        return jsonify({"status": "error", "msg": "Критически мало места на диске сервера"}), 507

    if 'file' not in request.files:
        return jsonify({"status": "error"}), 400
    f = request.files['file']

    encrypted = request.form.get('encrypted') == '1'
    if E2EE_REQUIRED and not encrypted:
        return jsonify({"status": "error", "msg": "Сервер принимает только E2E-зашифрованные файлы"}), 400

    try:
        chunk_index = int(request.form.get('chunkIndex', 0))
        total_chunks = int(request.form.get('totalChunks', 1))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "msg": "Invalid chunk parameters"}), 400

    param_err = validate_upload_params(chunk_index, total_chunks, encrypted)
    if param_err:
        return jsonify({"status": "error", "msg": param_err}), 400

    upload_id = request.form.get('uploadId', '')
    if not upload_id or not re.match(r'^[a-zA-Z0-9_\-]+$', upload_id):
        upload_id = f"up_{uuid.uuid4().hex}"

    if not track_upload_session(session['user'], upload_id):
        return jsonify({"status": "error", "msg": "Слишком много одновременных загрузок"}), 429

    if not acquire_upload_chunk_slot():
        return jsonify({"status": "error", "msg": "Сервер перегружен, повторите через секунду", "retry": True}), 503

    part_lock = get_upload_part_lock(upload_id)
    original_full_name = request.form.get('fileName')
    if not original_full_name:
        original_full_name = os.path.basename(f.filename) if f.filename else "unnamed_file"
    base_name, ext = os.path.splitext(original_full_name)
    temp_path = upload_part_path(upload_id, 'uploads')
    if not temp_path:
        release_upload_chunk_slot()
        abort(403)

    try:
        with part_lock:
            state = load_upload_state(upload_id)
            if state and state.get('owner') != session['user']:
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if state and recover_completed_upload_state(state):
                return upload_complete_response(state, duplicate=True)
            if not state:
                try:
                    file_size_hint = int(request.form.get('fileSize', 0))
                except (TypeError, ValueError):
                    file_size_hint = 0
                state = {
                    'upload_id': upload_id,
                    'owner': session['user'],
                    'total_chunks': total_chunks,
                    'file_size': file_size_hint,
                    'encrypted': encrypted,
                    'kind': 'uploads',
                    'received': [],
                }
                if encrypted:
                    _merge_upload_e2ee_meta(state)
                save_upload_state(state)
            elif total_chunks != int(state.get('total_chunks') or total_chunks):
                return jsonify({"status": "error", "msg": "total_chunks mismatch"}), 400
            received_set = set(
                int(x) for x in state.get('received', []) if str(x).isdigit() or isinstance(x, int)
            )
            if chunk_index in received_set:
                if state.get('complete') and state.get('file_id'):
                    return upload_complete_response(state, duplicate=True)
                return jsonify({"status": "ok", "duplicate": True})

        chunk_offset = chunk_index * chunk_stride(encrypted)
        write_upload_chunk_at(temp_path, chunk_offset, f)

        with part_lock:
            state = load_upload_state(upload_id)
            if not state:
                if os.path.isfile(temp_path):
                    try:
                        file_size_hint = int(request.form.get('fileSize', 0))
                    except (TypeError, ValueError):
                        file_size_hint = 0
                    state = {
                        'upload_id': upload_id,
                        'owner': session['user'],
                        'total_chunks': total_chunks,
                        'file_size': file_size_hint,
                        'encrypted': encrypted,
                        'kind': 'uploads',
                        'received': [],
                    }
                    if encrypted:
                        _merge_upload_e2ee_meta(state)
                    save_upload_state(state)
                else:
                    return jsonify({"status": "error", "msg": "upload state lost", "retry": True}), 500
            received_set = merge_upload_received(state, chunk_index)
            try:
                fs_hint = int(request.form.get('fileSize', 0))
                if fs_hint > 0:
                    state['file_size'] = fs_hint
            except (TypeError, ValueError):
                pass
            try:
                mds = float(request.form.get('media_duration_sec', 0) or 0)
            except (TypeError, ValueError):
                mds = 0
            if 0 < mds < 86400:
                state['media_duration_sec'] = round(mds, 2)
            if encrypted:
                _merge_upload_e2ee_meta(state)
            total_need = int(state.get('total_chunks') or total_chunks)

            if len(received_set) < total_need:
                save_upload_state(state)
                missing = [i for i in range(total_need) if i not in received_set]
                return jsonify({
                    "status": "ok",
                    "received": len(received_set),
                    "total_chunks": total_need,
                    "missing": missing[:64],
                    "missing_count": len(missing),
                })

            if state.get('complete') and state.get('file_id'):
                return upload_complete_response(state, duplicate=True)

            if state.get('finalizing'):
                for _ in range(80):
                    time.sleep(0.05)
                    st = load_upload_state(upload_id)
                    if st and st.get('complete') and st.get('file_id'):
                        return upload_complete_response(st, duplicate=True)
                return jsonify({
                    "status": "ok",
                    "received": len(received_set),
                    "pending_finalize": True,
                }), 202

            file_size = int(state.get('file_size') or 0)
            if encrypted:
                expected_enc = total_need * chunk_stride(True)
                if file_size <= 0:
                    file_size = expected_enc
                state['file_size'] = file_size
            with open(temp_path, 'r+b') as out_file:
                if file_size > 0:
                    out_file.truncate(file_size)

            e2ee_meta_finalize = None
            if encrypted:
                e2ee_meta_finalize = _merge_upload_e2ee_meta(state)
                if not _e2ee_meta_complete(e2ee_meta_finalize):
                    save_upload_state(state)
                    return jsonify({
                        "status": "error",
                        "msg": "Не сохранены ключи E2E — повторите загрузку",
                        "retry": True,
                    }), 400

            state['finalizing'] = True
            save_upload_state(state)

            with db_lock:
                meta = load_db(META_FILE, {})
                file_id = f"{uuid.uuid4().hex}"
                state['file_id'] = file_id
                save_upload_state(state)
                final_path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, file_id)))
                os.replace(temp_path, final_path)

                if ext.lower() in ('.mp4', '.webm', '.mkv', '.avi', '.mov', '.m4v'):
                    if encrypted and e2ee_meta_finalize:
                        schedule_video_preview_once(
                            file_id,
                            lambda fid=file_id, fp=final_path, em=e2ee_meta_finalize: _build_e2ee_video_preview(fid, fp, em),
                        )
                    else:
                        schedule_video_preview_once(
                            file_id,
                            lambda fid=file_id, fp=final_path: _build_plain_video_preview(fid, fp),
                        )

                if encrypted:
                    e2ee_meta = e2ee_meta_finalize
                    meta[file_id] = {
                        "e2ee": True,
                        "e2ee_meta": e2ee_meta,
                        "legacy": False,
                        "owner": session['user'],
                        "original_name": fernet.encrypt(b"e2ee").decode('utf-8'),
                        "desc": "",
                        "desc_date": "",
                        "comments": [],
                    }
                    client_dur = state.get('media_duration_sec')
                    if client_dur and float(client_dur) > 0:
                        meta[file_id]['media_duration_sec'] = round(float(client_dur), 2)
                    schedule_media_dimensions_probe(file_id, final_path, e2ee_meta)
                    if not meta[file_id].get('media_duration_sec'):
                        schedule_audio_duration_probe(file_id, final_path, e2ee_meta)
                elif not E2EE_REQUIRED:
                    existing_decrypted_names = []
                    for m in meta.values():
                        if m.get('e2ee'):
                            continue
                        enc_name = m.get("original_name")
                        if enc_name:
                            try:
                                existing_decrypted_names.append(
                                    fernet.decrypt(enc_name.encode('utf-8')).decode('utf-8')
                                )
                            except Exception:
                                existing_decrypted_names.append(enc_name)

                    display_name = original_full_name
                    counter = 1
                    while display_name in existing_decrypted_names:
                        display_name = f"{base_name} ({counter}){ext}"
                        counter += 1

                    meta[file_id] = {
                        "legacy": True,
                        "owner": session['user'],
                        "original_name": fernet.encrypt(display_name.encode('utf-8')).decode('utf-8'),
                        "desc": "",
                        "desc_date": "",
                        "comments": [],
                    }
                    client_dur = state.get('media_duration_sec')
                    if client_dur and float(client_dur) > 0:
                        meta[file_id]['media_duration_sec'] = round(float(client_dur), 2)
                    schedule_media_dimensions_probe(file_id, final_path)
                    if not meta[file_id].get('media_duration_sec'):
                        schedule_audio_duration_probe(file_id, final_path)
                else:
                    return jsonify({"status": "error", "msg": "Только E2E-загрузка"}), 400
                save_db(META_FILE, meta)
                mark_upload_complete(state, file_id)
                with user_upload_sessions_lock:
                    user_upload_sessions.get(session['user'], {}).pop(upload_id, None)
            return upload_complete_response(state, duplicate=False)

    except Exception as e:
        app.logger.error(f"Upload Error: {e}")
        return jsonify({"status": "error", "msg": "Сбой потока данных", "retry": True}), 500
    finally:
        release_upload_chunk_slot()


@app.route('/api/upload/state', methods=['GET'])
@login_required
@optional_limit("120 per minute")
def upload_state():
    upload_id = request.args.get('uploadId', '')
    if not upload_id or not re.match(r'^[a-zA-Z0-9_\-]+$', upload_id):
        return jsonify({"exists": False, "received": []}), 400
    kind = request.args.get('kind') or infer_upload_kind(upload_id)
    state = load_upload_state(upload_id)
    if not state or state.get('owner') != session['user']:
        return jsonify({"exists": False, "received": []})
    kind = state.get('kind') or kind
    received = sorted(set(int(x) for x in state.get('received', []) if str(x).isdigit() or isinstance(x, int)))
    out = {
        "exists": True,
        "received": received,
        "total_chunks": state.get('total_chunks'),
        "file_size": state.get('file_size'),
        "encrypted": bool(state.get('encrypted')),
        "file_id": state.get('file_id'),
        "kind": kind,
        "complete": bool(state.get('complete')),
    }
    if recover_completed_upload_state(state):
        pass
    if state.get('complete') and state.get('file_id'):
        out['token'] = encrypt_path(upload_vault_for_kind(kind), state['file_id'], state.get('owner'))
        if kind == 'notes':
            out['ext'] = state.get('ext', '')
    return jsonify(out)


@app.route('/api/file/meta', methods=['GET'])
@login_required
def file_meta():
    token = request.args.get('token', '')
    if not token:
        return jsonify({"status": "error"}), 400
    try:
        raw = resolve_file_token(token)
    except HTTPException:
        return jsonify({"status": "error"}), 404
    if ':' not in raw:
        return jsonify({"status": "error"}), 404
    folder, name = raw.split(':', 1)
    if folder != 'uploads':
        return jsonify({"e2ee": False, "token": token})
    fm = load_db(META_FILE, {}).get(name)
    if not fm or not user_can_access_upload(fm, session.get('user')):
        return jsonify({"status": "error"}), 404
    path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, name)))
    if os.path.isfile(path):
        if not fm.get('media_w'):
            if fm.get('e2ee') and fm.get('e2ee_meta'):
                schedule_media_dimensions_probe(name, path, fm.get('e2ee_meta'))
            else:
                mw, mh = probe_upload_media_dimensions(path)
                if mw and mh:
                    with db_lock:
                        meta = load_db(META_FILE, {})
                        entry = meta.get(name)
                        if entry:
                            entry['media_w'] = mw
                            entry['media_h'] = mh
                            save_db(META_FILE, meta)
                            fm = entry
        if not fm.get('media_duration_sec'):
            if fm.get('e2ee') and fm.get('e2ee_meta'):
                schedule_audio_duration_probe(name, path, fm.get('e2ee_meta'))
            else:
                dur = probe_upload_audio_duration(path)
                if dur and dur > 0:
                    with db_lock:
                        meta = load_db(META_FILE, {})
                        entry = meta.get(name)
                        if entry:
                            entry['media_duration_sec'] = round(float(dur), 2)
                            save_db(META_FILE, meta)
                            fm = entry
    out = {
        "e2ee": bool(fm.get('e2ee')),
        "e2ee_meta": fm.get('e2ee_meta'),
        "legacy": bool(fm.get('legacy')),
        "token": token,
    }
    mw, mh = fm.get('media_w'), fm.get('media_h')
    if mw and mh:
        try:
            out['media_w'] = int(mw)
            out['media_h'] = int(mh)
        except (TypeError, ValueError):
            pass
    mds = fm.get('media_duration_sec')
    if mds:
        try:
            out['media_duration_sec'] = float(mds)
        except (TypeError, ValueError):
            pass
    return jsonify(out)


@app.route('/delete/<path:file_id>', methods=['DELETE'])
@login_required
@always_limit("30 per minute")
def delete_file(file_id):
    denied = require_upload_owner(file_id)
    if denied:
        return denied
    p = os.path.abspath(os.path.join(UPLOAD_DIR, file_id))
    if not is_safe_path(UPLOAD_DIR, p):
        abort(403)
        
    with db_lock:
        meta = load_db(META_FILE, {})
        if file_id in meta:
            meta.pop(file_id)
            save_db(META_FILE, meta)

    safe_delete_file_and_preview(p)
    return jsonify({"status": "ok"})

@app.route('/v/<token>')
@login_required
def stealth_stream(token):
    try:
        folder, name = resolve_file_token(token).split(':', 1)
    except HTTPException:
        raise
    try:
        if folder == 'uploads':
            base = UPLOAD_DIR
        elif folder == 'notes':
            base = NOTES_IMG_DIR
        elif folder == 'stickers':
            base = STICKERS_DIR
        else:
            abort(403)
        path = os.path.abspath(os.path.join(base, name))
        if not is_safe_path(base, path):
            abort(403)
        with db_lock:
            if any(os.path.normpath(x.get('path')) == os.path.normpath(path) for x in load_db(GHOST_BIN_FILE, []) if x.get('path')):
                abort(404)
        if not os.path.exists(path): abort(404)
            
        dl_name = name
        if folder == 'uploads':
            fm = load_db(META_FILE, {}).get(name)
            if not user_can_access_upload(fm, session.get('user')):
                abort(404)
        elif folder == 'notes' and not user_can_access_note_file(name, session.get('user')):
            abort(404)
        if folder == 'uploads':
            want_decrypt = request.args.get('decrypt') in ('1', 'true', 'yes')
            if (
                not want_decrypt
                and SHARED_VAULT
                and isinstance(fm, dict)
                and fm.get('e2ee')
                and request.args.get('dl') in ('1', 'true', 'yes')
            ):
                want_decrypt = True
            if want_decrypt and SHARED_VAULT and isinstance(fm, dict) and fm.get('e2ee'):
                e2ee_meta_stream = fm.get('e2ee_meta') or {}
                if not _e2ee_meta_complete(e2ee_meta_stream):
                    abort(422)
                dl_name = decrypt_e2e_display_name(e2ee_meta_stream) or dl_name
                mime, _ = mimetypes.guess_type(dl_name)
                if not mime:
                    mime = 'application/octet-stream'
                if request.args.get('thumb') == '1' and (
                    (mime and mime.startswith('video/'))
                    or dl_name.lower().endswith(('.mp4', '.webm', '.mkv', '.avi', '.mov'))
                ):
                    thumb_resp = resolve_video_thumb_response(
                        name,
                        lambda: _build_e2ee_video_preview(name, path, e2ee_meta_stream),
                    )
                    if thumb_resp:
                        return thumb_resp
                    abort(404)
                force_dl = bool(request.args.get('dl'))
                preview_full = request.args.get('preview') in ('1', 'full')
                try:
                    plain_size = _e2e_plain_size(e2ee_meta_stream, path)
                except Exception as e:
                    app.logger.error(f"E2E size {name}: {e}")
                    abort(422)
                if request.method == 'HEAD':
                    resp = make_response('', 200)
                    resp.headers['Content-Type'] = mime
                    resp.headers['Content-Length'] = str(plain_size)
                    resp.headers['Accept-Ranges'] = 'bytes'
                    return resp
                try:
                    range_hdr = request.headers.get('Range')
                    want_full_inline = (
                        not range_hdr
                        and plain_size > 0
                        and plain_size <= E2EE_PREVIEW_FULL_MAX_BYTES
                        and (force_dl or preview_full)
                    )
                    if want_full_inline:
                        plain = decrypt_e2e_file_plain(path, e2ee_meta_stream)
                        return send_file(
                            io.BytesIO(plain),
                            mimetype=mime,
                            as_attachment=force_dl,
                            download_name=dl_name if force_dl else None,
                        )
                    start, end = parse_http_byte_range(range_hdr, plain_size)
                    data, total = decrypt_e2e_plain_range(path, e2ee_meta_stream, start, end)
                    use_206 = bool(range_hdr) or (start, end) != (0, plain_size - 1)
                    resp = make_response(data, 206 if use_206 else 200)
                    if use_206:
                        resp.headers['Content-Range'] = f'bytes {start}-{start + len(data) - 1}/{total}'
                    resp.headers['Accept-Ranges'] = 'bytes'
                    resp.headers['Content-Length'] = str(len(data))
                    resp.headers['Content-Type'] = mime
                    resp.headers['Cache-Control'] = 'no-cache'
                    return resp
                except ValueError as e:
                    app.logger.warning(f"E2E decrypt {name}: {e}")
                    abort(422)
                except Exception as e:
                    app.logger.error(f"E2E decrypt error {name}: {e}")
                    abort(500)
            if isinstance(fm, dict) and fm.get('original_name') and not fm.get('e2ee'):
                try: dl_name = fernet.decrypt(fm.get('original_name').encode('utf-8')).decode('utf-8')
                except Exception: dl_name = fm.get('original_name')
        elif folder == 'notes':
            for n in load_db(NOTES_FILE, []):
                if name in n.get('files', []):
                    ext_enc = n.get('file_exts', {}).get(name, "")
                    if ext_enc:
                        try: dl_name = name + fernet.decrypt(ext_enc.encode('utf-8')).decode('utf-8')
                        except Exception: pass
                    break

        mime, _ = mimetypes.guess_type(dl_name)
        
        if request.args.get('thumb') == '1' and (mime and mime.startswith('video') or dl_name.lower().endswith(('.mp4', '.webm', '.mkv', '.avi', '.mov'))):
            thumb_resp = resolve_video_thumb_response(
                name,
                lambda: _build_plain_video_preview(name, path),
            )
            if thumb_resp:
                return thumb_resp
            abort(404)

        if not mime:
            mime = 'application/octet-stream'

        # SVG intentionally excluded: inline SVG can carry scripts (stored XSS).
        safe_inline_mimes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'video/mp4', 'video/webm', 'audio/mpeg', 'audio/wav', 'audio/ogg', 'text/plain']
        force_download = bool(request.args.get('dl'))
        
        if mime not in safe_inline_mimes and not (mime.startswith('video/') or mime.startswith('audio/')):
            force_download = True
        if mime == 'image/svg+xml':
            force_download = True

        response = send_file(path, mimetype=mime, as_attachment=force_download, download_name=dl_name, conditional=True)
        response.headers['Accept-Ranges'] = 'bytes'
        response.headers['Cache-Control'] = 'no-cache'
        return response
    except HTTPException:
        raise
    except Exception as e:
        app.logger.error(f"Stream error: {e}")
        abort(500)

class BencodeError(ValueError):
    pass


def _bdecode_value(data, idx, depth):
    if depth > 64:
        raise BencodeError('depth limit')
    if idx >= len(data):
        raise BencodeError('unexpected eof')
    t = data[idx]
    if t == ord(b'i'):
        end = data.index(b'e', idx + 1)
        return int(data[idx + 1:end]), end + 1
    if ord(b'0') <= t <= ord(b'9'):
        colon = data.index(b':', idx)
        ln = int(data[idx:colon])
        if ln < 0 or ln > TORRENT_VIEW_MAX_BYTES:
            raise BencodeError('string too long')
        start = colon + 1
        end = start + ln
        if end > len(data):
            raise BencodeError('truncated string')
        return data[start:end], end
    if t == ord(b'l'):
        idx += 1
        out = []
        while data[idx:idx + 1] != b'e':
            val, idx = _bdecode_value(data, idx, depth + 1)
            out.append(val)
        return out, idx + 1
    if t == ord(b'd'):
        idx += 1
        out = {}
        while data[idx:idx + 1] != b'e':
            key, idx = _bdecode_value(data, idx, depth + 1)
            if not isinstance(key, (bytes, bytearray)):
                raise BencodeError('dict key must be bytes')
            val, idx = _bdecode_value(data, idx, depth + 1)
            out[key] = val
        return out, idx + 1
    raise BencodeError('invalid token')


def bdecode(data):
    if isinstance(data, memoryview):
        data = bytes(data)
    val, idx = _bdecode_value(data, 0, 0)
    return val, idx


def _torrent_dict_get(d, *keys):
    if not isinstance(d, dict):
        return None
    for key in keys:
        if key in d:
            return d[key]
        if isinstance(key, str):
            kb = key.encode('utf-8')
            if kb in d:
                return d[kb]
    return None


def _torrent_text(val, default=''):
    if val is None:
        return default
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode('utf-8', errors='replace')
    return str(val)


def _torrent_path_join(path_val):
    if isinstance(path_val, list):
        return '/'.join(_torrent_text(p) for p in path_val if p is not None)
    return _torrent_text(path_val)


def _torrent_tracker_count(root):
    n = 0
    if _torrent_dict_get(root, 'announce'):
        n += 1
    alist = _torrent_dict_get(root, 'announce-list')
    if isinstance(alist, list):
        for tier in alist:
            if isinstance(tier, list):
                n += sum(1 for x in tier if x)
            elif tier:
                n += 1
    return n


def read_upload_meta_blob(path, fm, file_id, max_bytes):
    display = resolve_upload_file_display_name(fm, file_id)
    if fm and fm.get('e2ee'):
        if not SHARED_VAULT:
            raise ValueError('e2ee_client_only')
        meta = fm.get('e2ee_meta') or {}
        if not _e2ee_meta_complete(meta):
            raise ValueError('e2ee_incomplete')
        plain_size = _e2e_plain_size(meta, path)
        if plain_size > max_bytes:
            raise ValueError('file_too_large')
        return decrypt_e2e_file_plain(path, meta), display
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError('file_too_large')
    with open(path, 'rb') as f:
        return f.read(), display


def parse_torrent_metadata(raw):
    root, _end = bdecode(raw)
    if not isinstance(root, dict):
        raise ValueError('bad_torrent')
    info = _torrent_dict_get(root, 'info')
    if not isinstance(info, dict):
        raise ValueError('no_info')
    tree = []
    truncated = False
    files = _torrent_dict_get(info, 'files')
    if files:
        if not isinstance(files, list):
            raise ValueError('bad_files')
        for i, ent in enumerate(files):
            if i >= TORRENT_TREE_MAX_FILES:
                truncated = True
                tree.append({"name": "... [усечено, слишком много файлов]", "size": 0, "is_dir": False})
                break
            if not isinstance(ent, dict):
                continue
            name = _torrent_path_join(_torrent_dict_get(ent, 'path'))
            length = int(_torrent_dict_get(ent, 'length') or 0)
            tree.append({"name": name or f'file_{i}', "size": max(0, length), "is_dir": False})
    else:
        name = _torrent_text(_torrent_dict_get(info, 'name'), 'torrent')
        length = int(_torrent_dict_get(info, 'length') or 0)
        tree.append({"name": name, "size": max(0, length), "is_dir": False})
    total_size = sum(int(x.get('size') or 0) for x in tree if not str(x.get('name', '')).startswith('... ['))
    piece_length = int(_torrent_dict_get(info, 'piece length') or 0)
    private = int(_torrent_dict_get(info, 'private') or 0) == 1
    created_by = _torrent_text(_torrent_dict_get(root, 'created by'), '')
    comment = _torrent_text(_torrent_dict_get(root, 'comment'), '')
    if len(comment) > 500:
        comment = comment[:500] + '…'
    return {
        'tree': tree,
        'torrent_name': _torrent_text(_torrent_dict_get(info, 'name'), ''),
        'total_size': total_size,
        'file_count': len([x for x in tree if not str(x.get('name', '')).startswith('... [')]),
        'piece_length': piece_length,
        'private': private,
        'tracker_count': _torrent_tracker_count(root),
        'created_by': created_by[:120] if created_by else '',
        'comment': comment,
        'truncated': truncated,
    }


def resolve_upload_file_display_name(fm, file_id):
    if not fm:
        return file_id[:8] if file_id else ''
    if fm.get('e2ee'):
        if SHARED_VAULT:
            dn = decrypt_e2e_display_name(fm.get('e2ee_meta') or {})
            if dn:
                return dn
        return f'🔒 {file_id[:8]}'
    enc = fm.get('original_name')
    if enc:
        try:
            return fernet.decrypt(enc.encode('utf-8')).decode('utf-8')
        except Exception:
            return enc
    return file_id[:8] if file_id else ''


def archive_ext_from_filename(filename):
    if not filename:
        return ''
    lower = filename.lower().strip()
    for compound in ('.tar.gz', '.tar.bz2', '.tar.xz', '.tar.zst'):
        if lower.endswith(compound):
            return compound
    if lower.endswith('.tgz'):
        return '.tgz'
    return os.path.splitext(lower)[1]


def archive_handler_for_ext(ext):
    if ext == '.zip':
        return 'zip'
    if ext in ('.tar', '.tgz', '.tar.gz', '.tar.bz2', '.tar.xz', '.tar.zst', '.gz', '.bz2', '.xz'):
        return 'tar'
    if ext == '.rar':
        return 'rar'
    if ext == '.7z':
        return '7z'
    return None


def sniff_archive_handler(sig):
    if not sig:
        return None
    if sig[:2] == b'PK':
        return 'zip'
    if len(sig) >= 4 and sig[:4] == b'Rar!':
        return 'rar'
    if len(sig) >= 6 and sig[:6] == b'7z\xbc\xaf\x27\x1c':
        return '7z'
    if sig[:2] == b'\x1f\x8b':
        return 'tar'
    return None


def _read_archive_signature(source):
    if isinstance(source, (str, os.PathLike)):
        with open(source, 'rb') as f:
            return f.read(8)
    pos = source.tell()
    try:
        source.seek(0)
        return source.read(8)
    finally:
        source.seek(pos)


def prepare_archive_source(path, fm, file_id):
    """Return (handler, source, display_name) or raise ValueError with code."""
    display = resolve_upload_file_display_name(fm, file_id)
    handler = archive_handler_for_ext(archive_ext_from_filename(display))
    if fm and fm.get('e2ee'):
        if not SHARED_VAULT:
            raise ValueError('e2ee_client_only')
        meta = fm.get('e2ee_meta') or {}
        if not _e2ee_meta_complete(meta):
            raise ValueError('e2ee_incomplete')
        plain_size = _e2e_plain_size(meta, path)
        if plain_size > ARCHIVE_VIEW_MAX_BYTES:
            raise ValueError('archive_too_large')
        plain = decrypt_e2e_file_plain(path, meta)
        bio = io.BytesIO(plain)
        if not handler:
            handler = sniff_archive_handler(bio.read(8))
            bio.seek(0)
        if not handler:
            raise ValueError('unsupported')
        return handler, bio, display
    if not handler:
        handler = sniff_archive_handler(_read_archive_signature(path))
    if not handler:
        raise ValueError('unsupported')
    return handler, path, display


def list_archive_tree(handler, source, limit=2000):
    tree = []
    if handler == 'zip':
        with zipfile.ZipFile(source, 'r') as zf:
            for i, info in enumerate(zf.infolist()):
                if i > limit:
                    tree.append({"name": "... [усечено, слишком много файлов]", "size": 0, "is_dir": False})
                    break
                tree.append({"name": info.filename, "size": info.file_size, "is_dir": info.is_dir()})
    elif handler == 'tar':
        with tarfile.open(fileobj=source if not isinstance(source, (str, os.PathLike)) else None,
                          name=source if isinstance(source, (str, os.PathLike)) else None,
                          mode='r:*') as tf:
            for i, info in enumerate(tf.getmembers()):
                if i > limit:
                    tree.append({"name": "... [усечено, слишком много файлов]", "size": 0, "is_dir": False})
                    break
                tree.append({"name": info.name, "size": info.size, "is_dir": info.isdir()})
    elif handler == 'rar':
        if not HAS_RAR:
            raise ValueError('rar_missing')
        with rarfile.RarFile(source) as rf:
            for i, info in enumerate(rf.infolist()):
                if i > limit:
                    tree.append({"name": "... [усечено, слишком много файлов]", "size": 0, "is_dir": False})
                    break
                tree.append({"name": info.filename, "size": info.file_size, "is_dir": info.isdir()})
    elif handler == '7z':
        if not HAS_7Z:
            raise ValueError('7z_missing')
        with py7zr.SevenZipFile(source, mode='r') as zf:
            for i, info in enumerate(zf.list()):
                if i > limit:
                    tree.append({"name": "... [усечено, слишком много файлов]", "size": 0, "is_dir": False})
                    break
                is_dir = info.is_directory if hasattr(info, 'is_directory') else str(info.filename).endswith('/')
                tree.append({
                    "name": info.filename,
                    "size": getattr(info, 'uncompressed', 0) or 0,
                    "is_dir": is_dir,
                })
    else:
        raise ValueError('unsupported')
    return tree


@app.route('/torrent_meta/<token>')
@login_required
def torrent_meta(token):
    try:
        raw = resolve_file_token(token)
        folder, name = raw.split(':', 1)
        if folder not in ('uploads', 'notes'):
            abort(403)
        fm = None
        if folder == 'uploads':
            fm = load_db(META_FILE, {}).get(name)
            if not user_can_access_upload(fm, session.get('user')):
                abort(404)
        elif not user_can_access_note_file(name, session.get('user')):
            abort(404)
        base = UPLOAD_DIR if folder == 'uploads' else NOTES_IMG_DIR
        path = os.path.abspath(os.path.join(base, name))
        if not path.startswith(os.path.abspath(base)):
            abort(403)
        with db_lock:
            ghost_bin = load_db(GHOST_BIN_FILE, [])
            if any(os.path.normpath(x.get('path')) == os.path.normpath(path) for x in ghost_bin if x.get('path')):
                abort(404)
        if not os.path.exists(path):
            abort(404)
        display = resolve_upload_file_display_name(fm, name)
        try:
            raw_bytes, _disp = read_upload_meta_blob(path, fm, name, TORRENT_VIEW_MAX_BYTES)
            meta = parse_torrent_metadata(raw_bytes)
        except ValueError as ve:
            code = str(ve)
            if code == 'e2ee_client_only':
                return jsonify({"status": "error", "msg": "Torrent зашифрован — просмотр только после скачивания"}), 400
            if code == 'e2ee_incomplete':
                return jsonify({"status": "error", "msg": "Нет ключей E2E — перезагрузите файл"}), 422
            if code == 'file_too_large':
                return jsonify({"status": "error", "msg": f"Torrent-файл слишком большой (лимит {TORRENT_VIEW_MAX_BYTES // (1024*1024)} МБ)"}), 413
            if code in ('bad_torrent', 'no_info', 'bad_files'):
                return jsonify({"status": "error", "msg": "Неверный или повреждённый .torrent"}), 400
            return jsonify({"status": "error", "msg": "Неверный или повреждённый .torrent"}), 400
        except BencodeError:
            return jsonify({"status": "error", "msg": "Неверный bencode в .torrent"}), 400
        meta['status'] = 'ok'
        meta['display_name'] = display
        meta['read_only'] = True
        return jsonify(meta)
    except HTTPException as http_e:
        raise http_e
    except Exception as e:
        app.logger.error(f"Torrent meta error: {e}")
        return jsonify({"status": "error", "msg": "Ошибка чтения torrent"}), 500


@app.route('/zip_tree/<token>')
@login_required
def zip_tree(token):
    try:
        raw = resolve_file_token(token)
        folder, name = raw.split(':', 1)
        
        if folder not in ['uploads', 'notes']:
            abort(403)
        fm = None
        if folder == 'uploads':
            fm = load_db(META_FILE, {}).get(name)
            if not user_can_access_upload(fm, session.get('user')):
                abort(404)
        elif not user_can_access_note_file(name, session.get('user')):
            abort(404)

        base = UPLOAD_DIR if folder == 'uploads' else NOTES_IMG_DIR
        path = os.path.abspath(os.path.join(base, name))

        if not path.startswith(os.path.abspath(base)):
            abort(403)

        with db_lock:
            ghost_bin = load_db(GHOST_BIN_FILE, [])
            if any(os.path.normpath(x.get('path')) == os.path.normpath(path) for x in ghost_bin if x.get('path')):
                abort(404)

        if not os.path.exists(path):
            abort(404)

        try:
            handler, source, display = prepare_archive_source(path, fm, name)
            tree = list_archive_tree(handler, source)
        except ValueError as ve:
            code = str(ve)
            if code == 'e2ee_client_only':
                return jsonify({"status": "error", "msg": "Архив зашифрован — просмотр только через скачивание"}), 400
            if code == 'e2ee_incomplete':
                return jsonify({"status": "error", "msg": "Нет ключей E2E — перезагрузите файл"}), 422
            if code == 'archive_too_large':
                return jsonify({
                    "status": "error",
                    "msg": f"Архив слишком большой для просмотра (лимит {ARCHIVE_VIEW_MAX_BYTES // (1024*1024)} МБ). Скачайте файл.",
                }), 413
            if code == 'rar_missing':
                return jsonify({"status": "error", "msg": "RAR: установите rarfile и unrar на сервере"}), 400
            if code == '7z_missing':
                return jsonify({"status": "error", "msg": "7z: установите py7zr на сервере (pip install py7zr)"}), 400
            if code == 'unsupported':
                return jsonify({"status": "error", "msg": "Неподдерживаемый формат архива"}), 400
            return jsonify({"status": "error", "msg": "Неверный или повреждённый архив"}), 400
        except (zipfile.BadZipFile, tarfile.ReadError):
            return jsonify({"status": "error", "msg": "Неверный или повреждённый архив"}), 400
        except Exception as e:
            if HAS_RAR and isinstance(e, rarfile.Error):
                return jsonify({"status": "error", "msg": "Неверный или повреждённый RAR архив"}), 400
            raise

        return jsonify({"status": "ok", "tree": tree, "archive_name": display})
    except HTTPException as http_e:
        raise http_e
    except Exception as e:
        app.logger.error(f"Archive Tree Error: {e}")
        return jsonify({"status": "error", "msg": "Ошибка чтения архива"}), 500

@app.route('/zip_extract/<token>')
@login_required
def zip_extract(token):
    try:
        raw = resolve_file_token(token)
        folder, name = raw.split(':', 1)
        subpath = request.args.get('path', '')
        try:
            decoded_subpath = urllib.parse.unquote(subpath)
        except Exception:
            decoded_subpath = subpath

        def _bad_subpath(p):
            return (not isinstance(p, str)) or ('..' in p) or p.startswith('/') or p.startswith('\\') or ('\\' in p)

        if folder not in ['uploads', 'notes'] or _bad_subpath(subpath) or _bad_subpath(decoded_subpath):
            abort(403)
        fm = None
        if folder == 'uploads':
            fm = load_db(META_FILE, {}).get(name)
            if not user_can_access_upload(fm, session.get('user')):
                abort(404)
        elif not user_can_access_note_file(name, session.get('user')):
            abort(404)

        base = UPLOAD_DIR if folder == 'uploads' else NOTES_IMG_DIR
        archive_path = os.path.abspath(os.path.join(base, name))
        if not is_safe_path(base, archive_path) or not os.path.exists(archive_path):
            abort(404)

        if subpath.endswith('/'):
            abort(403, "Скачивание папок архива целиком отключено для защиты от OOM. Скачивайте файлы по отдельности.")

        try:
            handler, source, _display = prepare_archive_source(archive_path, fm, name)
        except ValueError as ve:
            code = str(ve)
            if code == 'archive_too_large':
                abort(413, f"Архив слишком большой для извлечения (лимит {ARCHIVE_VIEW_MAX_BYTES // (1024*1024)} МБ)")
            if code == 'e2ee_incomplete':
                abort(422, "Нет ключей E2E")
            abort(400, "Формат архива не поддерживается для извлечения")

        def stream_file(file_obj):
            while True:
                chunk = file_obj.read(STREAM_BUFFER_SIZE)
                if not chunk:
                    break
                yield chunk

        if isinstance(source, io.BytesIO):
            archive_size = source.getbuffer().nbytes
        else:
            archive_size = os.path.getsize(archive_path)

        def archive_open_zip():
            if isinstance(source, io.BytesIO):
                return zipfile.ZipFile(io.BytesIO(source.getvalue()), 'r')
            return zipfile.ZipFile(source, 'r')

        def archive_open_tar():
            if isinstance(source, io.BytesIO):
                return tarfile.open(fileobj=io.BytesIO(source.getvalue()), mode='r:*')
            return tarfile.open(source, 'r:*')

        if handler == 'zip':
            with archive_open_zip() as zf:
                try:
                    info = zf.getinfo(subpath)
                except KeyError:
                    abort(404)
                try:
                    compression_ratio = (info.file_size / float(archive_size)) if archive_size > 0 else float('inf')
                except Exception:
                    compression_ratio = float('inf')
                if compression_ratio > 500 or info.file_size > 10 * 1024 * 1024 * 1024:
                    abort(413, "Запрошенный файл слишком большой или архив выглядит как zip-bomb.")
                mime, _ = mimetypes.guess_type(os.path.basename(info.filename))
                entry = info

                def generate_zip():
                    with archive_open_zip() as z:
                        with z.open(entry) as f:
                            yield from stream_file(f)

                safe_name = urllib.parse.quote(os.path.basename(info.filename).encode('utf-8'))
                return Response(generate_zip(), mimetype=mime or 'application/octet-stream', headers={"Content-Disposition": f"attachment; filename*=UTF-8''{safe_name}"})

        if handler == 'tar':
            with archive_open_tar() as tf:
                try:
                    info = tf.getmember(subpath)
                except KeyError:
                    abort(404)
                if info.size > 10 * 1024 * 1024 * 1024:
                    abort(413, "Файл слишком большой (лимит 10 ГБ)")
                mime, _ = mimetypes.guess_type(os.path.basename(info.name))
                member = info

                def generate_tar():
                    with archive_open_tar() as t:
                        f = t.extractfile(member)
                        if f:
                            yield from stream_file(f)

                safe_name = urllib.parse.quote(os.path.basename(info.name).encode('utf-8'))
                return Response(generate_tar(), mimetype=mime or 'application/octet-stream', headers={"Content-Disposition": f"attachment; filename*=UTF-8''{safe_name}"})

        if handler == 'rar':
            if not HAS_RAR:
                abort(400, "Библиотека rarfile не установлена")
            with rarfile.RarFile(source) as rf:
                try:
                    info = rf.getinfo(subpath)
                except KeyError:
                    abort(404)
                if info.file_size > 10 * 1024 * 1024 * 1024:
                    abort(413, "Файл слишком большой (лимит 10 ГБ)")
                mime, _ = mimetypes.guess_type(os.path.basename(info.filename))
                entry = info

                def generate_rar():
                    with rarfile.RarFile(source) as r:
                        with r.open(entry) as f:
                            yield from stream_file(f)

                safe_name = urllib.parse.quote(os.path.basename(info.filename).encode('utf-8'))
                return Response(generate_rar(), mimetype=mime or 'application/octet-stream', headers={"Content-Disposition": f"attachment; filename*=UTF-8''{safe_name}"})

        if handler == '7z':
            if not HAS_7Z:
                abort(400, "Установите py7zr (pip install py7zr)")
            with py7zr.SevenZipFile(source, mode='r') as zf:
                entry_limit = ARCHIVE_VIEW_MAX_BYTES
                try:
                    for fi in zf.list():
                        if getattr(fi, 'filename', None) == subpath:
                            if (getattr(fi, 'uncompressed', 0) or 0) > entry_limit:
                                abort(413, "Файл слишком большой для извлечения")
                            break
                except HTTPException:
                    raise
                except Exception:
                    pass
                zf.reset()
                data = zf.read(targets=[subpath])
                if subpath not in data:
                    abort(404)
                payload = data[subpath].read()
                if len(payload) > entry_limit:
                    abort(413, "Файл слишком большой для извлечения")
                mime, _ = mimetypes.guess_type(os.path.basename(subpath))
                safe_name = urllib.parse.quote(os.path.basename(subpath).encode('utf-8'))
                return Response(payload, mimetype=mime or 'application/octet-stream', headers={"Content-Disposition": f"attachment; filename*=UTF-8''{safe_name}"})

        abort(400, "Формат архива не поддерживается для извлечения")

    except HTTPException as http_e:
        raise http_e
    except Exception as e:
        app.logger.error(f"Archive Extract Error: {e}")
        abort(500)

@app.route('/save_file_info/<path:file_id>', methods=['POST'])
@login_required
def save_file_info(file_id):
    denied = require_upload_access(file_id)
    if denied:
        return denied
    data = request.json or {}
    
    with db_lock:
        meta = load_db(META_FILE, {})
        
        if file_id not in meta:
            meta[file_id] = {
                "original_name": fernet.encrypt(file_id.encode('utf-8')).decode('utf-8'),
                "desc": "", "desc_date": "", "comments": [],
                "owner": session['user'],
                "legacy": not E2EE_REQUIRED,
                "e2ee": E2EE_REQUIRED,
            }
            
        if 'desc' in data:
            if not user_can_edit_upload_desc(meta[file_id], session['user']):
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if data.get('enc'):
                meta[file_id]['desc'] = data['desc']
                meta[file_id]['desc_enc'] = True
                meta[file_id]['desc_date'] = fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8')
            elif E2EE_REQUIRED:
                return jsonify({"status": "error", "msg": "Encrypted description required"}), 400
            else:
                raw_desc = data['desc'].encode('utf-8')
                meta[file_id]['desc'] = fernet.encrypt(raw_desc).decode('utf-8')
                meta[file_id]['desc_date'] = fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8')
            
        comment_added = False
        if 'comment' in data and data['comment'].strip():
            if len(data['comment']) > MAX_COMMENT_LEN:
                return jsonify({
                    "status": "error",
                    "msg": "comment_too_long",
                    "max": MAX_COMMENT_LEN,
                }), 400
            is_client_enc = str(data.get('enc', '')).lower() in ('1', 'true', 'yes') or data.get('enc') is True
            if E2EE_REQUIRED and not is_client_enc:
                return jsonify({"status": "error", "msg": "Encrypted comment required"}), 400
            client_id = str(data.get('client_id') or '').strip()
            if client_id:
                for c in meta[file_id].get('comments', []):
                    if c.get('client_id') == client_id and decrypt_meta_field(c.get('user')) == session['user']:
                        return jsonify({"status": "ok", "duplicate": True})
            if is_client_enc:
                meta[file_id]['comments'].append({
                    "user": fernet.encrypt(session['user'].encode('utf-8')).decode('utf-8'),
                    "date": fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8'),
                    "text": data['comment'],
                    "enc": True,
                    "client_id": client_id
                })
            else:
                clean_comment = bleach.clean(data['comment'], tags=[])
                raw_comment = clean_comment.encode('utf-8')
                meta[file_id]['comments'].append({
                    "user": fernet.encrypt(session['user'].encode('utf-8')).decode('utf-8'),
                    "date": fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8'),
                    "text": fernet.encrypt(raw_comment).decode('utf-8'),
                    "client_id": client_id
                })
            comment_added = True
            
        save_db(META_FILE, meta)
    if comment_added:
        sse_manager.notify_all({"type": "comment_update", "file_id": file_id, "action": "add"})
    return jsonify({"status": "ok"})

@app.route('/upload_note_chunk', methods=['POST'])
@login_required
@always_limit("100 per minute")
def upload_note_chunk():

    if request.content_length and request.content_length > CHUNK_SIZE_BYTES + 1024 * 1024:
        return jsonify({"status": "error", "msg": "Payload too large"}), 413

    free_space = shutil.disk_usage(NOTES_IMG_DIR).free
    if free_space < 500 * 1024 * 1024:
        return jsonify({"status": "error", "msg": "Критически мало места на диске"}), 507

    f = request.files.get('file')
    if not f:
        return jsonify({"status": "error"}), 400

    try:
        chunk_index = int(request.form.get('chunkIndex', 0))
        total_chunks = int(request.form.get('totalChunks', 1))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "msg": "Invalid chunk parameters"}), 400

    param_err = validate_upload_params(chunk_index, total_chunks, False)
    if param_err:
        return jsonify({"status": "error", "msg": param_err}), 400

    upload_id = request.form.get('uploadId', '')
    ext = request.form.get('ext', '')

    if not upload_id or not re.match(r'^[a-zA-Z0-9_\-]+$', upload_id):
        abort(400)

    if not track_upload_session(session['user'], upload_id):
        return jsonify({"status": "error", "msg": "Слишком много одновременных загрузок"}), 429

    if not acquire_upload_chunk_slot():
        return jsonify({"status": "error", "msg": "Сервер перегружен", "retry": True}), 503

    state = load_upload_state(upload_id)
    if state and state.get('owner') != session['user']:
        release_upload_chunk_slot()
        return jsonify({"status": "error", "msg": "Forbidden"}), 403
    if state and recover_completed_upload_state(state):
        release_upload_chunk_slot()
        return upload_complete_response(state, duplicate=True)
    if not state:
        try:
            file_size_hint = int(request.form.get('fileSize', 0))
        except (TypeError, ValueError):
            file_size_hint = 0
        state = {
            'upload_id': upload_id,
            'owner': session['user'],
            'total_chunks': total_chunks,
            'file_size': file_size_hint,
            'encrypted': False,
            'kind': 'notes',
            'ext': ext,
            'received': [],
        }
    else:
        if total_chunks != int(state.get('total_chunks') or total_chunks):
            release_upload_chunk_slot()
            return jsonify({"status": "error", "msg": "total_chunks mismatch"}), 400
        if ext and not state.get('ext'):
            state['ext'] = ext

    received_set = set(int(x) for x in state.get('received', []) if str(x).isdigit() or isinstance(x, int))
    if chunk_index in received_set:
        release_upload_chunk_slot()
        if state.get('complete') and state.get('file_id'):
            return upload_complete_response(state, duplicate=True)
        return jsonify({"status": "ok", "duplicate": True})
        
    temp_path = upload_part_path(upload_id, 'notes')
    if not temp_path:
        release_upload_chunk_slot()
        abort(403)
        
    try:
        chunk_offset = chunk_index * CHUNK_SIZE_BYTES
        if not os.path.exists(temp_path):
            with open(temp_path, 'wb') as f_init: pass
            
        with open(temp_path, 'r+b') as out_file:
            acquire_file_lock(out_file.fileno())
            try:
                out_file.seek(chunk_offset)
                bytes_written = 0
                while True:
                    chunk = f.read(8192)
                    if not chunk: break
                    bytes_written += len(chunk)
                    if bytes_written > MAX_CHUNK_BODY_BYTES:
                        raise ValueError("chunk too large")
                    out_file.write(chunk)
                if chunk_index == total_chunks - 1:
                    file_size = int(request.form.get('fileSize', 0))
                    if file_size > 0:
                        out_file.truncate(file_size)
                    else:
                        out_file.truncate()
            finally:
                release_file_lock(out_file.fileno())
            
        if chunk_index == total_chunks - 1:
            file_id = f"{uuid.uuid4().hex}"
            state['file_id'] = file_id
            state['finalizing'] = True
            save_upload_state(state)
            final_path = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, file_id)))
            os.replace(temp_path, final_path)
            
            if ext.lower() in ['.mp4', '.webm', '.mkv', '.avi', '.mov']:
                note_file_id = os.path.basename(final_path)
                schedule_video_preview_once(
                    note_file_id,
                    lambda fid=note_file_id, fp=final_path: _build_plain_video_preview(fid, fp),
                )
            mark_upload_complete(state, file_id, ext=state.get('ext') or ext)
            with user_upload_sessions_lock:
                user_upload_sessions.get(session['user'], {}).pop(upload_id, None)
            return upload_complete_response(state, duplicate=False)

        received_set.add(chunk_index)
        state['received'] = sorted(received_set)
        if chunk_index == total_chunks - 1:
            try:
                state['file_size'] = int(request.form.get('fileSize', 0)) or state.get('file_size', 0)
            except (TypeError, ValueError):
                pass
        save_upload_state(state)
        return jsonify({"status": "ok"})
    except Exception as e:
        app.logger.error(f"Note Chunk Error: {e}")
        return jsonify({"status": "error", "msg": "Сбой потока данных", "retry": True}), 500
    finally:
        release_upload_chunk_slot()

def _notebook_descendants(notebooks, root_id):
    """Return set of ids that are root_id or descend from it (cycle-safe)."""
    children = {}
    for nb in notebooks:
        children.setdefault(nb.get('parent_id') or None, []).append(nb.get('id'))
    out = set()
    stack = [root_id]
    while stack:
        cur = stack.pop()
        if cur in out:
            continue
        out.add(cur)
        for c in children.get(cur, []):
            stack.append(c)
    return out


@app.route('/notebooks', methods=['POST'])
@login_required
def save_notebook():
    nid = (request.form.get('id') or '').strip()
    name = request.form.get('name', '').strip()
    parent_id = (request.form.get('parent_id') or '').strip() or None
    is_e2ee = request.form.get('e2ee') == '1'

    if E2EE_REQUIRED and not is_e2ee:
        return jsonify({"status": "error", "msg": "Notebooks must be E2E encrypted"}), 400
    if not name:
        return jsonify({"status": "error", "msg": "Empty name"}), 400

    with db_lock:
        notebooks = load_db(NOTEBOOKS_FILE, [])

        if parent_id and not any(nb.get('id') == parent_id for nb in notebooks):
            parent_id = None

        stored_name = name if is_e2ee else fernet.encrypt(name.encode('utf-8')).decode('utf-8')

        existing = next((nb for nb in notebooks if nb.get('id') == nid), None) if nid else None
        if existing:
            denied = require_notebook_owner(existing)
            if denied:
                return denied
            if parent_id:
                parent_nb = next((nb for nb in notebooks if nb.get('id') == parent_id), None)
                if parent_nb and not user_can_modify_notebook(parent_nb, session['user']):
                    return jsonify({"status": "error", "msg": "Forbidden"}), 403
                bad = _notebook_descendants(notebooks, existing['id'])
                if parent_id in bad:
                    parent_id = existing.get('parent_id') or None
            existing['name'] = stored_name
            existing['parent_id'] = parent_id
            existing['e2ee'] = is_e2ee
            nb_id = existing['id']
        else:
            if parent_id:
                parent_nb = next((nb for nb in notebooks if nb.get('id') == parent_id), None)
                if parent_nb and not user_can_modify_notebook(parent_nb, session['user']):
                    return jsonify({"status": "error", "msg": "Forbidden"}), 403
            nb_id = str(uuid.uuid4())
            notebooks.append({
                "id": nb_id,
                "owner": session['user'],
                "name": stored_name,
                "parent_id": parent_id,
                "e2ee": is_e2ee,
            })

        save_db(NOTEBOOKS_FILE, notebooks)

    return jsonify({"status": "ok", "id": nb_id})


@app.route('/notebooks/<nid>', methods=['DELETE'])
@login_required
@always_limit("20 per minute")
def delete_notebook(nid):
    with db_lock:
        notebooks = load_db(NOTEBOOKS_FILE, [])
        target = next((nb for nb in notebooks if nb.get('id') == nid), None)
        denied = require_notebook_owner(target)
        if denied:
            return denied
        new_parent = target.get('parent_id') or None
        notebooks = [nb for nb in notebooks if nb.get('id') != nid]
        for nb in notebooks:
            if (nb.get('parent_id') or None) == nid:
                nb['parent_id'] = new_parent
        save_db(NOTEBOOKS_FILE, notebooks)

        notes_db = load_db(NOTES_FILE, [])
        changed = False
        for n in notes_db:
            if (n.get('notebook_id') or None) == nid:
                n['notebook_id'] = new_parent
                changed = True
        if changed:
            save_db(NOTES_FILE, notes_db)

    return jsonify({"status": "ok"})


@app.route('/notes', methods=['POST'])
@login_required
def save_note():
    free_space = shutil.disk_usage(NOTES_IMG_DIR).free
    if free_space < 500 * 1024 * 1024:
        return jsonify({"status": "error", "msg": "Критически мало места на диске сервера"}), 507

    nid = request.form.get('id')
    title = request.form.get('title', '').strip()
    content = request.form.get('content', '').strip()
    
    pre_files = request.form.getlist('pre_uploaded_files')
    pre_exts = request.form.getlist('pre_uploaded_exts')
    
    with db_lock:
        notes_db = load_db(NOTES_FILE, [])
        
        if nid:
            note = next((n for n in notes_db if n['id'] == nid), None)
            if not note:
                return jsonify({"status": "error", "msg": "Not found"}), 404
            denied = require_note_owner(note)
            if denied:
                return denied
        else:
            note = {
                "id": str(uuid.uuid4()),
                "owner": session['user'],
                "title": "",
                "content": "",
                "files": [],
                "file_exts": {}
            }
            notes_db.append(note)

        if E2EE_REQUIRED and request.form.get('e2ee') != '1':
            return jsonify({"status": "error", "msg": "Notes must be E2E encrypted"}), 400
            
        if 'notebook_id' in request.form and user_can_set_note_notebook(note, session['user']):
            req_nb = (request.form.get('notebook_id') or '').strip()
            if not req_nb:
                note['notebook_id'] = None
            else:
                notebooks_db = load_db(NOTEBOOKS_FILE, [])
                target_nb = next((nb for nb in notebooks_db if nb.get('id') == req_nb), None)
                if target_nb and (
                    user_is_admin(session['user'])
                    or user_can_modify_notebook(target_nb, session['user'])
                ):
                    note['notebook_id'] = req_nb
                else:
                    note['notebook_id'] = note.get('notebook_id')

        note['e2ee'] = request.form.get('e2ee') == '1'
        if note.get('e2ee'):
            note['title'] = request.form.get('title', '').strip()
            note['content'] = request.form.get('content', '').strip()
            note['e2ee_meta'] = request.form.get('e2ee_meta', '{}')
        elif not E2EE_REQUIRED:
            note['title'] = fernet.encrypt(title.encode('utf-8')).decode('utf-8')
            note['content'] = fernet.encrypt(content.encode('utf-8')).decode('utf-8')
        
        if 'file_exts' not in note:
            note['file_exts'] = {}
            
        new_files_order = []
        
        for i in range(len(pre_files)):
            raw_uuid = pre_files[i].split('.')[0]
            ext = pre_exts[i] if i < len(pre_exts) else ""
            
            final_path = os.path.join(NOTES_IMG_DIR, raw_uuid)
            if os.path.exists(final_path):
                if not user_may_attach_note_file(raw_uuid, session['user'], note, notes_db):
                    return jsonify({"status": "error", "msg": "Forbidden attachment"}), 403
                new_files_order.append(raw_uuid)
                if ext:
                    note['file_exts'][raw_uuid] = fernet.encrypt(ext.encode('utf-8')).decode('utf-8')
                
        note['files'] = new_files_order
                
        if 'tokens' in note:
            note['tokens'] = []
        
        save_db(NOTES_FILE, notes_db)
        note_id = note['id']
        
    return jsonify({"status": "ok", "id": note_id})

@app.route('/delete_note/<nid>', methods=['DELETE'])
@login_required
@always_limit("30 per minute")
def delete_note(nid):
    with db_lock:
        notes_db = load_db(NOTES_FILE, [])
        note = next((n for n in notes_db if n['id'] == nid), None)
        if not note:
            return jsonify({"status": "error", "msg": "Not found"}), 404
        denied = require_note_modify(note)
        if denied:
            return denied
        
        if note:
            for f in note.get('files', []):
                p = os.path.abspath(os.path.join(NOTES_IMG_DIR, f))
                if p.startswith(os.path.abspath(NOTES_IMG_DIR)):
                    safe_delete_file_and_preview(p)
            notes_db.remove(note)
            save_db(NOTES_FILE, notes_db)
            
    return jsonify({"status": "ok"})

@app.route('/delete_note_file/<nid>/<path:fname>', methods=['DELETE'])
@login_required
@always_limit("60 per minute")
def delete_note_file(nid, fname):
    with db_lock:
        notes_db = load_db(NOTES_FILE, [])
        note = next((n for n in notes_db if n['id'] == nid), None)
        
        if note:
            denied = require_note_owner(note)
            if denied:
                return denied
            raw_uuid = fname.split('.')[0]
            
            if raw_uuid in note.get('files', []):
                p = os.path.abspath(os.path.join(NOTES_IMG_DIR, raw_uuid))
                if not p.startswith(os.path.abspath(NOTES_IMG_DIR)):
                    abort(403)
                
                safe_delete_file_and_preview(p)
                
                note['files'].remove(raw_uuid)
                if raw_uuid in note.get('file_exts', {}):
                    del note['file_exts'][raw_uuid]
                    
                save_db(NOTES_FILE, notes_db)
            
    return jsonify({"status": "ok"})

@app.route('/delete_comment/<path:file_id>/<int:c_idx>', methods=['DELETE'])
@login_required
def delete_comment(file_id, c_idx):
    denied = require_upload_access(file_id)
    if denied:
        return denied
    with db_lock:
        meta = load_db(META_FILE, {})
        if file_id not in meta:
            return jsonify({"status": "error", "msg": "Not found"}), 404
        comments = meta[file_id].get('comments', [])
        if not (0 <= c_idx < len(comments)):
            return jsonify({"status": "error", "msg": "Not found"}), 404
        users_db = load_db(USERS_FILE, {})
        author = decrypt_meta_field(comments[c_idx].get('user'))
        viewer = session['user']
        if not (
            author and str(author).lower() == str(viewer).lower()
            or user_is_admin(viewer, users_db)
        ):
            return jsonify({"status": "error", "msg": "Forbidden"}), 403
        del comments[c_idx]
        save_db(META_FILE, meta)
    sse_manager.notify_all({"type": "comment_update", "file_id": file_id, "action": "delete"})
    return jsonify({"status": "ok"})


@app.route('/edit_comment/<path:file_id>/<int:c_idx>', methods=['POST'])
@login_required
def edit_comment(file_id, c_idx):
    denied = require_upload_access(file_id)
    if denied:
        return denied
    data = request.json or {}
    new_comment = (data.get('comment') or '').strip()
    if not new_comment:
        return jsonify({"status": "error", "msg": "Empty comment"}), 400
    if len(new_comment) > MAX_COMMENT_LEN:
        return jsonify({
            "status": "error",
            "msg": "comment_too_long",
            "max": MAX_COMMENT_LEN,
        }), 400

    with db_lock:
        meta = load_db(META_FILE, {})
        if file_id not in meta:
            return jsonify({"status": "error", "msg": "Not found"}), 404
        comments = meta[file_id].get('comments', [])
        if not (0 <= c_idx < len(comments)):
            return jsonify({"status": "error", "msg": "Not found"}), 404
        author = decrypt_meta_field(comments[c_idx].get('user'))
        if not author or str(author).lower() != str(session['user']).lower():
            return jsonify({"status": "error", "msg": "Forbidden"}), 403

        is_client_enc = str(data.get('enc', '')).lower() in ('1', 'true', 'yes') or data.get('enc') is True
        if E2EE_REQUIRED and not is_client_enc:
            return jsonify({"status": "error", "msg": "Encrypted comment required"}), 400

        if is_client_enc:
            comments[c_idx]['text'] = new_comment
            comments[c_idx]['enc'] = True
        else:
            comments[c_idx]['text'] = fernet.encrypt(new_comment.encode('utf-8')).decode('utf-8')
            comments[c_idx].pop('enc', None)

        comments[c_idx]['date'] = fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8')
        save_db(META_FILE, meta)

    sse_manager.notify_all({"type": "comment_update", "file_id": file_id, "action": "edit"})
    return jsonify({"status": "ok"})


@app.route('/api/chat/stream')
@app.route('/api/session/stream')
@login_required
@always_limit('90 per minute')
def session_event_stream():
    denied = validate_sse_stream_access()
    if denied:
        return denied
    user = session['user']

    def event_stream(stream_user):
        pubsub = redis_cli.pubsub()
        pubsub.subscribe('sse:all', f'sse:{stream_user}')
        try:
            yield "data: {\"type\": \"ping\"}\n\n"
            last_heartbeat = time.time()
            # Redis pubsub.listen() is blocking, but we need to send heartbeats.
            # get_message() can be used for non-blocking.
            while True:
                if request.environ.get('werkzeug.server.shutdown'):
                    break
                message = pubsub.get_message(timeout=1.0)
                if message and message['type'] == 'message':
                    data = message['data'].decode('utf-8') if isinstance(message['data'], bytes) else message['data']
                    yield f"data: {data}\n\n"

                now = time.time()
                if now - last_heartbeat > 20:
                    yield "data: {\"type\": \"ping\"}\n\n"
                    last_heartbeat = now
        except GeneratorExit:
            pass
        finally:
            pubsub.unsubscribe()
            pubsub.close()

    return Response(event_stream(user), mimetype="text/event-stream", headers={
        'Cache-Control': 'no-cache',
        'X-Accel-Buffering': 'no',
        'Connection': 'keep-alive'
    })


@app.route('/api/chat/sync', methods=['GET'])
@login_required
@optional_limit("600 per minute")
def chat_sync():
    touch_user_presence(session['user'], user_active=True)
    users = load_db(USERS_FILE, {})
    chats = load_db(CHAT_FILE, {"global": []})
    if compact_global_stickers(chats):
        save_db(CHAT_FILE, chats)
    me = session['user']
    user_list, banned_peers = build_chat_user_list(me, users, chats)
    unreads = compute_unread_map(chats, me, user_list)
    
    active_typing = typing_snapshot_broadcast()
    online_users, idle_users, last_seen = get_presence_snapshot()
    call_signals = drain_call_signals(session['user'])
    global_call_signals = drain_global_call_signals(me)
    
    my_rec = users.get(me, {})
    return jsonify({
        "me": me,
        "users": user_list,
        "banned_peers": banned_peers,
        "hub": build_hub_identity(),
        "unreads": unreads,
        "mention_unreads": compute_mention_unread_map(chats, me),
        "last_previews": compute_last_previews(chats, me, user_list, users_db=users),
        "typing": active_typing,
        "online": online_users,
        "idle": idle_users,
        "last_seen": last_seen,
        "call_signals": call_signals,
        "global_call": global_call_snapshot(),
        "global_call_signals": global_call_signals,
        "reload": GLOBAL_RELOAD_TIME,
        "user_mod": user_moderation_public(users),
        "my_mod": my_moderation_state(my_rec),
    })

@app.route('/api/chat/history/<target>', methods=['GET'])
@login_required
@always_limit("120 per minute")
def chat_history(target):
    try:
        offset = max(0, int(request.args.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    try:
        limit = int(request.args.get('limit', MAX_CHAT_HISTORY_LIMIT))
    except (TypeError, ValueError):
        limit = MAX_CHAT_HISTORY_LIMIT
    limit = min(max(limit, 1), MAX_CHAT_HISTORY_LIMIT)

    me = session['user']
    users_db = load_db(USERS_FILE, {})
    if not chat_peer_viewable(target, me, users_db):
        return jsonify({"messages": [], "total": 0}), 404

    chats = load_db(CHAT_FILE, {"global": []})
    chat_id = "global" if target == "global" else f"{sorted([me, target])[0]}_{sorted([me, target])[1]}"
    all_msgs = visible_chat_messages(chats.get(chat_id, []), me)
    total = len(all_msgs)
    
    if limit > 0:
        start = max(0, total - offset - limit)
        end = max(0, total - offset)
        paginated_msgs = all_msgs[start:end]
    else:
        paginated_msgs = all_msgs

    def _prepare_msgs_for_viewer(msgs):
        out = copy.deepcopy(msgs)
        if target == "global":
            for m in out:
                if message_author_banned(m, users_db):
                    continue
                if m.get("text"):
                    try:
                        m["text"] = fernet.decrypt(m["text"].encode('utf-8')).decode('utf-8')
                    except Exception:
                        pass
        for i, m in enumerate(out):
            if message_author_banned(m, users_db):
                out[i] = scrub_message_for_viewer(m, users_db)
        return out

    paginated_msgs_copy = _prepare_msgs_for_viewer(paginated_msgs)
    pinned_copy = _prepare_msgs_for_viewer([m for m in all_msgs if m.get('pinned')])

    return jsonify({"messages": paginated_msgs_copy, "total": total, "pinned": pinned_copy})


def optimize_sticker_bytes(raw, ext):
    """Loss-aware sticker compression. Returns (bytes, width|None, height|None)."""
    ext = str(ext or '').lower()
    if ext == 'jpg':
        ext = 'jpeg'
    try:
        from PIL import Image, ImageSequence
    except Exception:
        return raw, None, None
    max_dim = int(os.getenv('STICKER_MAX_DIM', '512'))
    try:
        im = Image.open(io.BytesIO(raw))
        w, h = im.size
        if not w or not h:
            return raw, None, None
        scale = min(1.0, max_dim / max(w, h))
        out_w, out_h = w, h
        if ext == 'gif':
            frames = []
            durations = []
            loop = im.info.get('loop', 0)
            for frame in ImageSequence.Iterator(im):
                fr = frame.convert('RGBA')
                if scale < 1.0:
                    fr = fr.resize((int(w * scale), int(h * scale)), Image.Resampling.LANCZOS)
                frames.append(fr)
                durations.append(int(frame.info.get('duration', im.info.get('duration', 80)) or 80))
            if scale < 1.0:
                out_w, out_h = int(w * scale), int(h * scale)
            buf = io.BytesIO()
            if len(frames) == 1:
                pal = frames[0].convert('P', palette=Image.Palette.ADAPTIVE, colors=256)
                pal.save(buf, format='GIF', optimize=True, duration=durations[0], loop=loop)
            else:
                pals = [f.convert('P', palette=Image.Palette.ADAPTIVE, colors=256) for f in frames]
                pals[0].save(
                    buf, format='GIF', save_all=True, append_images=pals[1:],
                    duration=durations, loop=loop, optimize=True, disposal=2,
                )
            out = buf.getvalue()
            if out and len(out) < len(raw):
                return out, out_w if scale < 1.0 else None, out_h if scale < 1.0 else None
            if scale < 1.0:
                buf = io.BytesIO()
                if len(frames) == 1:
                    frames[0].convert('P', palette=Image.Palette.ADAPTIVE, colors=256).save(
                        buf, format='GIF', optimize=True, duration=durations[0], loop=loop,
                    )
                else:
                    pals = [f.convert('P', palette=Image.Palette.ADAPTIVE, colors=256) for f in frames]
                    pals[0].save(
                        buf, format='GIF', save_all=True, append_images=pals[1:],
                        duration=durations, loop=loop, optimize=True, disposal=2,
                    )
                return buf.getvalue(), out_w, out_h
            return raw, None, None
        fr = im
        if scale < 1.0:
            out_w, out_h = int(w * scale), int(h * scale)
            fr = im.resize((out_w, out_h), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        fmt = 'JPEG' if ext == 'jpeg' else ext.upper()
        save_kw = {'optimize': True}
        if fmt == 'JPEG':
            fr = fr.convert('RGB')
            save_kw['quality'] = 92
        elif fmt == 'WEBP':
            save_kw['quality'] = 92
            save_kw['method'] = 4
        fr.save(buf, format=fmt, **save_kw)
        out = buf.getvalue()
        if out and (scale < 1.0 or len(out) < len(raw)):
            return out, out_w if scale < 1.0 else None, out_h if scale < 1.0 else None
    except Exception as e:
        app.logger.debug(f"Sticker optimize skipped: {e}")
    return raw, None, None


def persist_sticker_data_url(data_url, username):
    data_url = str(data_url or '')
    m = re.match(r'^data:image/(gif|webp|png|jpeg);base64,([A-Za-z0-9+/=\s]+)$', data_url, re.I)
    if not m:
        raise ValueError('Invalid sticker data')
    ext = 'jpg' if m.group(1).lower() == 'jpeg' else m.group(1).lower()
    try:
        raw = b64lib.b64decode(re.sub(r'\s+', '', m.group(2)), validate=True)
    except Exception:
        raise ValueError('Invalid base64')
    max_sticker_bytes = int(os.getenv('MAX_STICKER_BYTES', str(160 * 1024 * 1024)))
    if not raw or len(raw) > max_sticker_bytes:
        raise ValueError('Sticker too large')
    raw, opt_w, opt_h = optimize_sticker_bytes(raw, ext)
    if not raw:
        raise ValueError('Invalid sticker data')
    file_id = f"{uuid.uuid4().hex}.{ext}"
    path = os.path.abspath(os.path.join(STICKERS_DIR, file_id))
    if not is_safe_path(STICKERS_DIR, path):
        abort(403)
    with open(path, 'wb') as f:
        f.write(raw)
    # Sticker blobs are referenced from chat history and must be visible to message recipients.
    token = encrypt_path('stickers', file_id)
    out = {"token": token, "url": f"/v/{token}", "name": file_id}
    if opt_w and opt_h:
        out["w"] = opt_w
        out["h"] = opt_h
    return out


@app.route('/api/sticker/upload', methods=['POST'])
@login_required
@always_limit("120 per minute")
def upload_sticker_blob():
    data = request.json or {}
    try:
        out = persist_sticker_data_url(data.get('dataUrl'), session['user'])
    except ValueError as e:
        code = 413 if 'large' in str(e).lower() else 400
        return jsonify({"status": "error", "msg": str(e)}), code
    return jsonify({"status": "ok", **out})


def compact_plain_sticker_payload(text, username):
    s = str(text or '')
    direct = re.match(r'^\[STICKER:(data:image/[\s\S]+)\]$', s)
    if direct:
        try:
            uploaded = persist_sticker_data_url(direct.group(1), username)
            return f"[STICKER:{uploaded['url']}]", True
        except Exception as e:
            app.logger.error(f"Sticker compact failed: {e}")
            return s, False
    m = re.match(r'^\[STICKER:(zc:[\s\S]+)\]$', s)
    if not m:
        return s, False
    body = m.group(1)
    try:
        meta = json.loads(b64lib.b64decode(body[3:]).decode('utf-8'))
    except Exception:
        return s, False
    data_url = str(meta.get('d') or '')
    if not data_url.startswith('data:image/'):
        return s, False
    try:
        uploaded = persist_sticker_data_url(data_url, username)
    except Exception as e:
        app.logger.error(f"Sticker compact failed: {e}")
        return s, False
    meta['d'] = uploaded['url']
    uw, uh = uploaded.get('w'), uploaded.get('h')
    ow, oh = meta.get('w'), meta.get('h')
    if uw and uh:
        if ow and oh and (uw != ow or uh != oh):
            sx, sy = uw / ow, uh / oh
            if meta.get('px') is not None:
                meta['px'] = meta['px'] * sx
            if meta.get('py') is not None:
                meta['py'] = meta['py'] * sy
        meta['w'], meta['h'] = uw, uh
        crop_size = 384
        contain_base = min(crop_size / uw, crop_size / uh)
        cover_base = max(crop_size / uw, crop_size / uh)
        meta['bs'] = contain_base if meta.get('fit') == 'contain' else cover_base
    compact = 'zc:' + b64lib.b64encode(json.dumps(meta, ensure_ascii=False, separators=(',', ':')).encode('utf-8')).decode('ascii')
    return f"[STICKER:{compact}]", True


def compact_global_stickers(chats):
    changed = False
    for m in chats.get('global', []) or []:
        enc_text = m.get('text')
        if not enc_text:
            continue
        try:
            plain = fernet.decrypt(str(enc_text).encode('utf-8')).decode('utf-8')
        except Exception:
            continue
        if 'data:image/' not in plain and '[STICKER:zc:' not in plain:
            continue
        compact, did = compact_plain_sticker_payload(plain, m.get('user') or 'system')
        if did:
            m['text'] = fernet.encrypt(compact.encode('utf-8')).decode('utf-8')
            changed = True
    return changed


@app.route('/api/chat/send', methods=['POST'])
@login_required
@always_limit("60 per minute")
def chat_send():
    users = load_db(USERS_FILE, {})
    user_id = session['user']
    data = request.json or {}
    target = data.get('target', 'global')
    now = time.time()
    if target == 'global':
        muted_until = float(users.get(user_id, {}).get('muted_until') or 0)
        if muted_until > now:
            reason = (users.get(user_id, {}).get('mute_reason') or '').strip() or 'Модерация'
            return jsonify({
                "status": "error",
                "msg": "muted",
                "mute_reason": reason,
                "muted_until": muted_until,
            }), 403
        user_ts = user_spam_tracker.get(user_id, [])
        user_ts = [t for t in user_ts if now - t < 5.0]
        if len(user_ts) > 8:
            with db_lock:
                users = load_db(USERS_FILE, {})
                if user_id not in users:
                    users[user_id] = {}
                users[user_id]['muted_until'] = now + 60
                users[user_id]['mute_reason'] = 'Автоматически: спам в общем чате'
                save_db(USERS_FILE, users)
                mute_reason = users[user_id]['mute_reason']
                muted_until_val = users[user_id]['muted_until']
            sse_manager.notify_all()
            return jsonify({
                "status": "error",
                "msg": "spam_muted",
                "mute_reason": mute_reason,
                "muted_until": muted_until_val,
            }), 429
        user_ts.append(now)
        user_spam_tracker[user_id] = user_ts
    else:
        user_ts = user_spam_tracker.get(user_id, [])
        user_ts = [t for t in user_ts if now - t < 5.0]
        user_ts.append(now)
        user_spam_tracker[user_id] = user_ts
    
    plain_len = chat_plaintext_len(data, target)
    if plain_len > MAX_CHAT_TEXT_LEN:
        return jsonify({
            "status": "error",
            "msg": "text_too_long",
            "max": MAX_CHAT_TEXT_LEN,
        }), 400

    if target != 'global' and not chat_target_allowed(target, user_id, users):
        return jsonify({"status": "error", "msg": "peer_banned"}), 403

    chat_id = "global" if target == "global" else f"{sorted([session['user'], target])[0]}_{sorted([session['user'], target])[1]}"
    safe_file_token = sanitize_chat_file_token(data.get('fileToken'), user_id)
    msg = {
        "id": uuid.uuid4().hex, 
        "user": session['user'], 
        "time": time.strftime('%H:%M'), 
        "ts": time.time(),
        "replyTo": data.get('replyTo'),
        "fileToken": safe_file_token,
        "fileName": data.get('fileName') if safe_file_token else None,
        "reactions": {},
        "read_by": [],
        "pinned": False,
        "edited": False
    }

    sig_val = data.get('sig')
    if isinstance(sig_val, str) and 0 < len(sig_val) <= 256:
        msg["sig"] = sig_val

    if target == "global": 
        if '[STICKER:zc:' in str(data.get('text') or '') and 'data:image/' in str(data.get('text') or ''):
            return jsonify({"status": "error", "msg": "Sticker must be uploaded first"}), 413
        clean_text = bleach.clean(data.get('text', ''), tags=[])
        msg["text"] = fernet.encrypt(clean_text.encode('utf-8')).decode('utf-8') if clean_text else ""
    else:
        e2ee = data.get('e2ee_payload')
        if E2EE_REQUIRED and not e2ee:
            return jsonify({"status": "error", "msg": "DM requires end-to-end encryption"}), 400
        try:
            if len(json.dumps(e2ee)) > int(os.getenv('MAX_CHAT_E2EE_PAYLOAD_BYTES', str(512 * 1024))):
                return jsonify({"status": "error", "msg": "Encrypted message too large"}), 413
        except Exception:
            return jsonify({"status": "error", "msg": "Invalid encrypted payload"}), 400
        if data.get('text') and str(data.get('text', '')).strip():
            return jsonify({"status": "error", "msg": "Plaintext DM not allowed"}), 400
        msg["e2ee"] = e2ee
        msg["text"] = ""
    
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id not in chats: chats[chat_id] = []
        chats[chat_id].append(msg)
        save_db(CHAT_FILE, chats)
    
    sse_manager.notify_all()
    out = {"status": "ok", "id": msg["id"]}
    if msg.get("sig"):
        out["sig"] = msg["sig"]
    return jsonify(out)

MAX_SDP_BYTES = int(os.getenv('MAX_SDP_BYTES', str(128 * 1024)))
MAX_ICE_BYTES = int(os.getenv('MAX_ICE_BYTES', str(8 * 1024)))
MAX_CALL_E2EE_BYTES = int(os.getenv('MAX_CALL_E2EE_BYTES', str(256 * 1024)))


def _payload_len(v):
    try:
        if v is None:
            return 0
        if isinstance(v, str):
            return len(v)
        return len(json.dumps(v))
    except Exception:
        return 1 << 30


def _valid_call_signal_payload(data):
    if not isinstance(data, dict):
        return False
    if _payload_len(data.get('sdp')) > MAX_SDP_BYTES:
        return False
    if _payload_len(data.get('candidate')) > MAX_ICE_BYTES:
        return False
    if _payload_len(data.get('e2ee')) > MAX_CALL_E2EE_BYTES:
        return False
    return True


def _call_active_key(a, b):
    pair = sorted([str(a), str(b)])
    return f'call:active:{pair[0]}:{pair[1]}'


def _mark_call_active(a, b, ttl=300):
    try:
        redis_cli.set(_call_active_key(a, b), '1', ex=ttl)
    except Exception:
        pass


def _is_call_active(a, b):
    try:
        return bool(redis_cli.get(_call_active_key(a, b)))
    except Exception:
        # Fail open if Redis is unavailable so legitimate events are not lost.
        return True


@app.route('/api/call/signal', methods=['POST'])
@login_required
@optional_limit("1200 per minute")
def call_signal():
    data = request.json or {}
    target = data.get('target', '')
    if not target or not re.match(USER_REGEX, target):
        return jsonify({"status": "error", "msg": "Invalid target"}), 400
    users = load_db(USERS_FILE, {})
    if target not in users or users[target].get('banned'):
        return jsonify({"status": "error", "msg": "User not found"}), 404
    if not _valid_call_signal_payload(data):
        return jsonify({"status": "error", "msg": "Invalid signal payload"}), 400
    payload = {
        'from': session['user'],
        'type': data.get('type'),
        'sdp': data.get('sdp'),
        'candidate': data.get('candidate'),
        'e2ee': data.get('e2ee'),
        'ts': time.time(),
    }
    sse_manager.notify_user(target, {"type": "call_signal", "signal": payload})
    if payload.get('type') in ('offer', 'answer'):
        _mark_call_active(session['user'], target)
    if payload.get('type') == 'hangup':
        purge_call_signal_queues(session['user'], target)
    try:
        redis_cli.lpush(f'call:queue:{target}', json.dumps(payload))
        redis_cli.ltrim(f'call:queue:{target}', 0, 49)
        redis_cli.expire(f'call:queue:{target}', 120)
    except Exception:
        pass
    return jsonify({"status": "ok"})


@app.route('/api/call/event', methods=['POST'])
@login_required
@always_limit("60 per minute")
def call_event():
    data = request.json or {}
    target = (data.get('target') or '').strip()
    kind = (data.get('kind') or 'missed').strip().lower()
    if not target or not re.match(USER_REGEX, target):
        return jsonify({"status": "error", "msg": "Invalid target"}), 400
    if kind not in ('missed', 'declined', 'accepted'):
        return jsonify({"status": "error", "msg": "Invalid kind"}), 400
    users = load_db(USERS_FILE, {})
    if target not in users:
        return jsonify({"status": "error", "msg": "User not found"}), 404
    actor = session['user']
    if not _is_call_active(actor, target):
        return jsonify({"status": "error", "msg": "No active call"}), 409
    if kind == 'missed':
        msg_id = append_dm_call_event(actor, target, 'missed')
    elif kind == 'declined':
        msg_id = append_dm_call_event(actor, target, 'declined')
    else:
        dur = max(0, min(int(data.get('duration_sec') or 0), 86400))
        msg_id = append_dm_call_event(actor, target, 'accepted', dur)
    if not msg_id:
        return jsonify({"status": "error", "msg": "Could not record event"}), 500
    return jsonify({"status": "ok", "id": msg_id})


@app.route('/api/call/global/join', methods=['POST'])
@login_required
@optional_limit("120 per minute")
def global_call_join():
    user = session['user']
    with _global_call_lock:
        _global_call_participants[user] = time.time()
        participants = sorted(_global_call_participants.keys())
    broadcast_global_call_state()
    return jsonify({"status": "ok", "participants": participants})


@app.route('/api/call/global/leave', methods=['POST'])
@login_required
@optional_limit("120 per minute")
def global_call_leave():
    user = session['user']
    with _global_call_lock:
        _global_call_participants.pop(user, None)
        participants = sorted(_global_call_participants.keys())
    broadcast_global_call_state()
    return jsonify({"status": "ok", "participants": participants, "active": len(participants) > 0})


@app.route('/api/call/global/signal', methods=['POST'])
@login_required
@optional_limit("2400 per minute")
def global_call_signal():
    user = session['user']
    data = request.json or {}
    target = (data.get('target') or '').strip()
    if not target or not re.match(USER_REGEX, target):
        return jsonify({"status": "error", "msg": "Invalid target"}), 400
    with _global_call_lock:
        if user not in _global_call_participants or target not in _global_call_participants:
            return jsonify({"status": "error", "msg": "Not in call"}), 403
    if not _valid_call_signal_payload(data):
        return jsonify({"status": "error", "msg": "Invalid signal payload"}), 400
    payload = {
        'from': user,
        'type': data.get('type'),
        'sdp': data.get('sdp'),
        'candidate': data.get('candidate'),
        'ts': time.time(),
    }
    sse_manager.notify_user(target, {"type": "global_call_signal", "signal": payload})
    enqueue_global_call_signal(target, payload)
    return jsonify({"status": "ok"})


@app.route('/api/chat/read_msgs', methods=['POST'])
@login_required
def chat_read_msgs():
    data = request.json or {}
    target = data.get('target', 'global')
    msg_ids = data.get('msg_ids', [])
    user_id = session['user']

    if target != 'global' and not re.match(USER_REGEX, str(target)):
        return jsonify({"status": "error", "msg": "Invalid target"}), 400

    if not msg_ids: 
        return jsonify({"status": "ok"})

    chat_id = "global" if target == "global" else f"{sorted([user_id, target])[0]}_{sorted([user_id, target])[1]}"
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})

        if chat_id not in chats: 
            return jsonify({"status": "ok"})

        updated = False
        for m in chats[chat_id]:
            if m['id'] in msg_ids:
                if 'read_by' not in m: 
                    m['read_by'] = []
                if user_id not in m['read_by']:
                    m['read_by'].append(user_id)
                    updated = True

        if updated:
            save_db(CHAT_FILE, chats)
            sse_manager.notify_all()

    return jsonify({"status": "ok"})

@app.route('/api/chat/edit_msg', methods=['POST'])
@login_required
def chat_edit_msg():
    data = request.json or {}
    target = data.get('target', 'global')
    msg_id = data.get('msgId')
    new_text = data.get('text', '')
    new_e2ee = data.get('e2ee_payload')
    if len(new_text or '') > MAX_CHAT_TEXT_LEN:
        return jsonify({"status": "error", "msg": "text_too_long", "max": MAX_CHAT_TEXT_LEN}), 400
    chat_id = "global" if target == "global" else f"{sorted([session['user'], target])[0]}_{sorted([session['user'], target])[1]}"
    
    users_db = load_db(USERS_FILE, {})
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if m.get('id') == msg_id:
                    if user_can_edit_chat_message(m, session['user']):
                        if target == "global":
                            m["text"] = fernet.encrypt(new_text.encode('utf-8')).decode('utf-8') if new_text else ""
                        else:
                            if E2EE_REQUIRED and not new_e2ee:
                                return jsonify({"status": "error", "msg": "DM requires E2E"}), 400
                            if new_text and str(new_text).strip():
                                return jsonify({"status": "error", "msg": "Plaintext DM not allowed"}), 400
                            m["e2ee"] = new_e2ee
                            m["text"] = ""
                        m["edited"] = True
                        save_db(CHAT_FILE, chats)
                        sse_manager.notify_all()
                        return jsonify({"status": "ok", "id": msg_id})
                    else: return jsonify({"status": "error", "msg": "Forbidden"}), 403
    return jsonify({"status": "error", "msg": "Not found"}), 404

@app.route('/api/chat/delete_msg', methods=['POST'])
@login_required
def chat_delete_msg():
    data = request.json or {}
    target = data.get('target', 'global')
    msg_id = data.get('msgId')
    if not msg_id:
        return jsonify({"status": "error", "msg": "bad_request"}), 400
    msg_id = str(msg_id)
    scope = (data.get('scope') or 'everyone').strip().lower()
    if scope in ('me', 'self', 'local'):
        scope = 'me'
    elif scope != 'everyone':
        scope = 'everyone'
    user = session['user']
    chat_id = "global" if target == "global" else f"{sorted([user, target])[0]}_{sorted([user, target])[1]}"
    
    users_db = load_db(USERS_FILE, {})
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if str(m.get('id')) == msg_id:
                    if scope == 'me':
                        hidden = m.setdefault('hiddenFor', [])
                        if user not in hidden:
                            hidden.append(user)
                        save_db(CHAT_FILE, chats)
                        sse_manager.notify_user(user, {
                            "type": "chat_deleted",
                            "target": target,
                            "msgId": msg_id,
                            "scope": "me",
                            "deleted_by": user,
                        })
                        return jsonify({"status": "ok", "scope": "me"})
                    if not user_can_delete_chat_for_everyone(m, user, target, users_db):
                        return jsonify({"status": "error", "msg": "Forbidden"}), 403
                    chats[chat_id] = [x for x in chats[chat_id] if str(x.get('id')) != msg_id]
                    save_db(CHAT_FILE, chats)
                    delete_evt = {
                        "type": "chat_deleted",
                        "target": target,
                        "msgId": msg_id,
                        "scope": "everyone",
                        "deleted_by": user,
                    }
                    if target != "global":
                        delete_evt["participants"] = [user, target]
                    sse_manager.notify_all(delete_evt)
                    return jsonify({"status": "ok", "scope": "everyone"})
    return jsonify({"status": "error", "msg": "Not found"}), 404

@app.route('/api/chat/pin', methods=['POST'])
@login_required
def chat_pin_msg():
    data = request.json or {}
    target = data.get('target', 'global')
    msg_id = data.get('msgId')
    pinned = data.get('pinned', False)
    chat_id = "global" if target == "global" else f"{sorted([session['user'], target])[0]}_{sorted([session['user'], target])[1]}"
    
    users_db = load_db(USERS_FILE, {})
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if m.get('id') == msg_id:
                    if not user_is_admin(session['user'], users_db):
                        return jsonify({"status": "error", "msg": "Forbidden"}), 403
                    m['pinned'] = bool(pinned)
                    save_db(CHAT_FILE, chats)
                    sse_manager.notify_all()
                    return jsonify({"status": "ok"})
    return jsonify({"status": "error", "msg": "Not found"}), 404

@app.route('/api/chat/react', methods=['POST'])
@login_required
def chat_react_msg():
    data = request.json or {}
    target = data.get('target', 'global')
    msg_id = data.get('msgId')
    emoji = data.get('emoji')
    if not emoji: return jsonify({"status": "error"}), 400
    
    chat_id = "global" if target == "global" else f"{sorted([session['user'], target])[0]}_{sorted([session['user'], target])[1]}"
    user = session['user']
    
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if m.get('id') == msg_id:
                    if 'reactions' not in m: m['reactions'] = {}
                    
                    for e in list(m['reactions'].keys()):
                        if e != emoji and user in m['reactions'][e]:
                            m['reactions'][e].remove(user)
                            if not m['reactions'][e]: del m['reactions'][e]

                    if emoji not in m['reactions']: m['reactions'][emoji] = []
                    
                    if user in m['reactions'][emoji]:
                        m['reactions'][emoji].remove(user)
                        if not m['reactions'][emoji]: del m['reactions'][emoji]
                    else:
                        m['reactions'][emoji].append(user)
                        
                    save_db(CHAT_FILE, chats)
                    sse_manager.notify_all()
                    return jsonify({"status": "ok"})
    return jsonify({"status": "error", "msg": "Not found"}), 404

@app.route('/api/chat/status', methods=['POST'])
@login_required
def chat_status():
    data = request.json or {}
    me = session['user']

    if data.get('away'):
        remove_user_presence(me)
        broadcast_presence_sse(force=True)
        online_users, idle_users, last_seen = get_presence_snapshot()
        return jsonify({
            "status": "ok",
            "online": online_users,
            "idle": idle_users,
            "last_seen": last_seen,
        })

    if data.get('ping_only'):
        touch_user_presence(me, user_active=bool(data.get('push_activity')))
        broadcast_presence_sse()
        typing_snap = typing_snapshot_broadcast()
        sse_manager.notify_all(json.dumps({"type": "typing", "typing": typing_snap}))
        online_users, idle_users, last_seen = get_presence_snapshot()
        return jsonify({
            "status": "ok",
            "online": online_users,
            "idle": idle_users,
            "last_seen": last_seen,
            "typing": typing_snap,
        })

    touch_user_presence(me, user_active=True)
    target = data.get('target', 'global')
    chat_id = "global" if target == "global" else f"{sorted([session['user'], target])[0]}_{sorted([session['user'], target])[1]}"
    
    with db_lock:
        typing = load_db(TYPING_FILE, {})
        if chat_id not in typing: typing[chat_id] = {}
        last_t = typing[chat_id].get(session['user'], 0)
        now = time.time()
        if now - last_t < TYPING_MIN_INTERVAL:
            return jsonify({"status": "ok"})
            
        typing[chat_id][session['user']] = now
        save_db(TYPING_FILE, typing)
        
    active_typing = typing_snapshot_broadcast()
    sse_manager.notify_all(json.dumps({"type": "typing", "typing": active_typing}))
    broadcast_presence_sse()
    return jsonify({"status": "ok"})

@app.route('/api/pubkey/verify', methods=['POST'])
@login_required
def verify_pubkey():
    data = request.get_json() or {}
    target = (data.get('user') or '').strip()
    fingerprint = (data.get('fingerprint') or '1').strip()
    if not target:
        return jsonify({'error': 'missing user'}), 400
    try:
        redis_cli.hset(f'pubkey_verified:{session["user"]}', target, fingerprint)
    except Exception as e:
        app.logger.error(f"verify_pubkey failed: {e}")
        return jsonify({'error': 'storage_failure'}), 500
    return jsonify({'status': 'ok'})


@app.route('/api/pubkey/verified/<string:user>', methods=['GET'])
@login_required
def pubkey_verified(user):
    try:
        val = redis_cli.hget(f'pubkey_verified:{session["user"]}', user)
        if val:
            return jsonify({'verified': True, 'fingerprint': val.decode()})
    except Exception:
        pass
    return jsonify({'verified': False})


@app.route('/api/crypto/key', methods=['GET', 'POST'])
@login_required
def crypto_key():
    username = session['user']
    if request.method == 'POST':
        data = request.json or {}
        pub = data.get('pubKey')
        if pub is None and data.get('pub_enc'):
            pub = data.get('pub_enc')
        if pub is not None:
            try:
                pub_enc = json.dumps(pub) if isinstance(pub, dict) else str(pub)
                redis_cli.hset(f'pubkey:{username}', mapping={'pub_enc': pub_enc})
                redis_cli.expire(f'pubkey:{username}', 60 * 60 * 24 * 365)
            except Exception as e:
                app.logger.error(f"crypto_key redis store failed: {e}")
            with db_lock:
                keys = load_db(KEYS_FILE, {})
                keys[username] = pub
                save_db(KEYS_FILE, keys)
        return jsonify({"status": "ok"})

    merged = {}
    with db_lock:
        merged.update(load_db(KEYS_FILE, {}))
    try:
        for key in redis_cli.scan_iter('pubkey:*'):
            user = key.decode().split(':', 1)[1]
            data = redis_cli.hgetall(key)
            pub_enc = data.get(b'pub_enc')
            if pub_enc:
                try:
                    merged[user] = json.loads(pub_enc.decode())
                except json.JSONDecodeError:
                    merged[user] = pub_enc.decode()
    except Exception as e:
        app.logger.error(f"crypto_key redis read failed: {e}")
    return jsonify(merged)

@always_limit("5 per minute")
@app.route('/api/chat/og', methods=['POST'])
@login_required
def fetch_og():
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({"status": "error", "msg": "No URL provided"}), 400

    try:
        import urllib.request
        from urllib.request import Request
        from urllib.error import URLError

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        og_opener = urllib.request.build_opener(_NoRedirect())

        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return jsonify({"status": "error", "msg": "Unsupported URL scheme"}), 400

        current_url = url
        resp = None
        for _ in range(6):
            assert_ssrf_safe_url(current_url)
            req = Request(current_url, headers={'User-Agent': 'ZipZapper/1.0 (+)'})
            resp = og_opener.open(req, timeout=5)
            code = resp.getcode()
            if code in range(300, 400):
                location = resp.getheader('Location')
                resp.close()
                resp = None
                if not location:
                    return jsonify({"status": "error", "msg": "Redirect without location"}), 502
                current_url = urllib.parse.urljoin(current_url, location)
                parsed = urllib.parse.urlparse(current_url)
                if parsed.scheme not in ('http', 'https'):
                    return jsonify({"status": "error", "msg": "Unsupported URL scheme"}), 400
                continue
            break
        else:
            return jsonify({"status": "error", "msg": "Too many redirects"}), 502

        with resp:
            ctype = resp.headers.get('Content-Type', '')
            mime = ctype.split(';', 1)[0].lower()
            if not any(mime.startswith(x) for x in ('text/html', 'application/json', 'text/plain')):
                return jsonify({"status": "ok", "title": '', "desc": '', "image": ''})

            raw = resp.read(200000)
            text = raw.decode(resp.headers.get_content_charset() or 'utf-8', errors='replace')

        title = ''
        desc = ''
        image = ''

        m = re.search(r'<meta\s+property=["\']og:title["\']\s+content=["\']([^"\']+)["\']', text, flags=re.I)
        if m: title = html.unescape(m.group(1))
        if not title:
            m = re.search(r'<title>(.*?)</title>', text, flags=re.I|re.S)
            if m: title = html.unescape(m.group(1).strip())

        m = re.search(r'<meta\s+property=["\']og:description["\']\s+content=["\']([^"\']+)["\']', text, flags=re.I)
        if m: desc = html.unescape(m.group(1))
        if not desc:
            m = re.search(r'<meta\s+name=["\']description["\']\s+content=["\']([^"\']+)["\']', text, flags=re.I)
            if m: desc = html.unescape(m.group(1))

        m = re.search(r'<meta\s+property=["\']og:image["\']\s+content=["\']([^"\']+)["\']', text, flags=re.I)
        if m:
            image = sanitize_remote_image_url(m.group(1), parsed)

        return jsonify({"status": "ok", "title": title[:300], "desc": desc[:500], "image": image})
    except ValueError as e:
        err = str(e)
        if err in ('blocked_address', 'cannot_resolve', 'invalid_host', 'unsupported_scheme'):
            return jsonify({"status": "error", "msg": "Blocked or invalid URL"}), 403
        return jsonify({"status": "error", "msg": "Invalid URL"}), 400
    except URLError:
        return jsonify({"status": "error", "msg": "Remote fetch failed"}), 502
    except Exception as e:
        app.logger.error(f"OG Fetch Error: {e}")
        return jsonify({"status": "error", "msg": "Internal error"}), 500

if __name__ == '__main__':
    cert, key = CERT_PATH, KEY_PATH

    def _ipish(n):
        try:
            ipaddress.ip_address(n)
            return True
        except ValueError:
            return False

    def _cert_sans(path):
        try:
            c = crypto.load_certificate(crypto.FILETYPE_PEM, open(path, 'rb').read())
            for i in range(c.get_extension_count()):
                ext = c.get_extension(i)
                if ext.get_short_name() == b'subjectAltName':
                    raw = str(ext).split(':', 1)[-1]
                    found = set()
                    for part in raw.split(','):
                        part = part.strip()
                        if part.startswith('IP Address:'):
                            found.add(part.split(':', 1)[1].strip())
                        elif part.startswith('DNS:'):
                            found.add(part.split(':', 1)[1].strip())
                    return found
        except Exception:
            pass
        return set()

    def _load_private_key():
        if os.path.exists(key):
            with open(key, 'rb') as f:
                return crypto.load_privatekey(crypto.FILETYPE_PEM, f.read())
        pk = crypto.PKey()
        pk.generate_key(crypto.TYPE_RSA, 4096)
        return pk

    def _write_cert(names, pk):
        c = crypto.X509()
        c.get_subject().CN = names[0] if names else '127.0.0.1'
        c.set_serial_number(int(time.time()))
        c.gmtime_adj_notBefore(0)
        c.gmtime_adj_notAfter(3650 * 24 * 60 * 60)
        c.set_issuer(c.get_subject())
        c.set_pubkey(pk)
        alt = []
        for n in names:
            alt.append(f'IP:{n}' if _ipish(n) else f'DNS:{n}')
        try:
            san = crypto.X509Extension(b'subjectAltName', False, ', '.join(alt).encode('ascii'))
            c.add_extensions([san])
        except Exception:
            pass

        c.sign(pk, 'sha384')
        with open(cert, 'wb') as f:
            f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, c))
        with open(key, 'wb') as f:
            f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, pk))

    want_names = gather_ip_names()
    regen = os.getenv('REGEN_TLS_CERT', '0').lower() in ('1', 'true', 'yes')
    if not os.path.exists(cert) or not os.path.exists(key):
        pk = crypto.PKey()
        pk.generate_key(crypto.TYPE_RSA, 4096)
        _write_cert(want_names, pk)
        print(f'[TLS] Certificate created for: {", ".join(want_names)}')
    elif regen:
        pk = crypto.PKey()
        pk.generate_key(crypto.TYPE_RSA, 4096)
        _write_cert(want_names, pk)
        print(f'[TLS] Certificate regenerated (REGEN_TLS_CERT) — update pin in browser')
    else:
        missing = [n for n in want_names if _ipish(n) and n not in _cert_sans(cert)]
        if missing:
            print(f'[TLS] New addresses {missing} — re-issuing cert (same key, pin unchanged)')
            _write_cert(want_names, _load_private_key())

    fp = get_cert_fingerprint()
    if fp:
        print(f'[TLS] Pin fingerprint (SPKI SHA-256): {fp[:16]}…')

    threading.Thread(target=regular_trash_cleanup, daemon=True).start()

    import platform
    if platform.system() == 'Windows':
        print("[FIREWALL] В Windows Defender Firewall может потребоваться открыть порт:")
        print(f"  netsh advfirewall firewall add rule name=\"ZipZapper\" dir=in action=allow protocol=TCP localport={BIND_PORT}")
    elif platform.system() == 'Linux':
        import subprocess
        try:
            res = subprocess.run(['ufw', 'status'], capture_output=True, text=True)
            if 'Status: active' in res.stdout:
                print(f"[FIREWALL] У вас включен ufw. Для доступа в LAN выполните:\n  sudo ufw allow {BIND_PORT}/tcp")
        except:
            pass

    try:
        from bootstrap import ensure_webrtc_turn_creds, print_access_banner, write_kubeconfig
        ensure_webrtc_turn_creds()
        write_kubeconfig(BIND_PORT)
        print_access_banner(BIND_PORT)
    except Exception:
        pass
    if SHARED_VAULT:
        print(f'[VAULT] Shared vault FP (do not delete server_data/vault_aes.key): {shared_vault_key_fingerprint()}')

    print_console_help()
    threading.Thread(target=console_manager, daemon=True).start()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)

    app.run(host=BIND_ADDR, port=BIND_PORT, ssl_context=ctx, threaded=True)
