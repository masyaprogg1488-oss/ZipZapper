import os, time, json, uuid, logging, ssl, secrets, threading, html, mimetypes, re, sys, shutil, zipfile, io, urllib.parse, hashlib, hmac, tarfile, queue, copy, ipaddress, tempfile, platform, fnmatch, unicodedata
from functools import wraps
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify, send_from_directory, Response, render_template, abort, session, send_file, redirect, url_for, g, make_response
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict
from werkzeug.exceptions import HTTPException
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64 as b64lib
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from redis import Redis
from flask_session import Session
from flask_limiter import Limiter

os.environ.setdefault('FLASK_SKIP_DOTENV', '1')
from bootstrap import is_trusted_client_ip, build_access_urls, gather_ip_names, load_dotenv_early, detect_hardware_profile, get_system_memory_info
load_dotenv_early()

try:
    import cv2
    HAS_CV2 = True
except ImportError:
    cv2 = None
    HAS_CV2 = False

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


try:
    from PIL import Image as _PilImage, ImageFile as _PilImageFile
    _PilImage.MAX_IMAGE_PIXELS = 50_000_000
    _PilImageFile.LOAD_TRUNCATED_IMAGES = False
except Exception:
    pass

_win_acl_locked = set()


def _chmod_private(path, mode=0o600):
    if os.name == 'nt':
        norm = os.path.normcase(os.path.abspath(path))
        if norm in _win_acl_locked or not os.path.exists(path):
            return
        _win_acl_locked.add(norm)
        try:
            import subprocess as _sp
            user = os.environ.get('USERNAME', '').strip()
            if user:
                is_dir = os.path.isdir(path)
                perm = f'{user}:(OI)(CI)F' if is_dir else f'{user}:F'
                sys_perm = '*S-1-5-18:(OI)(CI)F' if is_dir else '*S-1-5-18:F'
                adm_perm = '*S-1-5-32-544:(OI)(CI)F' if is_dir else '*S-1-5-32-544:F'
                _sp.run(
                    ['icacls', path, '/inheritance:r', '/grant:r', perm, sys_perm, adm_perm],
                    stdout=_sp.DEVNULL,
                    stderr=_sp.DEVNULL,
                    timeout=3,
                )
        except Exception:
            pass
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def acquire_file_lock(file_obj):
    if os.name == 'nt':
        import msvcrt
        try:
            pos = file_obj.tell()
            file_obj.seek(0)
            msvcrt.locking(file_obj.fileno(), msvcrt.LK_LOCK, 1)
            file_obj.seek(pos)
        except OSError:
            pass
    else:
        import fcntl
        try:
            fcntl.flock(file_obj.fileno(), fcntl.LOCK_EX)
        except OSError:
            pass


def release_file_lock(file_obj):
    if os.name == 'nt':
        import msvcrt
        try:
            pos = file_obj.tell()
            file_obj.seek(0)
            msvcrt.locking(file_obj.fileno(), msvcrt.LK_UNLCK, 1)
            file_obj.seek(pos)
        except OSError:
            pass
    else:
        import fcntl
        try:
            fcntl.flock(file_obj.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass


class _LocalRedisPipeline:
    def __init__(self, store):
        self._store = store
        self._ops = []

    def __getattr__(self, name):
        target = getattr(self._store, name)
        def _queued(*args, **kwargs):
            self._ops.append((target, args, kwargs))
            return self
        return _queued

    def execute(self):
        return [fn(*a, **kw) for fn, a, kw in self._ops]


class _LocalRedisFallback:
    is_fallback = True

    def __init__(self, vault_path=None, fernet_getter=None):
        self._lock = threading.RLock()
        self._kv = {}
        self._exp = {}
        self._vault_path = vault_path
        self._fernet_getter = fernet_getter
        self._dirty = False
        self._last_flush = 0.0
        self._load_vault()

    def _load_vault(self):
        if not self._vault_path or not self._fernet_getter or not os.path.isfile(self._vault_path):
            return
        try:
            f = self._fernet_getter()
            raw = open(self._vault_path, 'rb').read()
            if not raw:
                return
            doc = json.loads(f.decrypt(raw).decode('utf-8'))
            now = time.time()
            for k, entry in (doc.get('items') or {}).items():
                exp = entry.get('exp')
                if exp is not None and now >= float(exp):
                    continue
                kind = entry.get('t')
                if kind == 'b':
                    self._kv[k] = b64lib.b64decode(entry['v'])
                elif kind == 'h':
                    self._kv[k] = {b64lib.b64decode(fk): b64lib.b64decode(fv) for fk, fv in entry['v'].items()}
                elif kind == 's':
                    self._kv[k] = {b64lib.b64decode( item ) for item in entry['v']}
                if exp is not None:
                    self._exp[k] = float(exp)
        except Exception:
            pass

    def _persist_locked(self, force=False):
        if not self._vault_path or not self._fernet_getter:
            return
        now = time.time()
        if not force and (now - self._last_flush) < 1.5:
            self._dirty = True
            return
        try:
            f = self._fernet_getter()
            items = {}
            for k in list(self._kv.keys()):
                if not self._alive(k):
                    continue
                if not (k.startswith('session:') or k.startswith('zz:')):
                    continue
                v = self._kv[k]
                exp = self._exp.get(k)
                if isinstance(v, bytes):
                    items[k] = {'t': 'b', 'v': b64lib.b64encode(v).decode('ascii'), 'exp': exp}
                elif isinstance(v, dict):
                    items[k] = {
                        't': 'h',
                        'v': {b64lib.b64encode(fk).decode('ascii'): b64lib.b64encode(fv).decode('ascii') for fk, fv in v.items()},
                        'exp': exp,
                    }
                elif isinstance(v, set):
                    items[k] = {'t': 's', 'v': [b64lib.b64encode(x).decode('ascii') for x in v], 'exp': exp}
            enc = f.encrypt(json.dumps({'items': items}).encode('utf-8'))
            os.makedirs(os.path.dirname(self._vault_path), exist_ok=True)
            tmp = self._vault_path + '.tmp'
            with open(tmp, 'wb') as fh:
                fh.write(enc)
            os.replace(tmp, self._vault_path)
            _chmod_private(self._vault_path, 0o600)
            self._dirty = False
            self._last_flush = now
        except Exception:
            pass

    def _b(self, v):
        if isinstance(v, bytes):
            return v
        return str(v).encode('utf-8')

    def _s(self, k):
        return k.decode('utf-8') if isinstance(k, bytes) else str(k)

    def _alive(self, k):
        exp = self._exp.get(k)
        if exp is not None and time.time() >= exp:
            self._kv.pop(k, None)
            self._exp.pop(k, None)
            return False
        return k in self._kv

    def ping(self):
        return True

    def flushdb(self):
        with self._lock:
            self._kv.clear()
            self._exp.clear()
            if self._vault_path and os.path.exists(self._vault_path):
                try:
                    os.remove(self._vault_path)
                except OSError:
                    pass
        return True

    def pipeline(self):
        return _LocalRedisPipeline(self)

    def export_live_snapshot(self):
        out = []
        now = time.time()
        with self._lock:
            for k in list(self._kv.keys()):
                if not self._alive(k):
                    continue
                exp = self._exp.get(k)
                ttl = max(1, int(exp - now)) if exp is not None else None
                out.append((k, copy.deepcopy(self._kv[k]), ttl))
        return out

    def expire(self, key, seconds):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return False
            self._exp[k] = time.time() + max(1, int(seconds))
            return True

    def ttl(self, key):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return -2
            exp = self._exp.get(k)
            if exp is None:
                return -1
            return max(0, int(exp - time.time()))

    def exists(self, key):
        k = self._s(key)
        with self._lock:
            return 1 if self._alive(k) else 0

    def delete(self, *keys):
        removed = 0
        with self._lock:
            for key in keys:
                k = self._s(key)
                if k in self._kv:
                    self._kv.pop(k, None)
                    self._exp.pop(k, None)
                    removed += 1
            if removed:
                self._persist_locked(force=any(self._s(x).startswith('session:') for x in keys))
        return removed

    def get(self, key):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return None
            val = self._kv.get(k)
            return val if isinstance(val, bytes) else None

    def set(self, key, val, ex=None):
        k = self._s(key)
        with self._lock:
            self._kv[k] = self._b(val)
            if ex is not None:
                self._exp[k] = time.time() + max(1, int(ex))
            else:
                self._exp.pop(k, None)
            if k.startswith('session:') or k.startswith('zz:'):
                self._persist_locked(force=k.startswith('session:'))
        return True

    def setex(self, key, seconds, val):
        return self.set(key, val, ex=seconds)

    def scan_iter(self, match=None):
        with self._lock:
            keys = [k for k in list(self._kv.keys()) if self._alive(k)]
        for k in keys:
            if match is None or fnmatch.fnmatch(k, self._s(match)):
                yield self._b(k)

    def hset(self, key, field=None, value=None, mapping=None):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), dict):
                self._kv[k] = {}
            h = self._kv[k]
            if field is not None:
                h[self._b(field)] = self._b(value if value is not None else '')
            if mapping:
                for mf, mv in mapping.items():
                    h[self._b(mf)] = self._b(mv)
            return len(h)

    def hget(self, key, field):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return None
            h = self._kv.get(k)
            return h.get(self._b(field)) if isinstance(h, dict) else None

    def hgetall(self, key):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return {}
            h = self._kv.get(k)
            return dict(h) if isinstance(h, dict) else {}

    def hdel(self, key, *fields):
        k = self._s(key)
        removed = 0
        with self._lock:
            if not self._alive(k):
                return 0
            h = self._kv.get(k)
            if isinstance(h, dict):
                for f in fields:
                    if self._b(f) in h:
                        h.pop(self._b(f), None)
                        removed += 1
        return removed

    def hlen(self, key):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return 0
            h = self._kv.get(k)
            return len(h) if isinstance(h, dict) else 0

    def sadd(self, key, *members):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), set):
                self._kv[k] = set()
            s = self._kv[k]
            before = len(s)
            for m in members:
                s.add(self._b(m))
            return len(s) - before

    def srem(self, key, *members):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return 0
            s = self._kv.get(k)
            if not isinstance(s, set):
                return 0
            before = len(s)
            for m in members:
                s.discard(self._b(m))
            return before - len(s)

    def smembers(self, key):
        k = self._s(key)
        with self._lock:
            if not self._alive(k):
                return set()
            s = self._kv.get(k)
            return set(s) if isinstance(s, set) else set()

    def zadd(self, key, mapping):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), list):
                self._kv[k] = []
            z = {m: sc for m, sc in self._kv[k]}
            for member, score in (mapping or {}).items():
                z[self._b(member)] = float(score)
            self._kv[k] = [[m, sc] for m, sc in z.items()]
            return len(mapping or {})

    def zrem(self, key, *members):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), list):
                return 0
            targets = {self._b(m) for m in members}
            before = len(self._kv[k])
            self._kv[k] = [pair for pair in self._kv[k] if pair[0] not in targets]
            return before - len(self._kv[k])

    def zremrangebyscore(self, key, min_s, max_s):
        k = self._s(key)
        lo = float('-inf') if min_s in ('-inf', None) else float(min_s)
        hi = float('inf') if max_s in ('+inf', 'inf', None) else float(max_s)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), list):
                return 0
            before = len(self._kv[k])
            self._kv[k] = [pair for pair in self._kv[k] if not (lo <= pair[1] <= hi)]
            return before - len(self._kv[k])

    def zrangebyscore(self, key, min_s, max_s):
        k = self._s(key)
        lo = float('-inf') if min_s in ('-inf', None) else float(min_s)
        hi = float('inf') if max_s in ('+inf', 'inf', None) else float(max_s)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), list):
                return []
            matched = [pair for pair in self._kv[k] if lo <= pair[1] <= hi]
            matched.sort(key=lambda p: p[1])
            return [p[0] for p in matched]

    def lpush(self, key, *values):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), tuple):
                self._kv[k] = ([], 'list')
            lst = self._kv[k][0]
            for v in values:
                lst.insert(0, self._b(v))
            return len(lst)

    def lpop(self, key):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), tuple):
                return None
            lst = self._kv[k][0]
            return lst.pop(0) if lst else None

    def ltrim(self, key, start, end):
        k = self._s(key)
        with self._lock:
            if not self._alive(k) or not isinstance(self._kv.get(k), tuple):
                return True
            lst = self._kv[k][0]
            s_idx = max(0, int(start))
            e_idx = len(lst) - 1 if int(end) == -1 else int(end)
            self._kv[k] = (lst[s_idx:e_idx + 1], 'list')
            return True

    def scan_iter(self, match='*'):
        with self._lock:
            keys = [k for k in list(self._kv.keys()) if self._alive(k) and fnmatch.fnmatch(k, match)]
        for k in keys:
            yield k.encode('utf-8')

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
_chmod_private(DATA_DIR, 0o700)

file_handler = logging.FileHandler(os.path.join(DATA_DIR, 'error.log'), encoding='utf-8')
file_handler.setLevel(logging.ERROR)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
file_handler.setFormatter(formatter)
log.addHandler(file_handler)
app.logger.addHandler(file_handler)


def _strip_env_quotes(val):
    v = val.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        return v[1:-1]
    return v


def _upsert_env_file(key, value):
    env_file = os.path.join(BASE_DIR, '.env')
    lines = []
    if os.path.exists(env_file):
        try:
            with open(env_file, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except OSError:
            lines = []
    found = False
    out = []
    for line in lines:
        s = line.strip()
        if s and not s.startswith('#') and '=' in s and s.split('=', 1)[0].strip() == key:
            out.append(f'{key}={value}\n')
            found = True
        else:
            out.append(line if line.endswith('\n') else line + '\n')
    if not found:
        out.append(f'{key}={value}\n')
    try:
        with open(env_file, 'w', encoding='utf-8') as f:
            f.writelines(out)
        _chmod_private(env_file, 0o600)
    except OSError:
        pass


def auto_secure_env_keys():
    env_file = os.path.join(BASE_DIR, '.env')

    if os.path.exists(env_file):
        with open(env_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    os.environ.setdefault(k.strip(), _strip_env_quotes(v))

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
                _upsert_env_file(env_name, key_val)
                os.environ[env_name] = key_val
                os.remove(file_path)
                print(f"[SECURE] Ключ {env_name} успешно перенесен в .env и удален из БД.")

    if not os.environ.get('ZIPZAPPER_FLASK_SECRET_KEY'):
        val = secrets.token_hex(32)
        os.environ['ZIPZAPPER_FLASK_SECRET_KEY'] = val
        _upsert_env_file('ZIPZAPPER_FLASK_SECRET_KEY', val)

    if not os.environ.get('ZIPZAPPER_FILE_SERIALIZER_KEY'):
        val = secrets.token_hex(32)
        os.environ['ZIPZAPPER_FILE_SERIALIZER_KEY'] = val
        _upsert_env_file('ZIPZAPPER_FILE_SERIALIZER_KEY', val)

    if not os.environ.get('ZIPZAPPER_DB_KEY'):
        val = Fernet.generate_key().decode('utf-8')
        os.environ['ZIPZAPPER_DB_KEY'] = val
        _upsert_env_file('ZIPZAPPER_DB_KEY', val)

    if not os.environ.get('REDIS_URL'):
        os.environ['REDIS_URL'] = 'redis://127.0.0.1:6379/0'
        _upsert_env_file('REDIS_URL', os.environ['REDIS_URL'])

    if not os.environ.get('AUTH_MODE'):
        os.environ['AUTH_MODE'] = 'login'
        _upsert_env_file('AUTH_MODE', 'login')

    if not os.environ.get('E2EE_REQUIRED'):
        os.environ['E2EE_REQUIRED'] = 'auto'
        _upsert_env_file('E2EE_REQUIRED', 'auto')


auto_secure_env_keys()

app.secret_key = os.environ.get('ZIPZAPPER_FLASK_SECRET_KEY')
file_secret = os.environ.get('ZIPZAPPER_FILE_SERIALIZER_KEY')
serializer = URLSafeTimedSerializer(file_secret)
fernet = Fernet(os.environ.get('ZIPZAPPER_DB_KEY').encode('utf-8'))

DEFAULT_BIND_PORT = 47821
BIND_ADDR = os.getenv('BIND_ADDR', '0.0.0.0')
BIND_PORT = int(os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))
REDIS_URL = os.getenv('REDIS_URL', 'redis://127.0.0.1:6379/0')
LAN_MODE = os.getenv('LAN_MODE', '1').lower() in ('1', 'true', 'yes')
HW_PROFILE = detect_hardware_profile()
HW_AUTOTUNE = os.getenv('HW_AUTOTUNE', '1').strip().lower() not in ('0', 'false', 'no', 'off')


def _hw_env_int(env_key, stock_vals, hw_val, non_lan_val=None):
    raw = os.getenv(env_key)
    if not LAN_MODE and non_lan_val is not None and (raw is None or not HW_AUTOTUNE):
        return int(raw) if raw is not None else int(non_lan_val)
    if raw is None:
        return int(hw_val)
    try:
        parsed = int(raw)
    except ValueError:
        return int(hw_val)
    if HW_AUTOTUNE and parsed in stock_vals:
        return int(hw_val)
    return parsed


CHUNK_SIZE_MB = _hw_env_int('CHUNK_SIZE_MB', (32,), HW_PROFILE['chunk_size_mb'], 5)
CHUNK_SIZE_BYTES = CHUNK_SIZE_MB * 1024 * 1024
E2EE_SLOT_OVERHEAD = 12 + 16
ENCRYPTED_CHUNK_SLOT = CHUNK_SIZE_BYTES + E2EE_SLOT_OVERHEAD
STREAM_BUFFER_SIZE = _hw_env_int('STREAM_BUFFER_SIZE', (1048576,), HW_PROFILE['stream_buffer_bytes'], 1048576)
PARALLEL_UPLOADS = _hw_env_int('PARALLEL_UPLOADS', (8,), HW_PROFILE['parallel_uploads'], 6)
MOBILE_CHUNK_SIZE_MB = _hw_env_int('MOBILE_CHUNK_SIZE_MB', (8,), HW_PROFILE['mobile_chunk_size_mb'], 5)
MOBILE_PARALLEL_UPLOADS = _hw_env_int('MOBILE_PARALLEL_UPLOADS', (2,), HW_PROFILE['mobile_parallel_uploads'], 2)
SHARED_VAULT = True
VAULT_KEY_FILE = os.path.join(DATA_DIR, 'vault_aes.key')
SESSION_LIFETIME_HOURS = int(os.getenv('SESSION_LIFETIME_HOURS', '168'))
SESSION_LIFETIME_SEC = SESSION_LIFETIME_HOURS * 3600
PENDING_LOGIN_TTL_SEC = int(os.getenv('PENDING_LOGIN_TTL_SEC', '600'))
TWOFA_OFFLINE_GRACE_SEC = max(300, int(os.getenv('TWOFA_OFFLINE_GRACE_SEC', '86400')))
LOGIN_DENY_COOLDOWN_SEC = int(os.getenv('LOGIN_DENY_COOLDOWN_SEC', '86400'))
TRUSTED_DEVICE_DAYS = int(os.getenv('TRUSTED_DEVICE_DAYS', '30'))
TRUSTED_DEVICE_COOKIE = 'zz_td'
MAX_SSE_PER_USER = _hw_env_int('MAX_SSE_PER_USER', (20,), HW_PROFILE['max_sse_per_user'], 3)
CERT_PATH = os.getenv('CERT_PATH', os.path.join(BASE_DIR, 'cert.pem'))
KEY_PATH = os.getenv('KEY_PATH', os.path.join(BASE_DIR, 'key.pem'))

_auth_mode_lock = threading.Lock()
_ENV_FILE_PATH = os.path.join(BASE_DIR, '.env')
_env_sync_mtime = os.path.getmtime(_ENV_FILE_PATH) if os.path.isfile(_ENV_FILE_PATH) else 0.0
_env_sync_last_check = 0.0


def _normalize_auth_mode(raw):
    val = str(raw or '').strip().lower()
    if val in ('password', 'strict', 'invite', 'passwords', '0', 'false', 'no'):
        return 'password'
    return 'login'


_current_auth_mode = _normalize_auth_mode(os.getenv('AUTH_MODE', 'login'))


def _sync_env_modes_if_changed(force=False):
    global _env_sync_mtime, _env_sync_last_check, _current_auth_mode
    now = time.time()
    if not force and (now - _env_sync_last_check) < 0.5:
        return
    _env_sync_last_check = now
    try:
        mt = os.path.getmtime(_ENV_FILE_PATH) if os.path.isfile(_ENV_FILE_PATH) else 0.0
    except OSError:
        return
    if mt == _env_sync_mtime:
        return
    _env_sync_mtime = mt
    parsed = {}
    try:
        with open(_ENV_FILE_PATH, 'r', encoding='utf-8') as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith('#') and '=' in s:
                    k, v = s.split('=', 1)
                    parsed[k.strip()] = _strip_env_quotes(v)
    except OSError:
        return
    if 'AUTH_MODE' in parsed:
        norm_m = _normalize_auth_mode(parsed['AUTH_MODE'])
        with _auth_mode_lock:
            _current_auth_mode = norm_m
        os.environ['AUTH_MODE'] = norm_m
    for sync_k in ('E2EE_REQUIRED', 'QUOTA_UNLIMITED_ALL', 'VIRUSTOTAL_API_KEY', 'HW_PRESET', 'DISABLE_DOCKER_REDIS'):
        if sync_k in parsed:
            os.environ[sync_k] = parsed[sync_k]


def get_auth_mode():
    _sync_env_modes_if_changed()
    with _auth_mode_lock:
        return _current_auth_mode


def is_login_only_mode():
    return get_auth_mode() == 'login'


def is_e2ee_required():
    _sync_env_modes_if_changed()
    raw = str(os.getenv('E2EE_REQUIRED', 'auto') or 'auto').strip().lower()
    if raw in ('1', 'true', 'yes', 'on'):
        return True
    if raw in ('0', 'false', 'no', 'off'):
        return False
    return not is_login_only_mode()


def set_e2ee_policy(policy, persist=True):
    global _env_sync_mtime
    val = str(policy or 'auto').strip().lower()
    if val in ('1', 'true', 'yes', 'on'):
        norm = '1'
    elif val in ('0', 'false', 'no', 'off'):
        norm = '0'
    else:
        norm = 'auto'
    os.environ['E2EE_REQUIRED'] = norm
    if persist:
        _upsert_env_file('E2EE_REQUIRED', norm)
        try:
            _env_sync_mtime = os.path.getmtime(_ENV_FILE_PATH)
        except OSError:
            pass
    return norm


def set_auth_mode(mode, persist=True):
    global _current_auth_mode, _env_sync_mtime
    norm = _normalize_auth_mode(mode)
    with _auth_mode_lock:
        _current_auth_mode = norm
    os.environ['AUTH_MODE'] = norm
    if persist:
        _upsert_env_file('AUTH_MODE', norm)
        try:
            _env_sync_mtime = os.path.getmtime(_ENV_FILE_PATH)
        except OSError:
            pass
    try:
        if norm == 'password' and 'sse_manager' in globals():
            users_map = load_db(USERS_FILE, {})
            for u_k, u_rec in (users_map or {}).items():
                if not isinstance(u_rec, dict) or not u_rec.get('password'):
                    sse_manager.notify_user(u_k, {'type': 'logout', 'reason': 'auth_mode_changed'})
        if 'sse_manager' in globals():
            sse_manager.notify_all({'type': 'config_changed', 'auth_mode': norm, 'e2ee_required': is_e2ee_required()})
    except Exception:
        pass
    return norm


MAX_CHUNKS_PER_UPLOAD = int(os.getenv('MAX_CHUNKS_PER_UPLOAD', '50000'))
MAX_UPLOAD_SESSIONS_PER_USER = _hw_env_int('MAX_UPLOAD_SESSIONS_PER_USER', (128,), HW_PROFILE['max_upload_sessions'], 4)
MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT = _hw_env_int('MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT', (256,), HW_PROFILE['max_inflight_chunks'], 96)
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

TRUSTED_PROXY = os.getenv('TRUSTED_PROXY', '0').lower() in ('1', 'true', 'yes')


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


app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=SESSION_LIFETIME_HOURS)
app.config['SESSION_COOKIE_SECURE'] = os.getenv('SESSION_COOKIE_SECURE', 'true').lower() in ('1', 'true', 'yes')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax' if LAN_MODE else 'Strict'
if LAN_MODE:
    app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_UPLOAD_BYTES', str(16 * 1024 * 1024 * 1024)))
else:
    app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_UPLOAD_BYTES', str(2048 * 1024 * 1024)))

_using_redis_fallback = False


class _VaultSessionDict(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None, permanent=True):
        def _on_update(self_obj):
            self_obj.modified = True
        super().__init__(initial, _on_update)
        self.sid = sid
        self.permanent = permanent
        self.modified = False


class _EncryptedVaultSessionInterface(SessionInterface):
    def __init__(self, store, fernet_obj, secret_key, key_prefix='session:', ttl_seconds=604800):
        self.store = store
        self.fernet = fernet_obj
        self.signer = URLSafeTimedSerializer(secret_key, salt='zipzapper-encrypted-session')
        self.key_prefix = key_prefix
        self.ttl_seconds = max(300, int(ttl_seconds))

    def _cookie_name(self, app_obj):
        return app_obj.config.get('SESSION_COOKIE_NAME', 'session')

    def open_session(self, app_obj, req):
        raw_cookie = req.cookies.get(self._cookie_name(app_obj))
        if not raw_cookie:
            return _VaultSessionDict(sid=secrets.token_urlsafe(24))
        sid = None
        try:
            sid = self.signer.loads(raw_cookie, max_age=self.ttl_seconds)
        except Exception:
            if re.match(r'^[A-Za-z0-9_\-]{16,128}$', raw_cookie):
                sid = raw_cookie
        if not sid or not re.match(r'^[A-Za-z0-9_\-]{16,128}$', str(sid)):
            return _VaultSessionDict(sid=secrets.token_urlsafe(24))
        raw_blob = self.store.get(self.key_prefix + str(sid))
        if not raw_blob:
            return _VaultSessionDict(sid=secrets.token_urlsafe(24))
        try:
            dec = self.fernet.decrypt(raw_blob if isinstance(raw_blob, bytes) else str(raw_blob).encode('utf-8'))
            data = json.loads(dec.decode('utf-8'))
            if isinstance(data, dict):
                return _VaultSessionDict(data, sid=str(sid))
        except Exception:
            pass
        return _VaultSessionDict(sid=secrets.token_urlsafe(24))

    def save_session(self, app_obj, sess, resp):
        cname = self._cookie_name(app_obj)
        domain = self.get_cookie_domain(app_obj)
        path = self.get_cookie_path(app_obj)
        secure = self.get_cookie_secure(app_obj)
        samesite = self.get_cookie_samesite(app_obj) or 'Lax'
        httponly = self.get_cookie_httponly(app_obj)
        if not sess:
            if sess.modified:
                if getattr(sess, 'sid', None):
                    self.store.delete(self.key_prefix + str(sess.sid))
                resp.delete_cookie(cname, domain=domain, path=path)
            return
        sid = getattr(sess, 'sid', None) or secrets.token_urlsafe(24)
        sess.sid = sid
        enc_blob = self.fernet.encrypt(json.dumps(dict(sess), ensure_ascii=False).encode('utf-8'))
        self.store.set(self.key_prefix + str(sid), enc_blob, ex=self.ttl_seconds)
        signed_cookie = self.signer.dumps(str(sid))
        resp.set_cookie(
            cname,
            signed_cookie,
            max_age=self.ttl_seconds if sess.permanent else None,
            httponly=httponly,
            domain=domain,
            path=path,
            secure=secure,
            samesite=samesite,
        )


SESSIONS_VAULT_FILE = os.path.join(DATA_DIR, 'sessions_vault.dat')
_redis_promote_lock = threading.Lock()
_last_redis_promote_check = 0.0


class _DynamicRedisProxy:
    def __init__(self, target):
        self._target = target

    def _set_target(self, target):
        self._target = target

    def __getattr__(self, name):
        return getattr(self._target, name)


def _init_redis_and_sessions():
    global _using_redis_fallback, REDIS_URL
    _chmod_private(DATA_DIR, 0o700)
    env_file_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')
    if os.path.isfile(env_file_p):
        _chmod_private(env_file_p, 0o600)
    legacy_plain_sess = os.path.join(DATA_DIR, 'flask_sessions')
    if os.path.isdir(legacy_plain_sess):
        shutil.rmtree(legacy_plain_sess, ignore_errors=True)

    ttl_sec = int(float(os.getenv('SESSION_LIFETIME_HOURS', '168')) * 3600)
    prefix = app.config.get('SESSION_KEY_PREFIX', 'session:')
    url = REDIS_URL or 'redis://127.0.0.1:6379/0'
    rmax = int(HW_PROFILE.get('redis_pool_max') or 128)
    try:
        cli = Redis.from_url(url, socket_connect_timeout=1.2, max_connections=rmax)
        cli.ping()
        proxy = _DynamicRedisProxy(cli)
        app.session_interface = _EncryptedVaultSessionInterface(proxy, fernet, app.secret_key, key_prefix=prefix, ttl_seconds=ttl_sec)
        return proxy
    except Exception:
        try:
            from bootstrap import ensure_redis, _redis_url_from_env
            if ensure_redis(quiet=True, install=False):
                REDIS_URL = _redis_url_from_env()
                cli = Redis.from_url(REDIS_URL, socket_connect_timeout=1.2, max_connections=rmax)
                cli.ping()
                proxy = _DynamicRedisProxy(cli)
                app.session_interface = _EncryptedVaultSessionInterface(proxy, fernet, app.secret_key, key_prefix=prefix, ttl_seconds=ttl_sec)
                return proxy
        except Exception:
            pass
    _using_redis_fallback = True
    fallback_cli = _LocalRedisFallback(vault_path=SESSIONS_VAULT_FILE, fernet_getter=lambda: fernet)
    proxy = _DynamicRedisProxy(fallback_cli)
    app.session_interface = _EncryptedVaultSessionInterface(proxy, fernet, app.secret_key, key_prefix=prefix, ttl_seconds=ttl_sec)
    print('[INFO] Защищённый автономный режим (без Docker/Redis): сессии зашифрованы Fernet + HMAC.')
    return proxy


def _try_promote_to_live_redis(force=False, allow_docker_boot=False):
    global _using_redis_fallback, REDIS_URL, _last_redis_promote_check
    if not _using_redis_fallback:
        return True
    _sync_env_modes_if_changed()
    disable_docker = os.getenv('DISABLE_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes')
    now = time.time()
    if not force and (now - _last_redis_promote_check) < 6.0:
        return False
    with _redis_promote_lock:
        if not _using_redis_fallback:
            return True
        _last_redis_promote_check = time.time()
        cand_url = os.getenv('REDIS_URL') or REDIS_URL or 'redis://127.0.0.1:6379/0'
        cli = None
        try:
            probe = Redis.from_url(cand_url, socket_connect_timeout=0.35, socket_timeout=0.5)
            probe.ping()
            cli = probe
        except Exception:
            if allow_docker_boot and not disable_docker:
                try:
                    from bootstrap import ensure_redis, _redis_url_from_env
                    if ensure_redis(quiet=True, install=False):
                        cand_url = _redis_url_from_env()
                        probe = Redis.from_url(cand_url, socket_connect_timeout=0.8, socket_timeout=0.8)
                        probe.ping()
                        cli = probe
                except Exception:
                    cli = None
        if cli is None:
            return False
        old_target = getattr(redis_cli, '_target', None)
        snap = getattr(old_target, 'export_live_snapshot', lambda: [])()
        for k, val, ttl in snap:
            try:
                if isinstance(val, bytes):
                    if ttl:
                        cli.set(k, val, ex=ttl)
                    else:
                        cli.set(k, val)
                elif isinstance(val, dict) and val:
                    cli.hset(k, mapping=val)
                    if ttl:
                        cli.expire(k, ttl)
                elif isinstance(val, set) and val:
                    cli.sadd(k, *list(val))
                    if ttl:
                        cli.expire(k, ttl)
                elif isinstance(val, tuple) and len(val) == 2 and val[1] == 'list' and val[0]:
                    cli.rpush(k, *list(val[0]))
                    if ttl:
                        cli.expire(k, ttl)
            except Exception:
                pass
        REDIS_URL = cand_url
        redis_cli._set_target(cli)
        _using_redis_fallback = False
        return True


def _redis_watchdog_loop():
    while True:
        time.sleep(8.0)
        if _using_redis_fallback:
            try:
                _try_promote_to_live_redis(force=True, allow_docker_boot=True)
            except Exception:
                pass


def get_rate_limit_key():
    try:
        u = session.get('user')
    except RuntimeError:
        u = None
    ip = get_real_ip()
    if u:
        return f"u:{ip}:{str(u).lower()}"
    return f"ip:{ip}"


redis_cli = _init_redis_and_sessions()
limiter_storage = REDIS_URL if (REDIS_URL and not _using_redis_fallback) else 'memory://'
limiter = Limiter(get_rate_limit_key, app=app, storage_uri=limiter_storage)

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
IP_BANS_FILE = os.path.join(DATA_DIR, 'ip_bans.dat')
VT_CACHE_FILE = os.path.join(DATA_DIR, 'vt_cache.dat')
VT_MAX_FILE_BYTES = 200 * 1024 * 1024

USER_REGEX = r'^[a-zA-Z0-9_\-\u0400-\u04FF!@#%]+$'
AUTH_USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9\u0400-\u04FF\-_!@#%]+$')
AUTH_PASSWORD_REGEX = re.compile(r'^[\x21-\x7E\u0400-\u04FF]+$')
USERNAME_MAX_LEN = 16
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 128
RESERVED_USERNAMES = frozenset({
    'admin', 'root', 'system', '__system__', 'support', 'global', 'shared', 'everyone',
})
HUB_ENGINE = 'zipzapper-vault'
MAX_CHAT_TEXT_LEN = 300
MAX_COMMENT_LEN = 300

ph = PasswordHasher()
_argon2_sem = threading.BoundedSemaphore(max(1, int(HW_PROFILE.get('argon2_sem') or 4)))


def make_preview_slug(kind, raw_id):
    digest = hmac.new(
        (file_secret or 'zz').encode('utf-8'),
        f'{kind}:{raw_id}'.encode('utf-8'),
        hashlib.sha256,
    ).digest()
    tok = b64lib.urlsafe_b64encode(digest[:11]).decode('ascii').rstrip('=')
    return f'{kind}-{tok}'


def argon2_hash_polite(secret):
    with _argon2_sem:
        return ph.hash(secret)


def argon2_verify_polite(hashed, secret):
    with _argon2_sem:
        return ph.verify(hashed, secret)


DUMMY_HASH = ph.hash(secrets.token_hex(16))

db_lock = threading.RLock()
_db_cache_lock = threading.RLock()
_db_cache = {}

failed_logins = {}
login_lock = threading.Lock()

global_online_status = {}
global_last_active = {}
user_spam_tracker = {}
_spam_lock = threading.Lock()
_typing_state = {}
_typing_lock = threading.Lock()
GLOBAL_RELOAD_TIME = 0

DURATION_UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}


def parse_admin_duration(raw):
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


_USERNAME_HOMOGLYPH_MAP = str.maketrans({
    'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'з': '3', 'і': 'i', 'ї': 'i',
    'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
    'у': 'y', 'х': 'x', 'й': 'и',
    '0': 'o', '1': 'i', 'l': 'i', '3': 'e', '4': 'a', '5': 's',
    '@': 'a', '!': 'i',
})
_USERNAME_SCRIPT_MAP = str.maketrans({
    'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'з': '3', 'і': 'i', 'ї': 'i',
    'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
    'у': 'y', 'х': 'x', 'й': 'и',
})
_USERNAME_SEP_RE = re.compile(r'[_\-!@#%]+')


def _username_skeletons(name):
    norm = unicodedata.normalize('NFKC', str(name or '').strip()).lower()
    punct_stripped = _USERNAME_SEP_RE.sub('', norm).translate(_USERNAME_SCRIPT_MAP)
    leet_raw = norm.translate(_USERNAME_HOMOGLYPH_MAP)
    leet_stripped = _USERNAME_SEP_RE.sub('', leet_raw)
    return punct_stripped or norm, leet_stripped or norm


def _collapse_username_repeats(s):
    return re.sub(r'(.)\1+', r'\1', s or '')


def _split_trailing_digits(s):
    m = re.match(r'^(.*?)(\d*)$', s or '')
    return (m.group(1), m.group(2)) if m else (s, '')


def _edit_or_swap_le_1(a, b):
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def usernames_look_similar(cand, existing):
    c_raw = str(cand or '').strip()
    e_raw = str(existing or '').strip()
    if not c_raw or not e_raw:
        return False
    if c_raw.lower() == e_raw.lower():
        return True
    p_a, h_a = _username_skeletons(c_raw)
    p_b, h_b = _username_skeletons(e_raw)
    if p_a == p_b or h_a == h_b:
        return True
    c_h_a, c_h_b = _collapse_username_repeats(h_a), _collapse_username_repeats(h_b)
    if len(c_h_a) >= 4 and c_h_a == c_h_b:
        return True
    ba_p, da_p = _split_trailing_digits(p_a)
    bb_p, db_p = _split_trailing_digits(p_b)
    if da_p == db_p and len(ba_p) >= 5 and len(bb_p) >= 5 and _edit_or_swap_le_1(ba_p, bb_p):
        return True
    ba_h, da_h = _split_trailing_digits(h_a)
    bb_h, db_h = _split_trailing_digits(h_b)
    if da_p == db_p and da_h == db_h and len(ba_h) >= 5 and len(bb_h) >= 5 and _edit_or_swap_le_1(ba_h, bb_h):
        return True
    return False


def is_reserved_username_or_lookalike(name):
    s = str(name or '').strip()
    if not s:
        return True
    low = s.lower()
    if low in RESERVED_USERNAMES:
        return True
    return any(usernames_look_similar(s, r) for r in RESERVED_USERNAMES)


def find_similar_existing_username(name, users_db):
    if not name or not isinstance(users_db, dict):
        return None
    for existing in users_db.keys():
        if usernames_look_similar(name, existing):
            return existing
    return None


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
    'password', 'password1', 'password12', 'password123', 'password1234', 'password1!',
    'p@ssw0rd', 'passw0rd', '12345678', '123456789', '1234567890', '87654321', '98765432',
    'qwerty12', 'qwerty123', 'qwerty123!', 'qwertyui', 'qwertyuiop', '1qaz2wsx', 'zaq12wsx', 'q1w2e3r4',
    'admin123', 'admin123!', 'administrator', 'letmein1', 'welcome1', 'monkey12', 'dragon12',
    'zipzapper', 'zipzapper1', 'пароль12', 'пароль123', 'пароль123!', 'йцукен12', 'йцукен123',
    'йцукенгш', 'привет12', 'привет123', 'абвгдеёж',
})
WEAK_PASSWORD_BASE_RE = re.compile(
    r'^(?:password|passw[0o]rd|qwerty|qwertz|azerty|admin|letmein|welcome|zipzapper|пароль|йцукен|привет|солнце|любовь)[0-9!@#$%^&*_.-]{0,6}$',
    re.IGNORECASE,
)
WEAK_SEQUENCE_RE = re.compile(
    r'(?:0123|1234|2345|3456|4567|5678|6789|9876|8765|7654|6543|5432|4321|3210'
    r'|abcd|bcde|cdef|defg|zyxw|yxwv|qwer|wert|erty|asdf|sdfg|zxcv|xcvb'
    r'|1qaz|2wsx|zaq1|xsw2|йцук|цуке|укен|фыва|ывап|ячсм|чсми|олдж|джэ)',
    re.IGNORECASE,
)


def _pw_has_lower(password):
    return bool(re.search(r'[a-z\u0451\u0430-\u044F]', password))


def _pw_has_letter(password):
    return bool(re.search(r'[a-zA-Z\u0400-\u04FF]', password))


def _pw_has_digit(password):
    return bool(re.search(r'\d', password))


def _pw_has_upper(password):
    return bool(re.search(r'[A-Z\u0401\u0410-\u042F]', password))


def _pw_has_special(password):
    return bool(re.search(r'[^a-zA-Z0-9\u0400-\u04FF]', password))


def _pw_class_count(password):
    return (
        int(_pw_has_lower(password))
        + int(_pw_has_upper(password))
        + int(_pw_has_digit(password))
        + int(_pw_has_special(password))
    )


def _password_username_overlap(password, username):
    p = (password or '').lower()
    u = (username or '').strip().lower()
    if len(u) < 3 or not p:
        return 'none'
    token = None
    if u in p:
        token = u
    else:
        u_stem = re.sub(r'\d+$', '', u)
        if len(u_stem) >= 4 and u_stem in p:
            token = u_stem
    if not token:
        return 'none'
    rem = p.replace(token, '')
    rem_core = re.sub(r'[0-9!@#$%^&*_.-]', '', rem)
    if len(p) < 12 or len(rem_core) < 5:
        return 'hard'
    return 'soft'


def _password_is_common_or_base(password):
    low = (password or '').lower()
    return low in WEAK_PASSWORD_EXACT or bool(WEAK_PASSWORD_BASE_RE.match(low))


def _password_hard_predictable(password):
    p = password or ''
    if not p:
        return False
    uniq = len(set(p))
    if uniq < 4 or (len(p) < 10 and uniq <= 4):
        return True
    if re.search(r'(.)\1{3,}', p) and uniq < 6:
        return True
    if len(p) < 12 and uniq / len(p) < 0.45:
        return True
    if len(p) < 12 and WEAK_SEQUENCE_RE.search(p):
        return True
    return False


def _password_looks_repetitive(password):
    p = password or ''
    if re.search(r'(.)\1{3,}', p):
        return True
    if re.search(r'(.{2,4})\1{2,}', p, re.IGNORECASE):
        return True
    if WEAK_SEQUENCE_RE.search(p):
        return True
    if re.search(r'(?:123|321|111|000|999)$', p):
        return True
    if len(p) < 12 and len(set(p)) / len(p) < 0.5:
        return True
    if len(p) < 16 and len(set(p)) / len(p) < 0.45:
        return True
    return False


def password_meets_minimum(password, username=None):
    level, _score = password_strength_level(password, username=username)
    return level != 'weak'


def password_strength_level(password, username=None):
    p = password or ''
    if len(p) < PASSWORD_MIN_LEN or len(p) > PASSWORD_MAX_LEN:
        return 'weak', 0
    if not AUTH_PASSWORD_REGEX.fullmatch(p):
        return 'weak', 0
    if _password_is_common_or_base(p):
        return 'weak', 0
    uname_ov = _password_username_overlap(p, username)
    if uname_ov == 'hard':
        return 'weak', 0
    if _password_hard_predictable(p):
        return 'weak', 1

    cls_cnt = _pw_class_count(p)
    has_letter = _pw_has_letter(p)
    has_digit = _pw_has_digit(p)
    has_special = _pw_has_special(p)
    plen = len(p)
    repetitive = _password_looks_repetitive(p)

    if cls_cnt < 3 or not has_letter or not (has_digit or has_special):
        return 'weak', 1

    uniq = len(set(p))
    if uname_ov == 'none' and not repetitive:
        if cls_cnt == 4 and plen >= 10 and uniq >= 6:
            return 'strong', 3
        if cls_cnt >= 3 and plen >= 14 and uniq / plen >= 0.5:
            return 'strong', 3

    return 'medium', 2


def validate_sse_stream_access():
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
        f'Пароль: {PASSWORD_MIN_LEN}–{PASSWORD_MAX_LEN} символов без пробелов — '
        'минимум 3 из 4 типов: a–z, A–Z, 0–9, спецсимвол (!@#)'
    )


def auth_password_strength_msg(min_level=None, reason=None):
    if reason == 'username':
        return 'Пароль не должен повторять или включать ваш логин'
    if reason == 'common':
        return 'Этот пароль слишком часто используют — выберите более сложный'
    if reason == 'seq':
        return 'Избегайте простых последовательностей и повторяющихся символов'
    return (
        f'Минимум {PASSWORD_MIN_LEN} символов и 3 из 4 типов: '
        'строчные, заглавные (a–z / A–Z), цифры и спецсимволы (!@#)'
    )


def password_strength_details(password, username=None):
    p = password or ''
    if not p:
        return 'weak', 0, 'empty'
    if len(p) < PASSWORD_MIN_LEN:
        return 'weak', 0, 'short'
    if len(p) > PASSWORD_MAX_LEN:
        return 'weak', 0, 'long'
    if not AUTH_PASSWORD_REGEX.fullmatch(p):
        return 'weak', 0, 'chars'
    if _password_is_common_or_base(p):
        return 'weak', 0, 'common'
    if _password_username_overlap(p, username) == 'hard':
        return 'weak', 0, 'username'
    if _password_hard_predictable(p):
        return 'weak', 1, 'seq'
    cls_cnt = _pw_class_count(p)
    if cls_cnt < 3 or not _pw_has_letter(p) or not (_pw_has_digit(p) or _pw_has_special(p)):
        return 'weak', 1, 'need_mix'
    lvl, score = password_strength_level(p, username=username)
    return lvl, score, None


def validate_password_strength(password, min_level=None, username=None):
    min_level = min_level or PASSWORD_MIN_STRENGTH
    if not validate_auth_password(password):
        return False, auth_password_format_msg(), 'weak'
    level, _score, reason = password_strength_details(password, username=username)
    order = {'weak': 0, 'medium': 1, 'strong': 2}
    if order.get(level, 0) < order.get(min_level, 1):
        return False, auth_password_strength_msg(min_level, reason=reason), level
    return True, '', level


def auth_password_policy():
    mode = get_auth_mode()
    return {
        'auth_mode': mode,
        'no_registration': mode == 'login',
        'username_max': USERNAME_MAX_LEN,
        'min_len': PASSWORD_MIN_LEN,
        'max_len': PASSWORD_MAX_LEN,
        'password_min': PASSWORD_MIN_LEN,
        'password_max': PASSWORD_MAX_LEN,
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
        'fingerprint': get_cert_fingerprint() or '',
    }


def _ssrf_blocked_ip(ip_obj):
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def assert_ssrf_safe_url(url):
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
    s = str(raw or '')
    s = re.sub(r'\[FWD:[^\]]*\]', '', s)
    s = s.replace('[/FWD]', '')
    s = re.sub(r'\n?\[CLOUD_ATTACHMENT:[^\]]+\]', '', s)
    s = re.sub(r'\n?\[CLOUD_NOTE:[^\]]+\]', '', s)
    s = re.sub(r'\n?\[STICKER:[^\]]+\]', '', s)
    s = re.sub(r'\n?\[ATTACHMENT:[^\]]+\]', '', s)
    return s.strip()


def chat_plaintext_len(data, target):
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
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    author = decrypt_meta_field(row.get('user'))
    is_author = (
        author == viewer_username
        or (author and viewer_username and str(author).lower() == str(viewer_username).lower())
    )
    can_delete = is_author or user_is_admin(viewer_username, users_db)
    can_edit = is_author
    is_client_enc = bool(row.get('enc'))
    raw_text = row.get('text', '')
    out_text = raw_text if is_client_enc else decrypt_meta_field(raw_text)
    return {
        'user': author,
        'date': decrypt_meta_field(row.get('date')),
        'text': out_text,
        'enc': is_client_enc,
        'can_delete': can_delete,
        'can_edit': can_edit,
        'is_admin': user_is_admin(author, users_db),
    }


def append_dm_call_event(actor, peer, event_kind, duration_sec=None):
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
    global GLOBAL_RELOAD_TIME, _vault_key_cache
    GLOBAL_RELOAD_TIME = time.time()
    with _db_cache_lock:
        _db_cache.clear()
    with _vault_key_cache_lock:
        _vault_key_cache = None
    with _file_key_cache_lock:
        _file_key_cache.clear()
    with _typing_lock:
        _typing_state.clear()
    try:
        redis_cli.flushdb()
        print('[WIPE] Redis database flushed.')
    except Exception as e:
        print(f'[WIPE] Redis flush warning: {e}')
    with db_lock:
        data_files = [
            USERS_FILE, NOTES_FILE, NOTEBOOKS_FILE, META_FILE, INVITES_FILE, GHOST_BIN_FILE,
            CHAT_FILE, KEYS_FILE, TYPING_FILE, IP_BANS_FILE, VT_CACHE_FILE, SESSIONS_VAULT_FILE, VAULT_KEY_FILE,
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
        for d in [UPLOAD_DIR, NOTES_IMG_DIR, VIDEO_PREVIEWS_DIR, UPLOAD_STATE_DIR, STICKERS_DIR, os.path.join(DATA_DIR, 'flask_sessions')]:
            if os.path.exists(d):
                shutil.rmtree(d, onerror=handle_remove_error)
            os.makedirs(d, exist_ok=True)
        for f, default in [
            (INVITES_FILE, []),
            (CHAT_FILE, {'global': []}),
            (KEYS_FILE, {}),
            (USERS_FILE, {}),
            (NOTES_FILE, []),
            (NOTEBOOKS_FILE, []),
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
        self.clients = {}
        self.lock = threading.Lock()

    def add(self, user):
        q = queue.Queue(maxsize=64)
        with self.lock:
            if user not in self.clients:
                self.clients[user] = []
            self.clients[user].append(q)
        return q

    def remove(self, user, q):
        with self.lock:
            if user in self.clients and q in self.clients[user]:
                self.clients[user].remove(q)
                if not self.clients[user]:
                    del self.clients[user]

    def prune_user(self, user, keep):
        dropped = []
        with self.lock:
            qs = self.clients.get(user)
            if not qs:
                return
            while len(qs) > max(0, int(keep)):
                dropped.append(qs.pop(0))
            if not qs:
                del self.clients[user]
        for old_q in dropped:
            try:
                old_q.put_nowait(None)
            except queue.Full:
                try:
                    old_q.get_nowait()
                    old_q.put_nowait(None)
                except Exception:
                    pass

    def notify_all(self, msg='{"type":"refresh"}'):
        if isinstance(msg, dict):
            msg = json.dumps(msg)
        with self.lock:
            for qs in self.clients.values():
                for q in qs:
                    try:
                        q.put_nowait(msg)
                    except queue.Full:
                        pass

    def notify_user(self, user, msg):
        if isinstance(msg, dict):
            msg = json.dumps(msg)
        with self.lock:
            for q in self.clients.get(user, []):
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass

    def get_status(self):
        with self.lock:
            return sum(len(qs) for qs in self.clients.values())

    def has_user(self, user):
        with self.lock:
            return bool(self.clients.get(user))

sse_manager = SSEManager()

def get_client_fingerprint():
    ua = str(request.user_agent)
    ua_stable = re.sub(r'[\d.]+', '', ua)
    if 'ZipZapper-Android' in ua:
        return hashlib.sha256((ua_stable + app.secret_key).encode('utf-8')).hexdigest()
    lang = (request.headers.get('Accept-Language', '') or '').split(',')[0].split(';')[0].strip()
    return hashlib.sha256((ua_stable + lang + app.secret_key).encode('utf-8')).hexdigest()


def _is_sid_revoked(sid):
    if not sid:
        return False
    try:
        return bool(redis_cli.exists(f'zz:revoked_sid:{sid}'))
    except Exception:
        return False


def _mark_sid_revoked(sid):
    if not sid:
        return
    try:
        redis_cli.set(f'zz:revoked_sid:{sid}', '1', ex=SESSION_LIFETIME_SEC)
    except Exception:
        pass


def validate_session_account():
    if 'user' not in session or 'fp' not in session:
        return jsonify({"status": "error", "msg": "Unauthorized"}), 401
    if session['fp'] != get_client_fingerprint():
        session.clear()
        return jsonify({"status": "error", "msg": "Session hijacked or expired"}), 401
    sid = session.get('sid')
    if sid and _is_sid_revoked(sid):
        session.clear()
        return jsonify({"status": "error", "msg": "Session revoked"}), 401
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
    if not is_login_only_mode() and (not users[username].get('password') or session.get('login_mode') == 'login'):
        session.clear()
        return jsonify({"status": "error", "msg": "Включён защищённый режим — войдите с паролем", "reason": "auth_mode_changed"}), 401
    return None


def _flask_session_cookie_name():
    return app.config.get('SESSION_COOKIE_NAME', 'session')


def _flask_session_redis_prefix():
    return app.config.get('SESSION_KEY_PREFIX', 'session:')


def _current_flask_session_cookie_id():
    sid = getattr(session, 'sid', None)
    if sid:
        return str(sid)
    raw_c = request.cookies.get(_flask_session_cookie_name())
    if not raw_c:
        return None
    if hasattr(app.session_interface, 'signer'):
        try:
            return str(app.session_interface.signer.loads(raw_c))
        except Exception:
            pass
    return raw_c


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
    if not username or not sid or _is_sid_revoked(sid):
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


def inspect_user_2fa_state(username):
    key = _user_sessions_redis_key(username)
    now = time.time()
    max_age = min(SESSION_LIFETIME_SEC, TWOFA_OFFLINE_GRACE_SEC)
    count = 0
    latest_seen = 0.0
    try:
        raw = redis_cli.hgetall(key)
        for sid_b, val_b in (raw or {}).items():
            try:
                rec = json.loads(val_b.decode() if isinstance(val_b, bytes) else val_b)
            except Exception:
                continue
            last = float(rec.get('last_seen') or rec.get('created_at') or 0)
            if now - last <= max_age:
                count += 1
                if last > latest_seen:
                    latest_seen = last
    except Exception:
        return 0, 0.0, False
    live = sse_manager.has_user(username)
    if count == 0 and live:
        count = 1
        latest_seen = max(latest_seen, now)
    return count, latest_seen, live


def count_user_sessions_for_2fa(username):
    cnt, _, _ = inspect_user_2fa_state(username)
    return cnt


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
    _mark_sid_revoked(sid)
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
            _mark_sid_revoked(sid)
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
    if len(prefix) < 8:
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


def _user_security_events_key(username):
    return f'sec_events:{username}'


def _user_security_read_key(username):
    return f'sec_read:{username}'


def _get_security_read_ts(username):
    try:
        raw = redis_cli.get(_user_security_read_key(username))
        if raw:
            val = raw.decode() if isinstance(raw, bytes) else raw
            return float(val)
    except Exception:
        pass
    try:
        users = load_db(USERS_FILE, {})
        return float((users.get(username) or {}).get('security_read_ts') or 0)
    except Exception:
        return 0.0


def list_security_events(username, limit=20):
    if not username:
        return []
    try:
        raw = redis_cli.get(_user_security_events_key(username))
        if not raw:
            return []
        arr = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
        if not isinstance(arr, list):
            return []
        arr.sort(key=lambda x: float(x.get('ts') or 0), reverse=True)
        return arr[:max(1, int(limit))]
    except Exception:
        return []


def get_security_unread_status(username):
    if not username or get_auth_mode() == 'login':
        return {'unread': 0, 'pending_count': 0, 'alerts_unread': 0, 'read_ts': 0.0}
    read_ts = _get_security_read_ts(username)
    pending = list_pending_logins_for_user(username)
    events = list_security_events(username)
    unread_cids = set()
    alerts_unread = 0
    for ev in events:
        if float(ev.get('ts') or 0) > read_ts:
            alerts_unread += 1
            cid = ev.get('challenge_id') or ''
            if cid:
                unread_cids.add(cid)
    extra_pending = 0
    for p in pending:
        cid = p.get('challenge_id') or ''
        cts = float(p.get('created_at') or 0)
        if cid not in unread_cids and (cts == 0 or cts > read_ts):
            extra_pending += 1
    total_unread = alerts_unread + extra_pending
    return {
        'unread': total_unread,
        'pending_count': len(pending),
        'alerts_unread': alerts_unread,
        'read_ts': read_ts,
    }


def _push_security_unread(username):
    if not username:
        return
    try:
        st = get_security_unread_status(username)
        sse_manager.notify_user(username, {
            'type': 'security_unread',
            'unread': st['unread'],
            'pending': st['pending_count'],
            'alerts_unread': st['alerts_unread'],
        })
    except Exception as e:
        app.logger.error(f'Push security unread for {username}: {e}')


def record_security_event(username, kind, ip='', label='', challenge_id=''):
    if not username:
        return
    ev = {
        'id': secrets.token_hex(6),
        'type': str(kind or 'alert'),
        'ip': str(ip or '')[:64],
        'label': str(label or '')[:120],
        'ts': time.time(),
        'challenge_id': str(challenge_id or ''),
    }
    try:
        arr = list_security_events(username, limit=24)
        arr.insert(0, ev)
        redis_cli.set(_user_security_events_key(username), json.dumps(arr[:25], ensure_ascii=False), ex=30 * 86400)
    except Exception as e:
        app.logger.error(f'Record security event for {username}: {e}')
    _push_security_unread(username)


def mark_security_alerts_read(username, up_to_ts=None):
    if not username:
        return {'unread': 0, 'pending_count': 0, 'alerts_unread': 0, 'read_ts': 0.0}
    now_ts = max(_get_security_read_ts(username), float(up_to_ts or time.time()))
    try:
        redis_cli.set(_user_security_read_key(username), str(now_ts), ex=30 * 86400)
    except Exception:
        pass
    try:
        with db_lock:
            users = load_db(USERS_FILE, {})
            if username in users:
                users[username]['security_read_ts'] = now_ts
                save_db(USERS_FILE, users)
    except Exception:
        pass
    _push_security_unread(username)
    return get_security_unread_status(username)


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
    record_security_event(username, 'login_challenge', ip=ip, label=payload['label'], challenge_id=challenge_id)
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
                'created_at': float(rec.get('created_at', 0)),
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
    _push_security_unread(username)
    return True


def deny_login_challenge(challenge_id, username):
    rec = get_login_challenge(challenge_id)
    if not rec or rec.get('username') != username:
        return False
    deny_ip = rec.get('ip') or ''
    if deny_ip:
        set_login_denied(username, deny_ip)
    _drop_login_challenge(challenge_id, username)
    record_security_event(username, 'login_denied', ip=deny_ip, label=rec.get('label') or '', challenge_id=challenge_id)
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
            attempts = int(rec.get('attempts', 0)) + 1
            if attempts >= 5:
                _drop_login_challenge(challenge_id, username)
                return False, 'invalid'
            rec['attempts'] = attempts
            ttl = max(10, int(float(rec.get('expires_at', 0)) - time.time()))
            _save_login_challenge(challenge_id, rec, ttl)
            return False, 'bad_code'
    else:
        return False, 'invalid'
    _drop_login_challenge(challenge_id, username)
    _push_security_unread(username)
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
    session['login_mode'] = get_auth_mode()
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
        if is_e2ee_required():
            return False
        return bool(meta_entry.get('legacy', True))
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(username, users_db) or username
    return owner_canon == user_canon


def user_can_edit_upload_desc(meta_entry, username, users_db=None):
    if not meta_entry or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if user_is_admin(username, users_db):
        return True
    return user_owns_upload(meta_entry, username, users_db)


CHAT_FILE_TTL_SEC = max(60, int(float(os.getenv('CHAT_FILE_TTL_DAYS', '30')) * 86400))


def is_upload_expired(meta_entry, now=None):
    if not isinstance(meta_entry, dict) or not meta_entry.get('chat_ephemeral'):
        return False
    exp = float(meta_entry.get('expires_at') or 0)
    if exp <= 0:
        return False
    return (now if now is not None else time.time()) >= exp


def user_can_access_upload(meta_entry, username, users_db=None):
    if not meta_entry or not username:
        return False
    if is_upload_expired(meta_entry):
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
        return not is_e2ee_required()
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(username, users_db) or username
    return owner_canon == user_canon


def user_owns_notebook(nb, username, users_db=None):
    if not nb or not username:
        return False
    owner = nb.get('owner')
    if owner in (None, 'shared'):
        return not is_e2ee_required()
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    owner_canon = resolve_username_case(owner, users_db) or owner
    user_canon = resolve_username_case(username, users_db) or username
    return owner_canon == user_canon


def _notebook_whitelist_allows(nb, username, users_db=None):
    if not nb or not username:
        return False
    if user_owns_notebook(nb, username, users_db):
        return True
    allowed = nb.get('allowed_users') or []
    if not isinstance(allowed, list):
        return False
    u_low = str(username).strip().lower()
    return any(str(x or '').strip().lower() == u_low for x in allowed)


def notebook_chain_is_private(notebook_id, notebooks_db=None):
    if not notebook_id:
        return False
    if notebooks_db is None:
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
    by_id = {nb.get('id'): nb for nb in (notebooks_db or []) if isinstance(nb, dict) and nb.get('id')}
    seen = set()
    cur = notebook_id
    while cur and cur not in seen:
        seen.add(cur)
        nb = by_id.get(cur)
        if not nb:
            break
        if nb.get('is_private'):
            return True
        cur = nb.get('parent_id') or None
    return False


def user_can_access_notebook(nb, username, users_db=None, notebooks_db=None):
    if not nb or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if notebooks_db is None:
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
    by_id = {x.get('id'): x for x in (notebooks_db or []) if isinstance(x, dict) and x.get('id')}
    seen = set()
    cur = nb
    any_private = False
    while cur and cur.get('id') not in seen:
        seen.add(cur.get('id'))
        if cur.get('is_private'):
            any_private = True
            if not _notebook_whitelist_allows(cur, username, users_db):
                return False
        pid = cur.get('parent_id') or None
        cur = by_id.get(pid) if pid else None
    if any_private:
        return True
    owner = note_owner_username(nb)
    if owner_is_banned(owner, users_db) and not user_is_admin(username, users_db):
        return False
    if user_is_admin(username, users_db) or SHARED_VAULT:
        return True
    return user_owns_notebook(nb, username, users_db)


def user_can_access_note(note, username, users_db=None, notebooks_db=None):
    if not note or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    nb_id = note.get('notebook_id') or None
    if nb_id:
        if notebooks_db is None:
            notebooks_db = load_db(NOTEBOOKS_FILE, [])
        nb = next((x for x in (notebooks_db or []) if x.get('id') == nb_id), None)
        if nb and notebook_chain_is_private(nb_id, notebooks_db):
            return user_can_access_notebook(nb, username, users_db, notebooks_db)
    owner = note_owner_username(note)
    if owner_is_banned(owner, users_db) and not user_is_admin(username, users_db):
        return False
    if user_is_admin(username, users_db):
        return True
    if SHARED_VAULT:
        return True
    return user_owns_note(note, username)


def user_can_modify_note(note, username, users_db=None, notebooks_db=None):
    if not note or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    nb_id = note.get('notebook_id') or None
    if nb_id:
        if notebooks_db is None:
            notebooks_db = load_db(NOTEBOOKS_FILE, [])
        if notebook_chain_is_private(nb_id, notebooks_db):
            if not user_can_access_note(note, username, users_db, notebooks_db):
                return False
            return user_owns_note(note, username, users_db)
    if user_is_admin(username, users_db):
        return True
    return user_owns_note(note, username, users_db)


def user_can_modify_notebook(nb, username, users_db=None, notebooks_db=None):
    if not nb or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if notebooks_db is None:
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
    if nb.get('is_private') or notebook_chain_is_private(nb.get('id'), notebooks_db):
        return user_owns_notebook(nb, username, users_db)
    if user_is_admin(username, users_db):
        return True
    return user_owns_notebook(nb, username, users_db)


def user_can_put_note_in_notebook(nb, username, users_db=None, notebooks_db=None):
    if not nb or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if notebooks_db is None:
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
    if nb.get('is_private') or notebook_chain_is_private(nb.get('id'), notebooks_db):
        return user_can_access_notebook(nb, username, users_db, notebooks_db)
    if user_is_admin(username, users_db):
        return True
    return user_owns_notebook(nb, username, users_db)


def user_can_set_note_notebook(note, username, users_db=None, notebooks_db=None):
    if not note or not username:
        return False
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    nb_id = note.get('notebook_id') or None
    if nb_id:
        if notebooks_db is None:
            notebooks_db = load_db(NOTEBOOKS_FILE, [])
        if notebook_chain_is_private(nb_id, notebooks_db):
            return user_owns_note(note, username, users_db)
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
    chats_map = chats or {}
    for other, rec in users_db.items():
        if other == me or not rec.get('banned'):
            continue
        cid = dm_chat_id(me, other)
        if visible_chat_messages(chats_map.get(cid) or [], me):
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
    if not username:
        return

    revoke_all_user_sessions(username)
    remove_user_presence(username)
    with _global_call_lock:
        _global_call_participants.pop(username, None)
    try:
        redis_cli.delete(
            f'pubkey:{username}',
            f'pubkey_verified:{username}',
            _user_sessions_redis_key(username),
            _trusted_devices_key(username),
            _user_pending_logins_key(username),
            f'call:queue:{username}',
            f'global_call:queue:{username}',
        )
    except Exception:
        pass
    with _typing_lock:
        for cid in list(_typing_state.keys()):
            if isinstance(_typing_state.get(cid), dict):
                _typing_state[cid].pop(username, None)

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
        users_db = load_db(USERS_FILE, {})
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
            if is_safe_path(UPLOAD_DIR, p):
                paths_to_wipe.add(p)
                safe_delete_file_and_preview(p)

        notes_db = load_db(NOTES_FILE, [])
        kept_notes = []
        for note in notes_db:
            if note.get('owner') == username:
                for f in note.get('files', []):
                    p = os.path.abspath(os.path.join(NOTES_IMG_DIR, f))
                    if is_safe_path(NOTES_IMG_DIR, p):
                        paths_to_wipe.add(p)
                        safe_delete_file_and_preview(p)
                continue
            kept_notes.append(note)
        save_db(NOTES_FILE, kept_notes)

        notebooks = load_db(NOTEBOOKS_FILE, [])
        notebooks = [nb for nb in notebooks if nb.get('owner') != username]
        save_db(NOTEBOOKS_FILE, notebooks)

        chats = load_db(CHAT_FILE, {'global': []})
        dm_ids_for_user = {dm_chat_id(username, other) for other in list(users_db.keys()) + [username]}
        for chat_id in list(chats.keys()):
            chats[chat_id] = [m for m in chats.get(chat_id, []) if m.get('user') != username]
            if chat_id != 'global':
                if (chat_id in dm_ids_for_user or chat_id.startswith(username + '_') or chat_id.endswith('_' + username)) and not chats[chat_id]:
                    chats.pop(chat_id, None)
        save_db(CHAT_FILE, chats)

        keys = load_db(KEYS_FILE, {})
        if username in keys:
            keys.pop(username, None)
            save_db(KEYS_FILE, keys)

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
    if not isinstance(meta, dict) or not meta:
        return False
    wk = meta.get('wrapped_key')
    if not isinstance(wk, dict):
        return False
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


def build_client_file_row(file_id, fm_raw=None, username=None, users_db=None):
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
    can_mod = user_can_modify_upload(fm_raw, username, users_db) if username else False
    disp_sz = int(e2ee_meta_row['plain_size']) if (is_e2ee and isinstance(e2ee_meta_row, dict) and e2ee_meta_row.get('plain_size') is not None) else sz
    return {
        'id': file_id,
        'name': display_name,
        'size': _format_file_size_str(disp_sz),
        'mtime': time.strftime('%d.%m.%Y %H:%M', time.localtime(mtime_raw)),
        'mtime_raw': mtime_raw,
        'token': encrypt_path('uploads', file_id, username),
        'comments_count': len(comments),
        'e2ee': is_e2ee,
        'e2ee_broken': e2ee_broken,
        'e2ee_meta': e2ee_meta_row if is_e2ee else None,
        'legacy': fm_raw.get('legacy', not is_e2ee),
        'owner': fm_raw.get('owner') or 'shared',
        'can_modify': can_mod,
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
    if meta and 'plain_size' in meta and meta.get('plain_size') is not None:
        return max(0, int(meta.get('plain_size') or 0))
    enc_size = os.path.getsize(path)
    cs = int((meta or {}).get('chunk_size') or CHUNK_SIZE_BYTES)
    n = _e2e_total_chunks(meta or {}, enc_size)
    return max(0, (n - 1) * cs + cs)


def _trim_e2e_slot_bytes(enc):
    if not enc:
        return enc
    stripped = enc.rstrip(b'\x00')
    return stripped if len(stripped) >= 28 else enc[:28]


def _decrypt_e2e_chunk(fh, slot, file_key, idx, plain_size=None, chunk_size=None):
    fh.seek(idx * slot)
    expected_exact = None
    if plain_size is not None and plain_size >= 0 and chunk_size and chunk_size > 0:
        expected_pt = min(chunk_size, max(0, plain_size - idx * chunk_size))
        if expected_pt > 0:
            expected_exact = expected_pt + E2EE_SLOT_OVERHEAD
    read_len = min(slot, expected_exact) if (expected_exact and 28 <= expected_exact <= slot) else slot
    enc = fh.read(read_len)
    if not enc or not enc.strip(b'\x00'):
        raise ValueError(f'missing chunk {idx}')
    aad = str(idx).encode()
    aes = AESGCM(file_key)
    candidates = []
    if expected_exact and 28 <= expected_exact <= len(enc):
        candidates.append(enc[:expected_exact])
    if len(enc) >= 28 and enc not in candidates:
        candidates.append(enc)
    trimmed = _trim_e2e_slot_bytes(enc)
    if len(trimmed) >= 28 and trimmed not in candidates:
        candidates.append(trimmed)
    last_err = None
    for cand in candidates:
        try:
            return aes.decrypt(cand[:12], cand[12:], aad)
        except Exception as exc:
            last_err = exc
    if last_err:
        raise last_err
    raise ValueError(f'missing chunk {idx}')


def parse_http_byte_range(range_hdr, total_size, max_chunk_bytes=None):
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
    meta = e2ee_meta or {}
    plain_size = _e2e_plain_size(meta, path)
    if plain_size <= 0:
        return b'', 0
    start = max(0, int(start))
    end = min(int(end), plain_size - 1)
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
            pt = _decrypt_e2e_chunk(fh, slot, file_key, idx, plain_size=plain_size, chunk_size=cs)
            base = idx * cs
            seg0 = max(0, start - base)
            seg1 = min(len(pt), end - base + 1)
            buf.extend(pt[seg0:seg1])
    return bytes(buf), plain_size


def stream_decrypted_e2e_file(path, e2ee_meta):
    meta = e2ee_meta or {}
    plain_size = _e2e_plain_size(meta, path)
    if plain_size <= 0:
        return
    cs = int(meta.get('chunk_size') or CHUNK_SIZE_BYTES)
    slot = _e2e_slot_size(meta)
    total_chunks = _e2e_total_chunks(meta, os.path.getsize(path))
    file_key = _e2e_unwrap_file_key(meta)
    remaining = plain_size
    with open(path, 'rb') as fh:
        for idx in range(total_chunks):
            if remaining <= 0:
                break
            pt = _decrypt_e2e_chunk(fh, slot, file_key, idx, plain_size=plain_size, chunk_size=cs)
            if len(pt) > remaining:
                pt = pt[:remaining]
            remaining -= len(pt)
            yield pt


def decrypt_e2e_file_plain(path, e2ee_meta):
    plain_size = _e2e_plain_size(e2ee_meta or {}, path)
    if plain_size == 0:
        return b''
    if plain_size < 0:
        raise ValueError('unknown plain size')
    return decrypt_e2e_plain_range(path, e2ee_meta, 0, plain_size - 1)[0]


def auth_success_response():
    payload = {'status': 'ok'}
    if SHARED_VAULT:
        payload['shared_vault'] = True
    return jsonify(payload)


def require_upload_access(file_id):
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
            return False
        return os.path.commonpath([base, target]) == base
    except Exception:
        return False


def is_private_ip(ip):
    return is_trusted_client_ip(ip)


def lan_rate_exempt():
    return LAN_MODE and is_private_ip(get_real_ip())


def optional_limit(limit_string):
    return limiter.limit(limit_string, exempt_when=lan_rate_exempt)


def always_limit(limit_string):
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
        if len(_upload_part_locks) > 1024:
            stale = [k for k, lk in _upload_part_locks.items() if not lk.locked()][:512]
            for k in stale:
                _upload_part_locks.pop(k, None)
        lock = _upload_part_locks.get(upload_id)
        if lock is None:
            lock = threading.Lock()
            _upload_part_locks[upload_id] = lock
        return lock


DISK_RESERVE_BYTES = int(os.getenv('DISK_RESERVE_MB', '512')) * 1024 * 1024
DEFAULT_USER_QUOTA_GB = float(os.getenv('DEFAULT_USER_QUOTA_GB', '15'))
MAX_COMMENTS_PER_FILE = int(os.getenv('MAX_COMMENTS_PER_FILE', '1000'))


def _load_or_create_part_mask_key():
    key_path = os.path.join(DATA_DIR, 'part_mask.key')
    try:
        if os.path.isfile(key_path):
            with open(key_path, 'rb') as fh:
                raw = fh.read()
            if len(raw) == 64:
                return raw
    except OSError:
        pass
    raw = secrets.token_bytes(64)
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(key_path, 'wb') as fh:
            fh.write(raw)
        if os.name != 'nt':
            os.chmod(key_path, 0o600)
    except OSError:
        pass
    return raw


_PART_MASK_KEY = _load_or_create_part_mask_key()


def _xor_mask_bytes(data_bytes, file_offset=0):
    if not data_bytes:
        return b''
    key64 = _PART_MASK_KEY
    rem_off = int(file_offset) & 63
    aligned = (key64[rem_off:] + key64[:rem_off]) if rem_off else key64
    mv = memoryview(data_bytes)
    total = len(mv)
    step = 1048576
    full_step_mask = aligned * (step // 64)
    full_step_int = int.from_bytes(full_step_mask, 'little')
    out_parts = []
    pos = 0
    while pos < total:
        sub = bytes(mv[pos:pos + step])
        slen = len(sub)
        if slen == step:
            xored = int.from_bytes(sub, 'little') ^ full_step_int
        else:
            tail_mask = (aligned * ((slen // 64) + 1))[:slen]
            xored = int.from_bytes(sub, 'little') ^ int.from_bytes(tail_mask, 'little')
        out_parts.append(xored.to_bytes(slen, 'little'))
        pos += slen
    return b''.join(out_parts)


class _MaskedPartRawStream(io.RawIOBase):
    def __init__(self, path, size_limit=None):
        self._fh = open(path, 'rb')
        disk_sz = os.path.getsize(path)
        self._size = disk_sz if (size_limit is None or size_limit <= 0) else min(disk_sz, int(size_limit))

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._fh.tell()

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_END:
            target = max(0, self._size + int(offset))
            return self._fh.seek(target, os.SEEK_SET)
        if whence == os.SEEK_CUR:
            target = max(0, min(self._size, self._fh.tell() + int(offset)))
            return self._fh.seek(target, os.SEEK_SET)
        return self._fh.seek(max(0, int(offset)), os.SEEK_SET)

    def readinto(self, b):
        pos = self._fh.tell()
        rem = max(0, self._size - pos)
        if rem <= 0:
            return 0
        raw = self._fh.read(min(len(b), rem))
        if not raw:
            return 0
        dec = _xor_mask_bytes(raw, pos)
        n = len(dec)
        b[:n] = dec
        return n

    def close(self):
        try:
            self._fh.close()
        finally:
            super().close()


def open_masked_part_reader(path, size_limit=None):
    return io.BufferedReader(_MaskedPartRawStream(path, size_limit=size_limit), buffer_size=262144)


def unmask_part_file_inplace(path):
    if not os.path.isfile(path):
        return
    with open(path, 'r+b') as fh:
        acquire_file_lock(fh)
        try:
            pos = 0
            while True:
                fh.seek(pos)
                buf = fh.read(1048576)
                if not buf:
                    break
                dec = _xor_mask_bytes(buf, pos)
                fh.seek(pos)
                fh.write(dec)
                pos += len(buf)
        finally:
            release_file_lock(fh)


def write_upload_chunk_bytes_at(temp_path, chunk_offset, chunk_bytes, masked=False):
    if len(chunk_bytes) > MAX_CHUNK_BODY_BYTES:
        raise ValueError('chunk too large')
    payload = _xor_mask_bytes(chunk_bytes, chunk_offset) if masked else chunk_bytes
    if not os.path.exists(temp_path):
        with open(temp_path, 'wb'):
            pass
    with open(temp_path, 'r+b') as out_file:
        acquire_file_lock(out_file)
        try:
            out_file.seek(chunk_offset)
            out_file.write(payload)
        finally:
            release_file_lock(out_file)


def write_upload_chunk_at(temp_path, chunk_offset, file_storage, masked=False):
    raw = file_storage.read(MAX_CHUNK_BODY_BYTES + 1)
    if len(raw) > MAX_CHUNK_BODY_BYTES:
        raise ValueError('chunk too large')
    write_upload_chunk_bytes_at(temp_path, chunk_offset, raw, masked=masked)
    return raw


def _format_bytes_human(num_bytes):
    n = max(0, int(num_bytes or 0))
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} ГБ"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.1f} МБ"
    if n >= 1024:
        return f"{n / 1024:.0f} КБ"
    return f"{n} Б"


def is_global_quota_unlimited():
    return os.getenv('QUOTA_UNLIMITED_ALL', '0').strip().lower() in ('1', 'true', 'yes', 'on')


def set_global_quota_unlimited(flag, persist=True):
    val = '1' if flag else '0'
    os.environ['QUOTA_UNLIMITED_ALL'] = val
    if persist:
        _upsert_env_file('QUOTA_UNLIMITED_ALL', val)
    return bool(flag)


def get_usable_disk_free_bytes(target_dir=None):
    try:
        free_raw = shutil.disk_usage(target_dir or UPLOAD_DIR).free
    except OSError:
        free_raw = 0
    return max(0, int(free_raw) - DISK_RESERVE_BYTES)


def get_effective_max_archive_uncompressed_bytes():
    cfg_cap = int(os.getenv('MAX_ARCHIVE_UNCOMPRESSED_BYTES', str(32 * 1024 * 1024 * 1024)))
    usable = get_usable_disk_free_bytes()
    if usable <= 0:
        return min(cfg_cap, 256 * 1024 * 1024)
    return min(cfg_cap, usable)


def get_user_used_bytes(username, meta_db=None, notes_db=None, ghost_paths=None):
    if not username:
        return 0
    uname_low = str(username).lower()
    if meta_db is None or notes_db is None or ghost_paths is None:
        with db_lock:
            if meta_db is None:
                meta_db = load_db(META_FILE, {})
            if notes_db is None:
                notes_db = load_db(NOTES_FILE, [])
            if ghost_paths is None:
                ghost_paths = {os.path.normpath(x.get('path')) for x in load_db(GHOST_BIN_FILE, []) if x.get('path')}
    else:
        ghost_paths = set(ghost_paths)

    total = 0
    for fid, fm in (meta_db or {}).items():
        if not isinstance(fm, dict):
            continue
        if fm.get('chat_ephemeral'):
            continue
        if str(fm.get('owner') or '').lower() != uname_low:
            continue
        fp = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, fid)))
        if fp in ghost_paths or not os.path.isfile(fp):
            continue
        try:
            total += os.path.getsize(fp)
        except OSError:
            pass

    seen_note_files = set()
    for note in (notes_db or []):
        if not isinstance(note, dict):
            continue
        if str(note.get('owner') or '').lower() != uname_low:
            continue
        for nf in (note.get('files') or []):
            if not nf or nf in seen_note_files:
                continue
            seen_note_files.add(nf)
            nfp = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, nf)))
            if nfp in ghost_paths or not os.path.isfile(nfp):
                continue
            try:
                total += os.path.getsize(nfp)
            except OSError:
                pass
    return total


def get_user_quota_info(username, users_db=None, meta_db=None, notes_db=None):
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    canon = resolve_username_case(username, users_db) if username else ''
    rec = (users_db or {}).get(canon or username) or {}
    user_unlim = bool(rec.get('unlimited_quota'))
    glob_unlim = is_global_quota_unlimited()
    adm_unlim = bool(username and user_is_admin(username, users_db))
    is_unlim = bool(glob_unlim or adm_unlim or user_unlim)
    try:
        quota_gb = float(rec.get('quota_gb') or DEFAULT_USER_QUOTA_GB)
    except (TypeError, ValueError):
        quota_gb = DEFAULT_USER_QUOTA_GB
    quota_bytes = 0 if is_unlim else int(max(0.1, quota_gb) * (1024 ** 3))
    used_bytes = get_user_used_bytes(username, meta_db=meta_db, notes_db=notes_db) if username else 0
    disk_free = get_usable_disk_free_bytes()
    return {
        'used_bytes': int(used_bytes),
        'quota_bytes': int(quota_bytes),
        'quota_gb': 0 if is_unlim else round(quota_gb, 2),
        'unlimited': is_unlim,
        'user_unlimited': user_unlim,
        'global_unlimited': glob_unlim,
        'disk_free_bytes': int(disk_free),
    }


def check_upload_storage_allowance(username, incoming_bytes, already_written=0, target_dir=None):
    inc = max(0, int(incoming_bytes or 0))
    written = max(0, int(already_written or 0))
    need = max(0, inc - written)
    disk_free = get_usable_disk_free_bytes(target_dir=target_dir)
    if disk_free <= 0 or need > disk_free:
        return (
            False,
            413,
            f"Недостаточно места на сервере: требуется {_format_bytes_human(inc)}, свободно {_format_bytes_human(disk_free)}",
        )
    qinfo = get_user_quota_info(username)
    if not qinfo['unlimited'] and qinfo['quota_bytes'] > 0:
        if qinfo['used_bytes'] + need > qinfo['quota_bytes']:
            rem = max(0, qinfo['quota_bytes'] - qinfo['used_bytes'])
            return (
                False,
                413,
                f"Превышен лимит хранилища ({_format_bytes_human(qinfo['quota_bytes'])}): доступно в квоте {_format_bytes_human(rem)}, файл {_format_bytes_human(inc)}",
            )
    return (True, 200, '')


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


def user_can_access_note_file(file_id, username, users_db=None):
    if not file_id or not username:
        return False
    notes_db = load_db(NOTES_FILE, [])
    note = find_note_by_file_id(file_id, notes_db=notes_db)
    if note:
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
        return user_can_access_note(note, username, users_db, notebooks_db=notebooks_db)
    meta_db = load_db(META_FILE, {})
    note_key = f'note:{file_id}'
    if note_key in meta_db:
        if is_upload_expired(meta_db.get(note_key)):
            return False
    return bool(SHARED_VAULT)


def upload_part_path(upload_id, kind=None):
    kind = kind or infer_upload_kind(upload_id)
    base = NOTES_IMG_DIR if kind == 'notes' else UPLOAD_DIR
    path = os.path.normpath(os.path.abspath(os.path.join(base, upload_id + '.part')))
    if not is_safe_path(base, path):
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
    if not is_safe_path(base, path):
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
    now = time.time()
    out = {}
    with _typing_lock:
        for cid in list(_typing_state.keys()):
            ty = _typing_state.get(cid)
            if not isinstance(ty, dict):
                _typing_state.pop(cid, None)
                continue
            expired = [u for u, t in ty.items() if now - t >= TYPING_VISIBLE_SEC]
            for u in expired:
                ty.pop(u, None)
            if ty:
                out[cid] = list(ty.keys())
            else:
                _typing_state.pop(cid, None)
    return out


def clear_user_typing(chat_id, username):
    if not chat_id or not username:
        return None
    removed = False
    target_low = str(username).lower()
    with _typing_lock:
        ty = _typing_state.get(chat_id)
        if isinstance(ty, dict):
            for k in list(ty.keys()):
                if str(k).lower() == target_low:
                    ty.pop(k, None)
                    removed = True
            if not ty:
                _typing_state.pop(chat_id, None)
    return typing_snapshot_broadcast() if removed else None


def broadcast_presence_sse(force=False):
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


def compute_user_unread_summary(user_id, users_db=None, chats_db=None):
    if not user_id:
        return {}, 0
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    if chats_db is None:
        chats_db = load_db(CHAT_FILE, {"global": []})
    user_list, _ = build_chat_user_list(user_id, users_db, chats_db)
    raw = compute_unread_map(chats_db, user_id, user_list)
    unreads = {k: int(v) for k, v in raw.items() if int(v or 0) > 0}
    return unreads, sum(unreads.values())


def compute_mention_unread_map(chats, user_id):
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
        try:
            e2ee_size = len(json.dumps(e2ee))
        except Exception:
            e2ee_size = 1 << 30
        if e2ee_size <= 65536:
            row['e2ee'] = e2ee
        row['text'] = ''
        return row
    if text and (decrypt_global or text.startswith('gAAAA')):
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

def get_cert_fingerprint(cert_file=None):
    try:
        target = cert_file or CERT_PATH
        with open(target, 'rb') as cf:
            cert_obj = x509.load_pem_x509_certificate(cf.read())
        der = cert_obj.public_bytes(serialization.Encoding.DER)
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return None


def _is_ip_literal(val):
    try:
        ipaddress.ip_address(str(val))
        return True
    except ValueError:
        return False


def _read_cert_sans(path):
    try:
        with open(path, 'rb') as fh:
            cert_obj = x509.load_pem_x509_certificate(fh.read())
        ext = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        found = {str(ip) for ip in ext.get_values_for_type(x509.IPAddress)}
        found.update(ext.get_values_for_type(x509.DNSName))
        return found
    except Exception:
        return set()


def _load_or_create_tls_key(key_file, force_new=False):
    if not force_new and os.path.exists(key_file):
        try:
            with open(key_file, 'rb') as fh:
                return serialization.load_pem_private_key(fh.read(), password=None)
        except Exception:
            pass
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _write_tls_cert_and_key(names, private_key, cert_file, key_file):
    clean_names = []
    seen = set()
    for n in (names or []):
        s = str(n or '').strip()
        if s and s not in seen:
            seen.add(s)
            clean_names.append(s)
    if 'localhost' not in seen:
        clean_names.insert(0, 'localhost')
        seen.add('localhost')
    if '127.0.0.1' not in seen:
        clean_names.append('127.0.0.1')
        seen.add('127.0.0.1')

    cn_val = clean_names[0][:64]
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'ZipZapper Local Hub'),
        x509.NameAttribute(NameOID.COMMON_NAME, cn_val),
    ])

    san_entries = []
    for n in clean_names:
        if _is_ip_literal(n):
            san_entries.append(x509.IPAddress(ipaddress.ip_address(n)))
        else:
            san_entries.append(x509.DNSName(n))

    now_utc = datetime.now(timezone.utc)
    cert_obj = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc - timedelta(days=1))
        .not_valid_after(now_utc + timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    with open(cert_file, 'wb') as cf:
        cf.write(cert_obj.public_bytes(serialization.Encoding.PEM))
    with open(key_file, 'wb') as kf:
        kf.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    _chmod_private(key_file, 0o600)
    return clean_names


def _cert_is_usable(cert_file, min_remaining_days=30):
    try:
        with open(cert_file, 'rb') as fh:
            cert_obj = x509.load_pem_x509_certificate(fh.read())
        exp = getattr(cert_obj, 'not_valid_after_utc', None)
        if exp is None:
            exp = cert_obj.not_valid_after.replace(tzinfo=timezone.utc)
        return exp > datetime.now(timezone.utc) + timedelta(days=min_remaining_days)
    except Exception:
        return False


def ensure_tls_cert(cert_file=None, key_file=None, force_regen=False, quiet=False):
    c_path = cert_file or CERT_PATH
    k_path = key_file or KEY_PATH
    want_names = gather_ip_names()
    regen = force_regen or os.getenv('REGEN_TLS_CERT', '0').lower() in ('1', 'true', 'yes')
    if not os.path.exists(c_path) or not os.path.exists(k_path):
        pk = _load_or_create_tls_key(k_path, force_new=False)
        used = _write_tls_cert_and_key(want_names, pk, c_path, k_path)
        if not quiet:
            print(f'[TLS] Certificate created for: {", ".join(used)}')
    elif regen:
        pk = _load_or_create_tls_key(k_path, force_new=True)
        _write_tls_cert_and_key(want_names, pk, c_path, k_path)
        if not quiet:
            print('[TLS] Certificate regenerated — update pin in browser/apps if needed')
    else:
        _chmod_private(k_path, 0o600)
        existing_sans = _read_cert_sans(c_path)
        has_base = ('127.0.0.1' in existing_sans and 'localhost' in existing_sans)
        want_non_loopback = [n for n in want_names if _is_ip_literal(n) and n != '127.0.0.1']
        existing_non_loopback = [n for n in existing_sans if _is_ip_literal(n) and n != '127.0.0.1']
        usable = _cert_is_usable(c_path)
        if not usable or not existing_sans or not has_base or (want_non_loopback and not existing_non_loopback):
            if not quiet:
                print('[TLS] Updating certificate SANs with existing server key')
            pk = _load_or_create_tls_key(k_path, force_new=False)
            _write_tls_cert_and_key(want_names, pk, c_path, k_path)
    return get_cert_fingerprint(c_path)


def load_db(path, default_val):
    with _db_cache_lock:
        if path in _db_cache:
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
                    _db_cache[path] = copy.deepcopy(data)
                return data
        except Exception as e:
            app.logger.error(f"DB Load Error ({path}): {e}")
            return default_val


_chat_flush_lock = threading.Lock()
_chat_flush_timer = None
_chat_last_disk_write = 0.0


def _write_db_file_sync(path, data_snapshot):
    with db_lock:
        temp_path = path + ".tmp"
        retries = 5
        for attempt in range(retries):
            try:
                with open(temp_path, 'wb') as f:
                    raw_bytes = json.dumps(data_snapshot, ensure_ascii=False).encode('utf-8')
                    f.write(fernet.encrypt(raw_bytes))
                _chmod_private(temp_path, 0o600)
                os.replace(temp_path, path)
                _chmod_private(path, 0o600)
                break
            except PermissionError as e:
                if attempt < retries - 1:
                    time.sleep(0.05)
                else:
                    app.logger.error(f"DB Save Error ({path}) after {retries} retries: {e}")
                    if os.path.exists(temp_path):
                        try:
                            os.remove(temp_path)
                        except Exception:
                            pass
                    raise e
            except Exception as e:
                app.logger.error(f"DB Save Error ({path}): {e}")
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except Exception:
                        pass
                raise e


def _flush_deferred_chat_db():
    global _chat_flush_timer, _chat_last_disk_write
    with _chat_flush_lock:
        if _chat_flush_timer is not None:
            _chat_flush_timer.cancel()
            _chat_flush_timer = None
    with _db_cache_lock:
        snap = copy.deepcopy(_db_cache.get(CHAT_FILE)) if CHAT_FILE in _db_cache else None
    if snap is not None:
        try:
            _write_db_file_sync(CHAT_FILE, snap)
            _chat_last_disk_write = time.time()
        except Exception:
            pass


import atexit as _atexit
_atexit.register(_flush_deferred_chat_db)


def save_db(path, data):
    global _chat_flush_timer, _chat_last_disk_write
    snap = copy.deepcopy(data)
    with _db_cache_lock:
        _db_cache[path] = snap
    if path == CHAT_FILE:
        now_t = time.time()
        if now_t - _chat_last_disk_write < 0.20:
            with _chat_flush_lock:
                if _chat_flush_timer is None:
                    t = threading.Timer(0.20, _flush_deferred_chat_db)
                    t.daemon = True
                    _chat_flush_timer = t
                    t.start()
            return
        _chat_last_disk_write = now_t
    _write_db_file_sync(path, snap)


if not os.path.exists(INVITES_FILE):
    save_db(INVITES_FILE, [])

if not os.path.exists(CHAT_FILE):
    save_db(CHAT_FILE, {"global": []})

if not os.path.exists(KEYS_FILE):
    save_db(KEYS_FILE, {})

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
    return


def resolve_file_token(token, *, allow_expired=True):
    if isinstance(token, str):
        token = token.strip('"\' \t')

    try:
        data = decrypt_path_payload(token, max_age=None)
        assert_file_token_session(data)
        if isinstance(data, dict):
            return f"{data['f']}:{data['n']}"
        return data
    except (BadSignature, ValueError, TypeError, KeyError):
        abort(404)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        err = validate_session_account()
        if err:
            return err
        return f(*args, **kwargs)
    return decorated_function


PANEL_TOKEN_FILE = os.path.join(DATA_DIR, '.panel_token')


def get_or_create_panel_token():
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.isfile(PANEL_TOKEN_FILE):
        try:
            with open(PANEL_TOKEN_FILE, 'r', encoding='utf-8') as fh:
                tok = fh.read().strip()
            if len(tok) >= 32:
                return tok
        except OSError:
            pass
    tok = secrets.token_hex(32)
    try:
        with open(PANEL_TOKEN_FILE, 'w', encoding='utf-8') as fh:
            fh.write(tok)
        _chmod_private(PANEL_TOKEN_FILE, 0o600)
    except OSError:
        pass
    return tok


def _is_valid_local_panel_request():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return False
    supplied = request.headers.get('X-Panel-Token') or ''
    expected = get_or_create_panel_token()
    return bool(supplied and expected and secrets.compare_digest(str(supplied), str(expected)))


def _normalize_ip_str(ip_str):
    s = str(ip_str or '').strip().split('%', 1)[0]
    if not s:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def record_user_ip(username, ip_str=None):
    if not username:
        return
    ip_norm = _normalize_ip_str(ip_str or get_real_ip())
    if not ip_norm:
        return
    with db_lock:
        users = load_db(USERS_FILE, {})
        canon = resolve_username_case(username, users)
        if not canon or canon not in users:
            return
        rec = users[canon]
        known = list(rec.get('known_ips') or [])
        if rec.get('last_ip') == ip_norm and ip_norm in known:
            return
        rec['last_ip'] = ip_norm
        if ip_norm not in known:
            known.append(ip_norm)
            if len(known) > 16:
                known = known[-16:]
        rec['known_ips'] = known
        save_db(USERS_FILE, users)


def ban_ip_address(ip_str, reason='Нарушение правил', linked_user=''):
    ip_norm = _normalize_ip_str(ip_str)
    if not ip_norm:
        return None
    clean_reason = (str(reason or '').strip() or 'Нарушение правил')[:500]
    affected_users = []
    with db_lock:
        bans = load_db(IP_BANS_FILE, {})
        bans[ip_norm] = {
            'reason': clean_reason,
            'banned_at': time.time(),
            'linked_user': str(linked_user or '').strip(),
        }
        save_db(IP_BANS_FILE, bans)
        users = load_db(USERS_FILE, {})
        for uname, rec in users.items():
            if not isinstance(rec, dict):
                continue
            ips = set(rec.get('known_ips') or [])
            if rec.get('last_ip'):
                ips.add(rec.get('last_ip'))
            if ip_norm in ips:
                affected_users.append(uname)
    for uname in affected_users:
        revoke_all_user_sessions(uname)
        remove_user_presence(uname)
        with _global_call_lock:
            _global_call_participants.pop(uname, None)
        sse_manager.notify_user(uname, {'type': 'logout', 'reason': 'banned', 'ban_reason': clean_reason[:300]})
    sse_manager.notify_all()
    return ip_norm


def unban_ip_address(ip_str):
    ip_norm = _normalize_ip_str(ip_str)
    if not ip_norm:
        return None
    with db_lock:
        bans = load_db(IP_BANS_FILE, {})
        if ip_norm not in bans:
            return None
        bans.pop(ip_norm, None)
        save_db(IP_BANS_FILE, bans)
    sse_manager.notify_all()
    return ip_norm


def ban_user_with_ip(raw_target, reason='Нарушение правил', ban_ip=True):
    clean_reason = (str(reason or '').strip() or 'Нарушение правил')[:500]
    banned_user = None
    target_ips = []
    with db_lock:
        users = load_db(USERS_FILE, {})
        canon = resolve_username_case(raw_target, users)
        if not canon or canon not in users:
            return None, []
        users[canon]['banned'] = True
        users[canon]['ban_reason'] = clean_reason
        if ban_ip:
            raw_ips = list(users[canon].get('known_ips') or [])
            if users[canon].get('last_ip') and users[canon]['last_ip'] not in raw_ips:
                raw_ips.append(users[canon]['last_ip'])
            for ip_item in raw_ips:
                ip_norm = _normalize_ip_str(ip_item)
                if ip_norm and ip_norm not in ('127.0.0.1', '::1'):
                    target_ips.append(ip_norm)
            if target_ips:
                bans = load_db(IP_BANS_FILE, {})
                now_ts = time.time()
                for ip_norm in target_ips:
                    bans[ip_norm] = {
                        'reason': clean_reason,
                        'banned_at': now_ts,
                        'linked_user': canon,
                    }
                save_db(IP_BANS_FILE, bans)
        save_db(USERS_FILE, users)
        banned_user = canon
    revoke_all_user_sessions(banned_user)
    remove_user_presence(banned_user)
    with _global_call_lock:
        _global_call_participants.pop(banned_user, None)
    sse_manager.notify_user(banned_user, {'type': 'logout', 'reason': 'banned', 'ban_reason': clean_reason[:300]})
    sse_manager.notify_all()
    return banned_user, target_ips


def unban_user_and_linked_ips(raw_target):
    unbanned_ips = []
    with db_lock:
        users = load_db(USERS_FILE, {})
        canon = resolve_username_case(raw_target, users)
        if not canon or canon not in users:
            return None, []
        users[canon]['banned'] = False
        users[canon]['ban_reason'] = ''
        save_db(USERS_FILE, users)
        bans = load_db(IP_BANS_FILE, {})
        to_remove = [
            ip_k for ip_k, info in bans.items()
            if isinstance(info, dict) and str(info.get('linked_user') or '').lower() == canon.lower()
        ]
        for ip_k in to_remove:
            bans.pop(ip_k, None)
            unbanned_ips.append(ip_k)
        if to_remove:
            save_db(IP_BANS_FILE, bans)
    sse_manager.notify_all()
    return canon, unbanned_ips


@app.before_request
def enforce_ip_ban():
    if request.path == '/api/local/panel' and _is_valid_local_panel_request():
        return
    ip_norm = _normalize_ip_str(get_real_ip())
    if not ip_norm:
        return
    bans = load_db(IP_BANS_FILE, {})
    ban_rec = bans.get(ip_norm)
    if not ban_rec:
        return
    reason = (ban_rec.get('reason') if isinstance(ban_rec, dict) else '') or 'Нарушение правил'
    try:
        session.clear()
    except Exception:
        pass
    if request.method != 'GET' or request.path.startswith('/api/') or request.is_json or request.headers.get('X-Requested-With'):
        return jsonify({
            'status': 'error',
            'msg': f'Доступ с этого IP заблокирован: {reason}',
            'ip_banned': True,
            'reason': reason,
        }), 403
    safe_reason = html.escape(str(reason))
    safe_ip = html.escape(ip_norm)
    page = (
        '<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
        '<title>ZipZapper — Доступ ограничен</title>'
        '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;'
        'background:#05070a;color:#f8fafc;font-family:system-ui,-apple-system,sans-serif;padding:24px;}'
        '.box{max-width:440px;width:100%;background:rgba(15,23,42,0.8);border:1px solid rgba(239,68,68,0.35);'
        'border-radius:20px;padding:28px;text-align:center;box-shadow:0 20px 50px rgba(0,0,0,0.6);}'
        'h1{margin:0 0 10px;font-size:1.25rem;color:#f87171;}p{margin:8px 0;color:#94a3b8;font-size:0.92rem;line-height:1.5;}'
        '.tag{display:inline-block;margin-top:12px;padding:6px 12px;border-radius:10px;background:rgba(239,68,68,0.12);'
        'color:#fca5a5;font-family:monospace;font-size:0.82rem;}</style></head><body><div class="box">'
        f'<h1>Доступ с этого IP заблокирован</h1><p>Причина: {safe_reason}</p>'
        f'<div class="tag">IP: {safe_ip}</div></div></body></html>'
    )
    return Response(page, status=403, mimetype='text/html')


@app.before_request
def csrf_protect():
    if request.path == '/api/local/panel':
        if not _is_valid_local_panel_request():
            abort(403)
        return
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        token = request.headers.get('X-CSRF-Token') or ''
        expected = session.get('csrf_token') or ''
        if not token or not expected or not secrets.compare_digest(str(token), str(expected)):
            abort(403)


@app.before_request
def touch_active_session_registry():
    if 'user' not in session or 'fp' not in session:
        return
    try:
        if session['fp'] != get_client_fingerprint():
            return
        sid = session.get('sid')
        if sid and _is_sid_revoked(sid):
            session.clear()
            return
        if not sid:
            session['sid'] = secrets.token_urlsafe(16)
            register_user_session(session['user'], session['sid'])
        else:
            touch_user_session_registry(session['user'], sid)
        record_user_ip(session['user'])
    except Exception:
        pass


@app.context_processor
def inject_auth_context():
    return {
        'auth_mode': get_auth_mode(),
        'no_registration': is_login_only_mode(),
    }

@app.after_request
def add_security_headers(response):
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
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "media-src 'self' blob:; "
            "connect-src 'self'; "
            "font-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self';"
        )

    return response

def print_console_help():
    mode_label = 'без регистраций (только логин)' if is_login_only_mode() else 'пароль + инвайт'
    e2ee_label = 'вкл' if is_e2ee_required() else 'серверное хранение (без клиентского E2EE)'
    print("\n" + "="*56)
    print(f" ZipZapper server ready [вход: {mode_label} | E2EE: {e2ee_label}]")
    print("="*56)
    print(" Команды:")
    print("  help                  — Показать меню")
    print("  auth [login|password] — Режим входа: только по логину / пароль+инвайт")
    print("  e2ee [auto|on|off]    — Клиентское E2EE (auto = выкл в login, вкл в password)")
    print("  users                 — Список пользователей")
    print("  gen                   — Создать инвайт-код (для режима password)")
    print("  ban [user] [причина]  — Бан аккаунта + привязанного IP + выход из сессии")
    print("  unban [user]          — Снять бан аккаунта и привязанных IP")
    print("  banip [ip] [причина]  — Забанить IP-адрес напрямую")
    print("  unbanip [ip]          — Разбанить IP-адрес")
    print("  ipbans                — Список забаненных IP-адресов")
    print("  mute [user] [время] [причина] — Мут в общем чате (5s, 10m, 1h, 2d)")
    print("  unmute [user]         — Снять мут")
    print("  admin [user]          — Выдать права админа на сайте")
    print("  unadmin [user]        — Снять права админа")
    print("  deluser [user]        — Удалить аккаунт и всю историю (без восстановления)")
    print("  wipe                  — Полная очистка (данные, TLS, Redis) + перезапуск")
    print("  exit                  — Выход")
    print("="*56 + "\n")

def handle_remove_error(func, path, exc_info):
    try:
        os.chmod(path, 0o777)
        func(path)
    except Exception:
        pass

CONSOLE_PROMPT = '> '


def console_manager():
    if not sys.stdin or not getattr(sys.stdin, 'isatty', lambda: False)():
        return
    time.sleep(1.0)
    while True:
        try:
            try:
                raw_input = input(CONSOLE_PROMPT)
            except EOFError:
                return
            except KeyboardInterrupt:
                os._exit(0)

            cmd_line = raw_input.strip().split()
            if not cmd_line:
                continue
            cmd = cmd_line[0].lower()

            if cmd == 'help':
                print_console_help()

            elif cmd == 'auth':
                if len(cmd_line) == 1:
                    cur = get_auth_mode()
                    print(f"[AUTH]: Текущий режим входа: {cur} ({'по логину без пароля' if cur == 'login' else 'пароль + инвайт'}). Использование: auth login | auth password")
                else:
                    arg = cmd_line[1].lower()
                    if arg in ('login', 'open', 'noreg'):
                        set_auth_mode('login')
                        sse_manager.notify_all()
                        print("[AUTH]: Включён режим без регистраций (вход сразу по логину).")
                    elif arg in ('password', 'strict', 'invite'):
                        set_auth_mode('password')
                        sse_manager.notify_all()
                        print("[AUTH]: Включён режим входа по паролю и коду приглашения.")
                    else:
                        print("[ОШИБКА]: Укажите 'auth login' или 'auth password'.")

            elif cmd == 'e2ee':
                if len(cmd_line) == 1:
                    raw_pol = os.getenv('E2EE_REQUIRED', 'auto')
                    print(f"[E2EE]: Политика={raw_pol}, активно={'да' if is_e2ee_required() else 'нет'}. Использование: e2ee auto | e2ee on | e2ee off")
                else:
                    norm_pol = set_e2ee_policy(cmd_line[1])
                    sse_manager.notify_all()
                    print(f"[E2EE]: Политика обновлена ({norm_pol}), клиентское E2EE={'вкл' if is_e2ee_required() else 'выкл'}.")

            elif cmd == 'users':
                users = load_db(USERS_FILE, {})
                if not users:
                    print("[USERS]: Пользователей пока нет.")
                else:
                    for uname in sorted(users.keys(), key=str.lower):
                        rec = users[uname] or {}
                        flags = []
                        if rec.get('is_admin'):
                            flags.append('ADMIN')
                        if rec.get('banned'):
                            flags.append('BANNED')
                        if float(rec.get('muted_until') or 0) > time.time():
                            flags.append('MUTED')
                        tag = f" [{' | '.join(flags)}]" if flags else ""
                        print(f"  - {uname}{tag}")

            elif cmd == 'gen':
                if get_auth_mode() == 'login':
                    print("[ОШИБКА]: Инвайт-коды недоступны в режиме «Для всех» (сначала включите: auth password).")
                    continue
                with db_lock:
                    invites = load_db(INVITES_FILE, [])
                    new_code = f"INV-{secrets.token_hex(12).upper()}"
                    invites.append(new_code)
                    save_db(INVITES_FILE, invites)
                print(f"[УСПЕХ]: Сгенерирован инвайт: {new_code}")

            elif cmd == 'ban' and len(cmd_line) > 1:
                raw_target = cmd_line[1]
                ban_reason = ' '.join(cmd_line[2:]).strip() or 'Нарушение правил'
                if not re.match(USER_REGEX, raw_target):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                banned_user, banned_ips = ban_user_with_ip(raw_target, ban_reason, ban_ip=True)
                if banned_user:
                    ip_note = f" | IP: {', '.join(banned_ips)}" if banned_ips else ""
                    print(f"[БАН]: {banned_user} — {ban_reason}{ip_note}")
                else:
                    print(f"[ОШИБКА]: Пользователь {raw_target} не найден.")

            elif cmd == 'unban' and len(cmd_line) > 1:
                raw_target = cmd_line[1]
                if not re.match(USER_REGEX, raw_target):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                unbanned_user, unbanned_ips = unban_user_and_linked_ips(raw_target)
                if unbanned_user:
                    ip_note = f" (снят бан IP: {', '.join(unbanned_ips)})" if unbanned_ips else ""
                    print(f"[РАЗБАН]: Пользователь {unbanned_user} разблокирован{ip_note}.")
                else:
                    print(f"[ОШИБКА]: Пользователь {raw_target} не найден.")

            elif cmd == 'banip' and len(cmd_line) > 1:
                ip_res = ban_ip_address(cmd_line[1], ' '.join(cmd_line[2:]).strip() or 'Нарушение правил')
                if ip_res:
                    print(f"[БАН IP]: {ip_res} заблокирован.")
                else:
                    print("[ОШИБКА]: Некорректный IP-адрес.")

            elif cmd == 'unbanip' and len(cmd_line) > 1:
                ip_res = unban_ip_address(cmd_line[1])
                if ip_res:
                    print(f"[РАЗБАН IP]: {ip_res} разблокирован.")
                else:
                    print("[ОШИБКА]: IP не найден в списке банов.")

            elif cmd == 'ipbans':
                bans = load_db(IP_BANS_FILE, {})
                if not bans:
                    print("[IP BANS]: Список забаненных IP пуст.")
                else:
                    for ip_k, info in sorted(bans.items()):
                        info = info if isinstance(info, dict) else {}
                        lu = f" (логин: {info.get('linked_user')})" if info.get('linked_user') else ""
                        print(f"  - {ip_k}{lu}: {info.get('reason') or ''}")

            elif cmd == 'admin' and len(cmd_line) > 1:
                raw_target = cmd_line[1]
                if not validate_auth_username(raw_target) or not re.match(USER_REGEX, raw_target) or raw_target.lower() in RESERVED_USERNAMES:
                    print("[ОШИБКА]: Недопустимое имя пользователя.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    user_to_admin = resolve_username_case(raw_target, users) or raw_target
                    if user_to_admin not in users:
                        users[user_to_admin] = {
                            "password": "",
                            "banned": False,
                            "ban_reason": "",
                            "muted_until": 0,
                            "mute_reason": "",
                            "is_admin": True,
                            "two_factor": False,
                        }
                    else:
                        users[user_to_admin]['is_admin'] = True
                    save_db(USERS_FILE, users)
                    sse_manager.notify_all()
                    print(f"[АДМИН]: {user_to_admin} — полный доступ к файлам, заметкам и чату.")

            elif cmd == 'unadmin' and len(cmd_line) > 1:
                raw_target = cmd_line[1]
                if not re.match(USER_REGEX, raw_target):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    user_to_unadmin = resolve_username_case(raw_target, users)
                    if user_to_unadmin in users:
                        users[user_to_unadmin]['is_admin'] = False
                        save_db(USERS_FILE, users)
                        sse_manager.notify_all()
                        print(f"[АДМИН]: Права сняты с {user_to_unadmin}.")
                    else:
                        print(f"[ОШИБКА]: Пользователь {raw_target} не найден.")

            elif cmd == 'deluser' and len(cmd_line) > 1:
                raw_target = cmd_line[1]
                if not re.match(USER_REGEX, raw_target):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                deleted_user = None
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    user_to_del = resolve_username_case(raw_target, users)
                    if user_to_del in users:
                        del users[user_to_del]
                        save_db(USERS_FILE, users)
                        deleted_user = user_to_del
                if deleted_user:
                    purge_user_data(deleted_user)
                    sse_manager.notify_user(deleted_user, {"type": "logout", "reason": "deleted"})
                    sse_manager.notify_all()
                    print(f"[УДАЛЕНО]: Аккаунт {deleted_user} и вся история стёрты безвозвратно.")
                else:
                    print(f"[ОШИБКА]: Пользователь {raw_target} не найден.")

            elif cmd == 'mute' and len(cmd_line) > 2:
                raw_target = cmd_line[1]
                dur_sec = parse_admin_duration(cmd_line[2])
                mute_reason = ' '.join(cmd_line[3:]).strip() or 'Модерация'
                if not re.match(USER_REGEX, raw_target):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                if not dur_sec:
                    print("[ОШИБКА]: Время: 5s, 10m, 1h, 2d")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    user_to_mute = resolve_username_case(raw_target, users)
                    if user_to_mute in users:
                        until = time.time() + dur_sec
                        users[user_to_mute]['muted_until'] = until
                        users[user_to_mute]['mute_reason'] = mute_reason[:500]
                        save_db(USERS_FILE, users)
                        sse_manager.notify_user(user_to_mute, {"type": "moderation", "my_mod": my_moderation_state(users[user_to_mute])})
                        sse_manager.notify_all()
                        print(f"[МУТ]: {user_to_mute} на {format_duration_human(dur_sec)} — {mute_reason}")
                    else:
                        print(f"[ОШИБКА]: Пользователь {raw_target} не найден.")

            elif cmd == 'unmute' and len(cmd_line) > 1:
                raw_target = cmd_line[1]
                if not re.match(USER_REGEX, raw_target):
                    print("[ОШИБКА]: Имя пользователя содержит недопустимые символы.")
                    continue
                with db_lock:
                    users = load_db(USERS_FILE, {})
                    user_to_unmute = resolve_username_case(raw_target, users)
                    if user_to_unmute in users:
                        users[user_to_unmute]['muted_until'] = 0
                        users[user_to_unmute]['mute_reason'] = ''
                        save_db(USERS_FILE, users)
                        sse_manager.notify_user(user_to_unmute, {"type": "moderation", "my_mod": my_moderation_state(users[user_to_unmute])})
                        sse_manager.notify_all()
                        print(f"[РАЗМУТ]: {user_to_unmute}")
                    else:
                        print(f"[ОШИБКА]: Пользователь {raw_target} не найден.")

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
            if part_scan_counter >= 12:
                part_scan_counter = 0
                expired_upload_paths = []
                expired_note_paths = []
                with db_lock:
                    meta_db = load_db(META_FILE, {})
                    meta_dirty = False
                    for fid, fm in list(meta_db.items()):
                        if not isinstance(fm, dict) or not is_upload_expired(fm, now):
                            continue
                        meta_db.pop(fid, None)
                        meta_dirty = True
                        if str(fid).startswith('note:'):
                            raw_nf = str(fid).split(':', 1)[1]
                            np = os.path.abspath(os.path.join(NOTES_IMG_DIR, raw_nf))
                            if is_safe_path(NOTES_IMG_DIR, np):
                                expired_note_paths.append((raw_nf, np))
                        else:
                            up_p = os.path.abspath(os.path.join(UPLOAD_DIR, str(fid)))
                            if is_safe_path(UPLOAD_DIR, up_p):
                                expired_upload_paths.append(up_p)
                    if meta_dirty:
                        save_db(META_FILE, meta_db)
                    notes_for_check = load_db(NOTES_FILE, []) if expired_note_paths else []
                for up_p in expired_upload_paths:
                    safe_delete_file_and_preview(up_p)
                for raw_nf, np in expired_note_paths:
                    if not any(raw_nf in (n.get('files') or []) for n in notes_for_check):
                        safe_delete_file_and_preview(np)
                for folder in [UPLOAD_DIR, NOTES_IMG_DIR]:
                    if os.path.exists(folder):
                        for f_name in os.listdir(folder):
                            if f_name.endswith('.part'):
                                part_path = os.path.join(folder, f_name)
                                if os.path.isfile(part_path):
                                    if now - os.path.getmtime(part_path) > STALE_PART_MAX_AGE_SEC:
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
        if len(_preview_locks) > 1024:
            stale = [k for k, lk in _preview_locks.items() if not lk.locked()][:512]
            for k in stale:
                _preview_locks.pop(k, None)
        lock = _preview_locks.get(file_id)
        if lock is None:
            lock = threading.Lock()
            _preview_locks[file_id] = lock
        return lock


def generate_video_preview_once(file_id, build_fn):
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
        if HAS_CV2 and ext in ('.webm', '.mp4', '.m4a', '.mkv', '.avi', '.mov', '.ogg', '.mp3', '.aac', '.flac'):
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


def probe_upload_media_dimensions(file_path, ext_hint=''):
    if not file_path or not os.path.isfile(file_path):
        return None, None
    ext = (ext_hint or os.path.splitext(file_path)[1]).lower()
    try:
        if ext in ('.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp'):
            from PIL import Image
            with Image.open(file_path) as im:
                w, h = im.size
                if w > 0 and h > 0 and (w * h) <= 50_000_000:
                    return int(w), int(h)
        if HAS_CV2 and ext in ('.mp4', '.webm', '.mkv', '.avi', '.mov', '.m4v'):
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


def schedule_media_dimensions_probe(file_id, file_path, e2ee_meta=None, ext_hint=''):
    ext = (ext_hint or os.path.splitext(file_path)[1]).lower()
    media_exts = ('.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.mp4', '.webm', '.mkv', '.avi', '.mov', '.m4v')
    if ext not in media_exts and not e2ee_meta:
        return
    if e2ee_meta:
        threading.Thread(
            target=lambda: _probe_e2ee_media_dimensions(file_id, file_path, e2ee_meta),
            daemon=True,
        ).start()
        return
    mw, mh = probe_upload_media_dimensions(file_path, ext_hint=ext)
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
    if not HAS_CV2:
        return None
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
    if not is_login_only_mode() and (not users.get(username, {}).get('password') or session.get('login_mode') == 'login'):
        session.clear()
        session['csrf_token'] = secrets.token_hex(32)
        return render_template('login.html')

    return render_template('index.html')

_PREVIEW_SLUG_RE = re.compile(r'^(?:[fn]-[A-Za-z0-9_\-]{6,64}|[A-Za-z0-9_\-]{20,220}\.[A-Za-z0-9_\-\.]{10,120})$')


@app.route('/<string:preview_slug>')
def preview_deep_link(preview_slug):
    if not _PREVIEW_SLUG_RE.match(preview_slug or ''):
        abort(404)
    return index()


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
    if not is_login_only_mode() and (not users[session['user']].get('password') or session.get('login_mode') == 'login'):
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
    servers = []
    if not include_turn:
        extra = os.getenv('WEBRTC_STUN_URLS', '').strip()
        if extra:
            for u in extra.split(','):
                u = u.strip()
                if u:
                    servers.append({'urls': u})
        return servers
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
    mode = get_auth_mode()
    base = {
        'authenticated': err is None,
        'lan_mode': LAN_MODE,
        'auth_mode': mode,
        'no_registration': mode == 'login',
        'e2ee_required': is_e2ee_required(),
        'shared_vault': True,
        'vault_fp': shared_vault_key_fingerprint(),
        'brand': 'ZipZapper',
        'hub': build_hub_identity(),
        'webrtc_ice': build_webrtc_ice_servers(include_turn=not err),
    }
    if err:
        return jsonify(base)
    return jsonify({
        **base,
        'user': session['user'].upper(),
        'is_admin': user_is_admin(session['user']),
        'storage': get_user_quota_info(session['user']),
        'hardware': {
            'tier': HW_PROFILE['tier'],
            'cpu_name': HW_PROFILE['cpu_name'],
            'cpu_threads': HW_PROFILE['cpu_threads'],
            'total_ram_gb': HW_PROFILE['total_ram_gb'],
            'autotune': HW_AUTOTUNE,
        },
        'vt_configured': bool(_vt_api_key()),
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


@app.route('/api/upload/preflight', methods=['POST'])
@login_required
@optional_limit("240 per minute")
def api_upload_preflight():
    data = request.get_json(silent=True) or {}
    fname = str(data.get('fileName') or '').strip()
    if fname:
        name_err = validate_safe_upload_filename(fname)
        if name_err:
            return jsonify({'status': 'error', 'code': 'blocked_filename', 'msg': name_err}), 400
    try:
        fsize = max(0, int(data.get('fileSize') or 0))
    except (TypeError, ValueError):
        return jsonify({'status': 'error', 'msg': 'Invalid fileSize'}), 400
    ok_space, http_code, err_msg = check_upload_storage_allowance(session['user'], fsize)
    qinfo = get_user_quota_info(session['user'])
    if not ok_space:
        return jsonify({'status': 'error', 'code': 'storage_limit', 'msg': err_msg, 'storage': qinfo}), http_code
    return jsonify({'status': 'ok', 'storage': qinfo})


@app.route('/api/crypto/vault_key', methods=['GET'])
@login_required
def api_vault_key():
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
@login_required
def site_file(fname):
    host = request.host.split(':')[0]
    site_root = SITES.get(host)
    if not site_root:
        abort(404)
    fp = os.path.abspath(os.path.join(site_root, fname))
    if not is_safe_path(site_root, fp) or not os.path.exists(fp):
        abort(404)
    return send_file(fp)


@app.route('/login', methods=['POST'])
@optional_limit("30 per minute")
def login():
    ip = get_real_ip()
    now = time.time()

    fl = _failed_login_get(ip)
    if fl and fl.get('lock_until', 0) > now:
        time_left = int(fl['lock_until'] - now)
        return jsonify({"status": "error", "msg": f"Этот IP временно заблокирован. Попробуйте через {time_left} сек."}), 429

    data = request.json or {}
    u_raw = (data.get('username') or '').strip()
    p = data.get('password') or ''

    if not validate_auth_username(u_raw) or not re.match(USER_REGEX, u_raw):
        return jsonify({
            "status": "error",
            "msg": f"Логин: 1–{USERNAME_MAX_LEN} символов — латиница, кириллица, цифры и -_!@#%",
        }), 400

    if is_login_only_mode():
        if is_reserved_username_or_lookalike(u_raw):
            return jsonify({"status": "error", "code": "username_reserved", "msg": "Это имя пользователя зарезервировано системой"}), 400
        created_new = False
        with db_lock:
            users = load_db(USERS_FILE, {})
            u = resolve_username_case(u_raw, users) or u_raw
            if u in users:
                user_data = users[u]
                if user_data.get('banned'):
                    reason = (user_data.get('ban_reason') or '').strip()
                    msg = f"Аккаунт заблокирован: {reason}" if reason else "Этот аккаунт заблокирован администратором"
                    return jsonify({"status": "error", "code": "account_banned", "msg": msg, "ban_reason": reason}), 403
            else:
                similar_user = find_similar_existing_username(u_raw, users)
                if similar_user:
                    return jsonify({
                        "status": "error",
                        "code": "username_similar",
                        "msg": "Это имя слишком похоже на уже существующий аккаунт — выберите другой логин.",
                    }), 409
                u = u_raw
                users[u] = {
                    "password": "",
                    "banned": False,
                    "ban_reason": "",
                    "muted_until": 0,
                    "mute_reason": "",
                    "is_admin": False,
                    "two_factor": False,
                }
                save_db(USERS_FILE, users)
                created_new = True
        _failed_login_pop(ip)
        record_user_ip(u, ip)
        session.permanent = True
        _start_user_session(u)
        if created_new:
            sse_manager.notify_all()
        return auth_success_response()

    users = load_db(USERS_FILE, {})
    u = resolve_username_case(u_raw, users) or u_raw
    user_data = users.get(u, {})
    user_exists = bool(user_data)
    stored_pwd = user_data.get('password') or ''
    pwd_hash = stored_pwd if stored_pwd else DUMMY_HASH

    is_valid_pwd = False
    if stored_pwd and p:
        try:
            is_valid_pwd = argon2_verify_polite(pwd_hash, p)
        except Exception:
            is_valid_pwd = False
    else:
        try:
            argon2_verify_polite(DUMMY_HASH, p or 'x')
        except Exception:
            pass

    if user_exists and is_valid_pwd:
        if user_data.get('banned'):
            reason = (user_data.get('ban_reason') or '').strip()
            app.logger.info(f"Blocked login attempt for banned user '{u}' (reason: {reason or 'n/a'})")
            time.sleep(1.0 + (secrets.randbelow(10) / 10.0))
            return jsonify({
                "status": "error",
                "code": "invalid_credentials",
                "msg": "Неверный логин или пароль. Попробуйте создать аккаунт или проверьте данные.",
            }), 401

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
            record_user_ip(u, ip)
            session.permanent = True
            _start_user_session(u)
            return auth_success_response()

        registered_sessions, latest_2fa_seen, other_online = inspect_user_2fa_state(u)

        if user_two_factor_enabled(user_data) and registered_sessions > 0:
            challenge_id, code = create_login_challenge(u, ip, request.user_agent)
            session.permanent = True
            session['pending_login'] = challenge_id
            session['pending_login_user'] = u
            session['csrf_token'] = session.get('csrf_token') or secrets.token_hex(32)
            max_2fa_age = min(SESSION_LIFETIME_SEC, TWOFA_OFFLINE_GRACE_SEC)
            offline_unlock_sec = 0 if other_online else max(0, int((latest_2fa_seen + max_2fa_age) - time.time()))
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
                'other_online': other_online,
                'offline_unlock_sec': offline_unlock_sec,
                'device_label': _parse_client_label(request.user_agent),
            })

        had_stale_sessions = count_user_active_sessions(u) > 0
        dev_label = _parse_client_label(request.user_agent)
        if had_stale_sessions and user_two_factor_enabled(user_data):
            revoke_all_user_sessions(u)
            record_security_event(u, 'offline_2fa_recovery', ip=ip, label=dev_label)
        elif user_data.get('ips') and ip not in user_data.get('ips', []):
            record_security_event(u, 'new_login', ip=ip, label=dev_label)
        record_user_ip(u, ip)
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
    return jsonify({
        "status": "error",
        "code": "invalid_credentials",
        "msg": "Неверный логин или пароль. Попробуйте создать аккаунт или проверьте данные.",
    }), 401


@app.route('/register', methods=['POST'])
@optional_limit("15 per minute")
def register():
    if is_login_only_mode():
        return jsonify({"status": "error", "code": "reg_disabled", "msg": "Регистрация не нужна: просто войдите по логину"}), 400

    ip = get_real_ip()
    now = time.time()

    fl = _failed_login_get(ip)
    if fl and fl.get('lock_until', 0) > now:
        time_left = int(fl['lock_until'] - now)
        return jsonify({"status": "error", "code": "ip_locked", "msg": f"Слишком много неудачных попыток. Попробуйте через {time_left} сек."}), 429

    data = request.json or {}
    u = (data.get('username') or '').strip()
    p = data.get('password') or ''
    inv = (data.get('invite') or '').strip()

    if not u or not p or not inv:
        return jsonify({"status": "error", "code": "missing_fields", "msg": "Заполните все поля"}), 400

    if not validate_auth_username(u):
        return jsonify({
            "status": "error",
            "code": "username_chars",
            "msg": f"Логин: до {USERNAME_MAX_LEN} символов — латиница, кириллица, цифры и -_!@#%",
        }), 400
    ok_pwd, pwd_msg, _pwd_lvl = validate_password_strength(p, username=u)
    if not ok_pwd:
        return jsonify({"status": "error", "code": "weak_password", "msg": pwd_msg}), 400

    if not re.match(USER_REGEX, u):
        return jsonify({"status": "error", "code": "username_chars", "msg": "Недопустимые символы в логине"}), 400

    if is_reserved_username_or_lookalike(u):
        return jsonify({"status": "error", "code": "username_reserved", "msg": "Это имя пользователя зарезервировано системой"}), 400

    invites_pre = load_db(INVITES_FILE, [])
    if inv not in invites_pre:
        with db_lock:
            rfl = _failed_login_get(ip) or {"attempts": 0, "lock_until": 0, "last_attempt": now}
            rfl['attempts'] = int(rfl.get('attempts', 0)) + 1
            rfl['last_attempt'] = now
            if rfl['attempts'] >= 5:
                rfl['lock_until'] = now + 300
                app.logger.warning(f"IP {ip} blocked due to invalid invites.")
            _failed_login_set(ip, rfl)
        time.sleep(1.0 + (secrets.randbelow(10) / 10.0))
        return jsonify({
            "status": "error",
            "code": "invite_invalid",
            "msg": "Код приглашения недействителен или уже использован.",
        }), 403

    pwd_hashed = argon2_hash_polite(p)

    with db_lock:
        invites = load_db(INVITES_FILE, [])
        if inv not in invites:
            return jsonify({
                "status": "error",
                "code": "invite_invalid",
                "msg": "Код приглашения недействителен или уже использован.",
            }), 403

        users = load_db(USERS_FILE, {})
        existing_canon = resolve_username_case(u, users)
        claiming_passwordless = False
        existing_rec = {}
        if existing_canon in users:
            existing_rec = users.get(existing_canon)
            if isinstance(existing_rec, dict) and not existing_rec.get('banned', False) and not (existing_rec.get('password') or '').strip():
                claiming_passwordless = True
            else:
                return jsonify({
                    "status": "error",
                    "code": "username_taken",
                    "msg": "Это имя уже занято — войдите в существующий аккаунт или выберите другой логин.",
                }), 409
        if not claiming_passwordless:
            similar_user = find_similar_existing_username(u, users)
            if similar_user:
                return jsonify({
                    "status": "error",
                    "code": "username_similar",
                    "msg": "Это имя слишком похоже на уже существующего пользователя — выберите более уникальное имя.",
                }), 409
        target_u = existing_canon if claiming_passwordless else u
        if claiming_passwordless:
            rec = dict(existing_rec)
            rec["password"] = pwd_hashed
            rec["banned"] = bool(rec.get("banned", False))
            rec["ban_reason"] = rec.get("ban_reason", "")
            rec["muted_until"] = rec.get("muted_until", 0)
            rec["mute_reason"] = rec.get("mute_reason", "")
            rec["is_admin"] = bool(rec.get("is_admin", False))
            rec["two_factor"] = True
            users[target_u] = rec
        else:
            users[target_u] = {
                "password": pwd_hashed,
                "banned": False,
                "ban_reason": "",
                "muted_until": 0,
                "mute_reason": "",
                "is_admin": False,
            }
        u = target_u
        save_db(USERS_FILE, users)

        invites.remove(inv)
        save_db(INVITES_FILE, invites)

    if claiming_passwordless:
        revoke_all_user_sessions(u)
    _failed_login_pop(ip)
    record_user_ip(u, ip)

    session.permanent = True
    _start_user_session(u)
    sse_manager.notify_all()
    return auth_success_response()


@app.route('/api/file/comments/<path:file_id>')
@login_required
def file_comments(file_id):
    try:
        offset = max(0, int(request.args.get('offset', 0)))
    except Exception:
        offset = 0
    try:
        limit = int(request.args.get('limit', 20))
    except Exception:
        limit = 20
    limit = min(max(limit, 1), MAX_COMMENTS_PAGE)
    sort_dir = (request.args.get('sort') or 'asc').strip().lower()

    with db_lock:
        meta = load_db(META_FILE, {})
        users_db = load_db(USERS_FILE, {})

    if file_id not in meta:
        return jsonify({"total": 0, "comments": []})
    if not user_can_access_upload(meta[file_id], session['user'], users_db):
        return jsonify({"total": 0, "comments": []})

    comments = meta[file_id].get('comments', [])
    total = len(comments)
    indexed = list(enumerate(comments))
    if sort_dir == 'desc':
        indexed.reverse()
    viewer = session['user']
    slice_comments = []
    for orig_idx, c in indexed[offset: offset + limit]:
        row = comment_row_for_api(c, viewer, users_db)
        row['idx'] = orig_idx
        slice_comments.append(row)

    return jsonify({"total": total, "comments": slice_comments})

@app.route('/logout', methods=['POST'])
@login_required
def logout():
    user = session.get('user')
    sid = session.get('sid')
    cookie_sid = _current_flask_session_cookie_id()
    if user:
        with _global_call_lock:
            had_call = _global_call_participants.pop(user, None) is not None
        if had_call:
            broadcast_global_call_state()
        remove_user_presence(user)
        broadcast_presence_sse(force=True)
        if sid:
            revoke_user_session(user, sid, skip_cookie_sid=cookie_sid)
    session.clear()
    return jsonify({"status": "ok"})


@app.route('/login/2fa', methods=['POST'])
@always_limit("15 per minute")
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

    users = load_db(USERS_FILE, {})
    if username not in users or users[username].get('banned'):
        _drop_login_challenge(challenge_id, username)
        session.clear()
        return jsonify({'status': 'error', 'msg': 'Доступ запрещён'}), 403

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
    if is_login_only_mode():
        return redirect(url_for('index'))
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    if 'user' not in session:
        return redirect(url_for('index'))
    users = load_db(USERS_FILE, {})
    if session['user'] not in users or users[session['user']].get('banned'):
        session.clear()
        return redirect(url_for('index'))
    if not users[session['user']].get('password') or session.get('login_mode') == 'login':
        session.clear()
        return redirect(url_for('index'))
    return render_template('security.html')


@app.route('/api/security/sessions', methods=['GET'])
@login_required
def api_security_sessions():
    me = session['user']
    rec = load_db(USERS_FILE, {}).get(me, {})
    mode = get_auth_mode()
    st = get_security_unread_status(me)
    read_ts = st['read_ts']
    raw_alerts = list_security_events(me)
    alerts = [
        {**ev, 'unread': float(ev.get('ts') or 0) > read_ts}
        for ev in raw_alerts
    ]
    return jsonify({
        'auth_mode': mode,
        'username': me,
        'is_admin': user_is_admin(me),
        'no_registration': mode == 'login',
        'hub': build_hub_identity(),
        'has_password': bool(rec.get('password')),
        'sessions': list_user_sessions(me, session.get('sid')),
        'trusted_devices': list_trusted_devices(me),
        'two_factor': False if mode == 'login' else user_two_factor_enabled(rec),
        'alerts': alerts,
        'unread': st['unread'],
        'security_read_ts': read_ts,
        'offline_grace_hours': round(TWOFA_OFFLINE_GRACE_SEC / 3600, 1),
    })


@app.route('/api/security/unread', methods=['GET'])
@login_required
def api_security_unread():
    return jsonify(get_security_unread_status(session['user']))


@app.route('/api/security/alerts/read', methods=['POST'])
@login_required
def api_security_alerts_read():
    st = mark_security_alerts_read(session['user'])
    return jsonify({'status': 'ok', **st})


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
    if is_login_only_mode():
        return jsonify({'status': 'error', 'msg': 'Пароли отключены в режиме входа по логину'}), 400
    data = request.json or {}
    old_p = data.get('old_password') if data.get('old_password') is not None else ''
    new_p = data.get('new_password') if data.get('new_password') is not None else ''
    confirm_p = data.get('confirm_password') if data.get('confirm_password') is not None else ''
    me = session['user']
    with db_lock:
        users = load_db(USERS_FILE, {})
        rec = users.get(me)
        if not rec:
            return jsonify({'status': 'error', 'msg': 'Not found'}), 404
        stored_pwd = rec.get('password') or ''
        if stored_pwd:
            if old_p == '' or new_p == '' or confirm_p == '':
                return jsonify({'status': 'error', 'msg': 'Заполните все поля'}), 400
            if old_p == new_p:
                return jsonify({'status': 'error', 'msg': 'Новый пароль должен отличаться от текущего'}), 400
            try:
                ph.verify(stored_pwd, old_p)
            except Exception:
                return jsonify({'status': 'error', 'msg': 'Неверный текущий пароль'}), 403
        else:
            if new_p == '' or confirm_p == '':
                return jsonify({'status': 'error', 'msg': 'Заполните новый пароль'}), 400
    if new_p != confirm_p:
        return jsonify({'status': 'error', 'msg': 'Новые пароли не совпадают'}), 400
    ok_pwd, pwd_msg, _pwd_lvl = validate_password_strength(new_p, username=me)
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
    record_security_event(me, 'password_changed', ip=get_real_ip(), label=_parse_client_label(request.user_agent))
    return jsonify({
        'status': 'ok',
        'shared_vault': True,
        'vault_hint': None,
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
        raw_notebooks = load_db(NOTEBOOKS_FILE, [])
        raw_notes = [
            n for n in load_db(NOTES_FILE, [])
            if user_can_access_note(n, user, users_db, notebooks_db=raw_notebooks)
        ]

    ghost_paths = [os.path.normpath(x.get('path')) for x in ghost_bin if x.get('path')]

    for file_key, file_data in raw_meta.items():
        if str(file_key).startswith('note:') or (isinstance(file_data, dict) and file_data.get('chat_ephemeral')):
            continue
        if not user_can_access_upload(file_data, user, users_db):
            continue
        decrypted_meta[file_key] = {
            "desc_date": "",
            "desc": "",
            "comments": [],
            "original_name": file_key,
            "owner": file_data.get('owner') or 'shared',
            "legacy": bool(file_data.get('legacy', not file_data.get('e2ee'))),
            "can_modify": user_can_modify_upload(file_data, user, users_db),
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
                if not fm_raw or fm_raw.get('chat_ephemeral') or not user_can_access_upload(fm_raw, user, users_db):
                    continue
                fm_raw = raw_meta.get(f, {}) or {}
                row = build_client_file_row(f, fm_raw, user, users_db)
                if row:
                    row['comments_count'] = len(decrypted_meta.get(f, {}).get('comments', []))
                    row['preview_slug'] = make_preview_slug('f', f)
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
        decrypted_note['preview_slug'] = make_preview_slug('n', note.get('id'))
        user_notes.append(decrypted_note)

    files_list.sort(key=lambda x: x['mtime_raw'], reverse=True)
    files_total = len(files_list)
    files_has_more = files_offset + files_limit < files_total
    files_page = files_list[files_offset: files_offset + files_limit]

    user_notes.reverse()
    notes_total = len(user_notes)
    notes_has_more = notes_offset + notes_limit < notes_total
    notes_page = user_notes[notes_offset: notes_offset + notes_limit]

    notebooks_out = []
    for nb in raw_notebooks:
        if not user_can_access_notebook(nb, user, users_db, notebooks_db=raw_notebooks):
            continue
        is_priv = bool(nb.get("is_private"))
        is_nb_owner = user_owns_notebook(nb, user, users_db)
        out = {
            "id": nb.get("id"),
            "owner": nb.get("owner") or "shared",
            "parent_id": nb.get("parent_id") or None,
            "name": "[?]",
            "is_private": is_priv,
            "allowed_users": list(nb.get("allowed_users") or []) if is_nb_owner else [],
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

    chat_unreads, chat_unread_total = compute_user_unread_summary(user, users_db=users_db)

    return jsonify({
        "user": session['user'].upper(),
        "is_admin": user_is_admin(user, users_db),
        "admin_users": [u for u, r in users_db.items() if r.get('is_admin')],
        "hub": build_hub_identity(),
        "storage": get_user_quota_info(user, users_db=users_db, meta_db=raw_meta, notes_db=raw_notes),
        "chat_unread_total": chat_unread_total,
        "chat_unreads": chat_unreads,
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
@optional_limit("1200 per minute")
def upload():
    if get_usable_disk_free_bytes(UPLOAD_DIR) <= 0:
        return jsonify({"status": "error", "msg": "Критически мало места на диске сервера"}), 507

    if 'file' not in request.files:
        return jsonify({"status": "error"}), 400
    f = request.files['file']

    encrypted = request.form.get('encrypted') == '1'
    chat_ephemeral = request.form.get('chat_ephemeral') == '1'
    if is_e2ee_required() and not encrypted:
        return jsonify({"status": "error", "msg": "Сервер принимает только E2E-зашифрованные файлы"}), 400

    try:
        chunk_index = int(request.form.get('chunkIndex', 0))
        total_chunks = int(request.form.get('totalChunks', 1))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "msg": "Invalid chunk parameters"}), 400

    param_err = validate_upload_params(chunk_index, total_chunks, encrypted)
    if param_err:
        return jsonify({"status": "error", "msg": param_err}), 400

    original_full_name = request.form.get('fileName')
    if not original_full_name:
        original_full_name = os.path.basename(f.filename) if f.filename else "unnamed_file"
    base_name, ext = os.path.splitext(original_full_name)

    if not encrypted:
        fn_err = validate_safe_upload_filename(original_full_name)
        if fn_err:
            return jsonify({"status": "error", "msg": fn_err}), 400

    try:
        declared_size = max(0, int(request.form.get('fileSize', 0) or 0))
    except (TypeError, ValueError):
        declared_size = 0

    _, avail_ram_now = get_system_memory_info()
    min_ram_headroom = max(256 * 1024 * 1024, min(CHUNK_SIZE_BYTES * 2, 384 * 1024 * 1024))
    if avail_ram_now > 0 and avail_ram_now < min_ram_headroom and upload_chunks_inflight > 1:
        return jsonify({"status": "error", "msg": "ОЗУ сервера временно перегружено, авто-повтор чанка...", "retry_after_ms": 500}), 429

    chunk_bytes = f.read(MAX_CHUNK_BODY_BYTES + 1)
    if len(chunk_bytes) > MAX_CHUNK_BODY_BYTES:
        return jsonify({"status": "error", "msg": "Размер чанка превышает лимит"}), 413

    min_expected_total = max(declared_size, (max(1, total_chunks) - 1) * chunk_stride(encrypted) + len(chunk_bytes))

    if chunk_index == 0 and not encrypted:
        if total_chunks == 1:
            mem_err = inspect_bytes_security_in_memory(chunk_bytes, original_full_name)
            if mem_err:
                return jsonify({"status": "error", "msg": mem_err}), 400
        else:
            head_b = chunk_bytes[:65536]
            tail_b = chunk_bytes[-262144:] if len(chunk_bytes) > 65536 else b''
            early_err = _check_sfx_or_polyglot(head_b, tail_b, original_full_name)
            if early_err:
                return jsonify({"status": "error", "msg": early_err}), 400

    upload_id = request.form.get('uploadId', '')
    if not upload_id or not re.match(r'^[a-zA-Z0-9_\-]+$', upload_id):
        upload_id = f"up_{uuid.uuid4().hex}"

    temp_path = upload_part_path(upload_id, 'uploads')
    if not temp_path:
        abort(403)

    already_disk = os.path.getsize(temp_path) if os.path.isfile(temp_path) else 0
    if chat_ephemeral:
        usable_ephem = get_usable_disk_free_bytes(target_dir=UPLOAD_DIR)
        need_ephem = max(0, min_expected_total - already_disk)
        ok_space = usable_ephem > 0 and need_ephem <= usable_ephem
        sp_code = 200 if ok_space else 413
        sp_msg = '' if ok_space else f"Недостаточно места на сервере: требуется {_format_bytes_human(min_expected_total)}, свободно {_format_bytes_human(usable_ephem)}"
    else:
        ok_space, sp_code, sp_msg = check_upload_storage_allowance(session['user'], min_expected_total, already_written=already_disk, target_dir=UPLOAD_DIR)
    if not ok_space:
        if os.path.isfile(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
        delete_upload_state(upload_id)
        return jsonify({"status": "error", "msg": sp_msg}), sp_code

    if not track_upload_session(session['user'], upload_id):
        return jsonify({"status": "error", "msg": "Слишком много одновременных загрузок"}), 429

    if not acquire_upload_chunk_slot():
        return jsonify({"status": "error", "msg": "Сервер перегружен, повторите через секунду", "retry": True}), 503

    part_lock = get_upload_part_lock(upload_id)
    use_part_mask = not encrypted

    try:
        with part_lock:
            state = load_upload_state(upload_id)
            if state and state.get('owner') != session['user']:
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if state and recover_completed_upload_state(state):
                return upload_complete_response(state, duplicate=True)
            if not state:
                state = {
                    'upload_id': upload_id,
                    'owner': session['user'],
                    'total_chunks': total_chunks,
                    'file_size': declared_size,
                    'encrypted': encrypted,
                    'masked': use_part_mask,
                    'kind': 'uploads',
                    'chat_ephemeral': chat_ephemeral,
                    'received': [],
                }
                if encrypted:
                    _merge_upload_e2ee_meta(state)
                save_upload_state(state)
            elif total_chunks != int(state.get('total_chunks') or total_chunks):
                return jsonify({"status": "error", "msg": "total_chunks mismatch"}), 400
            use_part_mask = bool(state.get('masked')) if ('masked' in state) else (not encrypted)
            received_set = set(
                int(x) for x in state.get('received', []) if str(x).isdigit() or isinstance(x, int)
            )
            if chunk_index in received_set:
                if state.get('complete') and state.get('file_id'):
                    return upload_complete_response(state, duplicate=True)
                return jsonify({"status": "ok", "duplicate": True})

        chunk_offset = chunk_index * chunk_stride(encrypted)
        write_upload_chunk_bytes_at(temp_path, chunk_offset, chunk_bytes, masked=use_part_mask)

        with part_lock:
            state = load_upload_state(upload_id)
            if not state:
                if os.path.isfile(temp_path):
                    state = {
                        'upload_id': upload_id,
                        'owner': session['user'],
                        'total_chunks': total_chunks,
                        'file_size': declared_size,
                        'encrypted': encrypted,
                        'masked': use_part_mask,
                        'kind': 'uploads',
                        'received': [],
                    }
                    if encrypted:
                        _merge_upload_e2ee_meta(state)
                    save_upload_state(state)
                else:
                    return jsonify({"status": "error", "msg": "upload state lost", "retry": True}), 500
            received_set = merge_upload_received(state, chunk_index)
            if declared_size > 0:
                state['file_size'] = declared_size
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

            e2ee_meta_finalize = None
            if encrypted:
                e2ee_meta_finalize = _merge_upload_e2ee_meta(state)
                if not _e2ee_meta_complete(e2ee_meta_finalize):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
                    delete_upload_state(upload_id)
                    return jsonify({
                        "status": "error",
                        "msg": "Не сохранены ключи E2E — повторите загрузку",
                        "retry": True,
                    }), 400

            file_size = int(state.get('file_size') or 0)
            cur_disk_sz = os.path.getsize(temp_path) if os.path.isfile(temp_path) else 0
            if encrypted and e2ee_meta_finalize and e2ee_meta_finalize.get('plain_size') is not None:
                p_sz = max(0, int(e2ee_meta_finalize.get('plain_size') or 0))
                c_sz = max(1, int(e2ee_meta_finalize.get('chunk_size') or CHUNK_SIZE_BYTES))
                sl_sz = _e2e_slot_size(e2ee_meta_finalize)
                last_pt = max(0, p_sz - (total_need - 1) * c_sz)
                exact_enc_sz = (total_need - 1) * sl_sz + last_pt + E2EE_SLOT_OVERHEAD
                file_size = exact_enc_sz
                state['file_size'] = file_size
            if 0 < file_size < cur_disk_sz:
                with open(temp_path, 'r+b') as out_file:
                    out_file.truncate(file_size)

            check_disp_name = (
                (decrypt_e2e_display_name(e2ee_meta_finalize) or original_full_name)
                if (encrypted and SHARED_VAULT and e2ee_meta_finalize)
                else original_full_name
            )
            if use_part_mask and not encrypted:
                if total_need > 1:
                    eff_sz = file_size if file_size > 0 else os.path.getsize(temp_path)
                    with open_masked_part_reader(temp_path, size_limit=eff_sz) as mstream:
                        sec_err = inspect_stream_security(mstream, eff_sz, check_disp_name)
                else:
                    sec_err = None
            else:
                sec_err = inspect_uploaded_file_security(temp_path, check_disp_name, encrypted=encrypted, e2ee_meta=e2ee_meta_finalize)
            if sec_err:
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
                delete_upload_state(upload_id)
                with user_upload_sessions_lock:
                    user_upload_sessions.get(session['user'], {}).pop(upload_id, None)
                return jsonify({"status": "error", "msg": sec_err}), 400

            if use_part_mask:
                unmask_part_file_inplace(temp_path)
                state['masked'] = False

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
                elif not is_e2ee_required():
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
                    schedule_media_dimensions_probe(file_id, final_path, ext_hint=ext.lower())
                    if not meta[file_id].get('media_duration_sec'):
                        schedule_audio_duration_probe(file_id, final_path)
                else:
                    return jsonify({"status": "error", "msg": "Только E2E-загрузка"}), 400
                if chat_ephemeral or state.get('chat_ephemeral'):
                    meta[file_id]['chat_ephemeral'] = True
                    meta[file_id]['expires_at'] = time.time() + CHAT_FILE_TTL_SEC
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
        if folder == 'notes':
            np = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, name)))
            if not is_safe_path(NOTES_IMG_DIR, np) or not os.path.isfile(np) or not user_can_access_note_file(name, session.get('user')):
                return jsonify({"status": "error", "code": "file_missing_or_expired"}), 404
            nfm = load_db(META_FILE, {}).get(f'note:{name}')
            out_n = {"e2ee": False, "token": token}
            if isinstance(nfm, dict) and nfm.get('chat_ephemeral'):
                out_n['chat_ephemeral'] = True
                out_n['expires_at'] = nfm.get('expires_at')
            return jsonify(out_n)
        return jsonify({"e2ee": False, "token": token})
    fm = load_db(META_FILE, {}).get(name)
    if not fm or not user_can_access_upload(fm, session.get('user')):
        return jsonify({"status": "error", "code": "file_missing_or_expired"}), 404
    path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, name)))
    if not is_safe_path(UPLOAD_DIR, path) or not os.path.isfile(path):
        return jsonify({"status": "error", "code": "file_missing_or_expired"}), 404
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
    if fm.get('chat_ephemeral'):
        out['chat_ephemeral'] = True
        out['expires_at'] = fm.get('expires_at')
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


def _compute_upload_sha256_and_size(file_id, fm, path):
    is_e2ee = bool(fm and fm.get('e2ee'))
    if is_e2ee:
        if not SHARED_VAULT:
            return None, None
        meta = fm.get('e2ee_meta') or {}
        if not _e2ee_meta_complete(meta):
            return None, None
        sz = _e2e_plain_size(meta, path)
        if sz < 0 or sz > VT_MAX_FILE_BYTES:
            return None, sz
        h = hashlib.sha256()
        for chunk in stream_decrypted_e2e_file(path, meta):
            h.update(chunk)
        return h.hexdigest(), sz
    sz = os.path.getsize(path)
    if sz > VT_MAX_FILE_BYTES:
        return None, sz
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest(), sz


def _get_or_cache_file_sha256(file_id):
    with db_lock:
        meta = load_db(META_FILE, {})
        fm = meta.get(file_id)
    if not fm or not user_can_access_upload(fm, session.get('user')):
        return None, None, None
    path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, file_id)))
    if not is_safe_path(UPLOAD_DIR, path) or not os.path.isfile(path):
        return None, None, None
    cached_sha = fm.get('sha256')
    cached_sz = fm.get('plain_size_cached')
    if cached_sha and cached_sz is not None:
        return cached_sha, int(cached_sz), fm
    sha, sz = _compute_upload_sha256_and_size(file_id, fm, path)
    if sha and sz is not None:
        with db_lock:
            meta2 = load_db(META_FILE, {})
            if file_id in meta2:
                meta2[file_id]['sha256'] = sha
                meta2[file_id]['plain_size_cached'] = int(sz)
                save_db(META_FILE, meta2)
    return sha, sz, fm


def _normalize_vt_stats(stats_dict, sha256_hex):
    s = stats_dict or {}
    mal = int(s.get('malicious') or 0)
    susp = int(s.get('suspicious') or 0)
    harm = int(s.get('harmless') or 0)
    undet = int(s.get('undetected') or 0)
    positives = mal + susp
    total = positives + harm + undet
    return {
        'malicious': mal,
        'suspicious': susp,
        'harmless': harm,
        'undetected': undet,
        'positives': positives,
        'total': total,
        'sha256': sha256_hex,
        'gui_url': f'https://www.virustotal.com/gui/file/{sha256_hex}',
        'scanned_at': int(time.time()),
    }


def _vt_api_key():
    return (os.getenv('VIRUSTOTAL_API_KEY') or '').strip()


def _resolve_vt_target(file_id=None, token=None):
    user = session.get('user')
    if token:
        try:
            raw = resolve_file_token(token)
            folder, name = raw.split(':', 1)
        except Exception:
            return None
        if folder == 'uploads':
            with db_lock:
                fm = load_db(META_FILE, {}).get(name)
            if not fm or not user_can_access_upload(fm, user):
                return None
            path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, name)))
            if not is_safe_path(UPLOAD_DIR, path) or not os.path.isfile(path):
                return None
            disp = os.path.basename(resolve_upload_file_display_name(fm, name) or 'file.bin')
            sha, sz, fm_upd = _get_or_cache_file_sha256(name)
            return {'folder': 'uploads', 'id': name, 'path': path, 'fm': fm_upd or fm, 'display_name': disp, 'sha256': sha, 'size_bytes': sz}
        if folder == 'notes':
            if not user_can_access_note_file(name, user):
                return None
            path = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, name)))
            if not is_safe_path(NOTES_IMG_DIR, path) or not os.path.isfile(path):
                return None
            sz = os.path.getsize(path)
            sha = None
            if sz <= VT_MAX_FILE_BYTES:
                h = hashlib.sha256()
                with open(path, 'rb') as fh:
                    while True:
                        ch = fh.read(1048576)
                        if not ch:
                            break
                        h.update(ch)
                sha = h.hexdigest()
            disp = os.path.basename(request.args.get('name') or name or 'attachment.bin')
            return {'folder': 'notes', 'id': name, 'path': path, 'fm': {'legacy': True}, 'display_name': disp, 'sha256': sha, 'size_bytes': sz}
        return None

    if not file_id:
        return None
    sha, sz, fm = _get_or_cache_file_sha256(file_id)
    if fm is None:
        return None
    path = os.path.normpath(os.path.abspath(os.path.join(UPLOAD_DIR, file_id)))
    if not is_safe_path(UPLOAD_DIR, path) or not os.path.isfile(path):
        return None
    disp = os.path.basename(resolve_upload_file_display_name(fm, file_id) or 'file.bin')
    return {'folder': 'uploads', 'id': file_id, 'path': path, 'fm': fm, 'display_name': disp, 'sha256': sha, 'size_bytes': sz}


_vt_local_mem_cache = {}


def _vt_local_deep_scan(target_info):
    sha = target_info.get('sha256') or ''
    if sha and sha in _vt_local_mem_cache:
        return _vt_local_mem_cache[sha]
    fm = target_info.get('fm') or {}
    is_enc = bool(fm.get('e2ee'))
    err = inspect_uploaded_file_security(
        target_info['path'],
        target_info.get('display_name') or 'file.bin',
        encrypted=is_enc,
        e2ee_meta=fm.get('e2ee_meta'),
    )
    res = {
        'positives': 1 if err else 0,
        'total': 8,
        'local_only': True,
        'sha256': sha,
        'detail': err or '',
        'scanned_at': int(time.time()),
    }
    if sha:
        if len(_vt_local_mem_cache) > 2048:
            _vt_local_mem_cache.clear()
        _vt_local_mem_cache[sha] = res
    return res


def _vt_info_response(target_info):
    if not target_info:
        return jsonify({'status': 'error', 'msg': 'Not found'}), 404
    sz = target_info.get('size_bytes')
    sha = target_info.get('sha256')
    if sz is not None and sz > VT_MAX_FILE_BYTES:
        return jsonify({
            'status': 'ok',
            'eligible': False,
            'reason': 'too_large',
            'size_bytes': int(sz),
            'max_bytes': VT_MAX_FILE_BYTES,
        })
    if not sha:
        return jsonify({'status': 'ok', 'eligible': False, 'reason': 'unavailable'})
    local_rep = _vt_local_deep_scan(target_info)
    vt_cache = load_db(VT_CACHE_FILE, {})
    cached_rep = vt_cache.get(sha)
    has_confirmed = bool(isinstance(cached_rep, dict) and cached_rep.get('total') and not cached_rep.get('local_only'))
    return jsonify({
        'status': 'ok',
        'eligible': True,
        'size_bytes': int(sz or 0),
        'max_bytes': VT_MAX_FILE_BYTES,
        'sha256': sha,
        'api_configured': bool(_vt_api_key()),
        'can_set_key': user_is_admin(session.get('user')),
        'vt_confirmed': has_confirmed,
        'gui_url': cached_rep.get('gui_url') if has_confirmed else None,
        'local_report': local_rep,
        'report': cached_rep if has_confirmed else None,
    })


def _vt_check_execute(target_info):
    import urllib.request
    import urllib.error
    if not target_info:
        return jsonify({'status': 'error', 'msg': 'Not found'}), 404
    sz = target_info.get('size_bytes')
    sha = target_info.get('sha256')
    if sz is not None and sz > VT_MAX_FILE_BYTES:
        return jsonify({'status': 'error', 'msg': 'Файл превышает лимит 200 МБ для VirusTotal'}), 413
    if not sha:
        return jsonify({'status': 'error', 'msg': 'Не удалось вычислить SHA-256 файла'}), 400

    local_rep = _vt_local_deep_scan(target_info)
    api_key = _vt_api_key()
    if not api_key:
        can_set = user_is_admin(session.get('user'))
        return jsonify({
            'status': 'need_api_key',
            'vt_confirmed': False,
            'api_configured': False,
            'can_set_key': can_set,
            'sha256': sha,
            'local_report': local_rep,
            'msg': 'Укажите ключ VirusTotal API для облачной проверки' if can_set else 'Облачная проверка VirusTotal пока недоступна',
        })

    gui_url = f'https://www.virustotal.com/gui/file/{sha}'
    vt_cache = load_db(VT_CACHE_FILE, {})
    body = request.get_json(silent=True) or {}
    force_refresh = bool(body.get('force'))
    if not force_refresh and sha in vt_cache and isinstance(vt_cache[sha], dict) and not vt_cache[sha].get('local_only'):
        return jsonify({
            'status': 'completed',
            'vt_confirmed': True,
            'report': vt_cache[sha],
            'sha256': sha,
            'gui_url': gui_url,
        })

    req_hash = urllib.request.Request(
        f'https://www.virustotal.com/api/v3/files/{sha}',
        headers={'x-apikey': api_key, 'Accept': 'application/json'},
        method='GET',
    )
    try:
        with urllib.request.urlopen(req_hash, timeout=12) as resp:
            doc = json.loads(resp.read().decode('utf-8'))
        attrs = ((doc.get('data') or {}).get('attributes') or {})
        rep = _normalize_vt_stats(attrs.get('last_analysis_stats'), sha)
        with db_lock:
            vc = load_db(VT_CACHE_FILE, {})
            vc[sha] = rep
            save_db(VT_CACHE_FILE, vc)
        return jsonify({'status': 'completed', 'vt_confirmed': True, 'report': rep, 'sha256': sha, 'gui_url': gui_url})
    except urllib.error.HTTPError as he:
        if he.code in (401, 403):
            return jsonify({'status': 'error', 'msg': 'Неверный или просроченный VIRUSTOTAL_API_KEY', 'can_set_key': user_is_admin(session.get('user')), 'local_report': local_rep}), 400
        if he.code != 404:
            return jsonify({'status': 'error', 'msg': f'Сервер VirusTotal вернул HTTP {he.code}', 'local_report': local_rep}), 502
    except Exception:
        return jsonify({'status': 'error', 'msg': 'Нет доступа к серверу VirusTotal (проверьте подключение к интернету)', 'local_report': local_rep}), 502

    path = target_info['path']
    fm = target_info.get('fm') or {}
    disp_name = target_info.get('display_name') or 'file.bin'
    if fm.get('e2ee'):
        file_bytes = decrypt_e2e_file_plain(path, fm.get('e2ee_meta') or {})
    else:
        with open(path, 'rb') as fh:
            file_bytes = fh.read(VT_MAX_FILE_BYTES + 1)
    if len(file_bytes) > VT_MAX_FILE_BYTES:
        return jsonify({'status': 'error', 'msg': 'Файл превышает 200 МБ'}), 413

    upload_target = 'https://www.virustotal.com/api/v3/files'
    if len(file_bytes) > 32 * 1024 * 1024:
        try:
            u_req = urllib.request.Request(
                'https://www.virustotal.com/api/v3/files/upload_url',
                headers={'x-apikey': api_key, 'Accept': 'application/json'},
                method='GET',
            )
            with urllib.request.urlopen(u_req, timeout=12) as u_resp:
                upload_target = json.loads(u_resp.read().decode('utf-8')).get('data') or upload_target
        except Exception:
            return jsonify({'status': 'error', 'msg': 'Не удалось получить URL загрузки для большого файла VirusTotal'}), 502

    boundary = f'----ZipZapperVT{secrets.token_hex(12)}'
    safe_fn = re.sub(r'["\r\n\\]', '_', disp_name)
    mp_head = (
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="file"; filename="{safe_fn}"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'
    ).encode('utf-8')
    mp_tail = f'\r\n--{boundary}--\r\n'.encode('utf-8')
    mp_body = mp_head + file_bytes + mp_tail

    up_req = urllib.request.Request(
        upload_target,
        data=mp_body,
        headers={
            'x-apikey': api_key,
            'Accept': 'application/json',
            'Content-Type': f'multipart/form-data; boundary={boundary}',
        },
        method='POST',
    )
    try:
        with urllib.request.urlopen(up_req, timeout=90) as up_resp:
            up_doc = json.loads(up_resp.read().decode('utf-8'))
        analysis_id = ((up_doc.get('data') or {}).get('id') or '').strip()
        return jsonify({'status': 'queued', 'vt_confirmed': False, 'analysis_id': analysis_id, 'sha256': sha})
    except Exception as exc:
        return jsonify({'status': 'error', 'msg': f'Ошибка отправки в VirusTotal: {exc}'}), 502


@app.route('/api/virustotal/info/<path:file_id>', methods=['GET'])
@login_required
@always_limit("60 per minute")
def api_vt_info(file_id):
    return _vt_info_response(_resolve_vt_target(file_id=file_id))


@app.route('/api/virustotal/token_info/<token>', methods=['GET'])
@login_required
@always_limit("60 per minute")
def api_vt_token_info(token):
    return _vt_info_response(_resolve_vt_target(token=token))


@app.route('/api/virustotal/check/<path:file_id>', methods=['POST'])
@login_required
@always_limit("15 per minute")
def api_vt_check(file_id):
    return _vt_check_execute(_resolve_vt_target(file_id=file_id))


@app.route('/api/virustotal/token_check/<token>', methods=['POST'])
@login_required
@always_limit("15 per minute")
def api_vt_token_check(token):
    return _vt_check_execute(_resolve_vt_target(token=token))


@app.route('/api/virustotal/set_key', methods=['POST'])
@login_required
@always_limit("10 per minute")
def api_vt_set_key():
    if not user_is_admin(session.get('user')):
        return jsonify({'status': 'error', 'msg': 'Forbidden'}), 403
    data = request.get_json(silent=True) or {}
    raw_k = str(data.get('api_key') or '').strip()
    if raw_k and not re.match(r'^[A-Za-z0-9_\-]{24,128}$', raw_k):
        return jsonify({'status': 'error', 'msg': 'Некорректный формат ключа API'}), 400
    os.environ['VIRUSTOTAL_API_KEY'] = raw_k
    _upsert_env_file('VIRUSTOTAL_API_KEY', raw_k)
    return jsonify({'status': 'ok', 'api_configured': bool(raw_k)})


@app.route('/api/virustotal/analysis/<string:analysis_id>', methods=['GET'])
@login_required
@always_limit("30 per minute")
def api_vt_analysis(analysis_id):
    import urllib.request
    api_key = _vt_api_key()
    sha = re.sub(r'[^0-9a-fA-F]', '', request.args.get('sha256') or '').lower()
    if not api_key or not re.match(r'^[A-Za-z0-9_\-=]{8,160}$', analysis_id):
        return jsonify({'status': 'error', 'msg': 'Invalid request'}), 400
    req_a = urllib.request.Request(
        f'https://www.virustotal.com/api/v3/analyses/{urllib.parse.quote(analysis_id, safe="")}',
        headers={'x-apikey': api_key, 'Accept': 'application/json'},
        method='GET',
    )
    try:
        with urllib.request.urlopen(req_a, timeout=12) as resp:
            doc = json.loads(resp.read().decode('utf-8'))
        attrs = ((doc.get('data') or {}).get('attributes') or {})
        st = attrs.get('status') or 'queued'
        if st != 'completed':
            return jsonify({'status': 'queued', 'vt_confirmed': False, 'vt_status': st, 'sha256': sha})
        rep = _normalize_vt_stats(attrs.get('stats'), sha)
        if sha and len(sha) == 64:
            with db_lock:
                vc = load_db(VT_CACHE_FILE, {})
                vc[sha] = rep
                save_db(VT_CACHE_FILE, vc)
        return jsonify({
            'status': 'completed',
            'vt_confirmed': True,
            'report': rep,
            'sha256': sha,
            'gui_url': rep.get('gui_url'),
        })
    except Exception:
        return jsonify({'status': 'error', 'msg': 'Ошибка опроса статуса VirusTotal'}), 502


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
                safe_inline_e2e = {'image/jpeg', 'image/png', 'image/gif', 'image/webp', 'video/mp4', 'video/webm', 'audio/mpeg', 'audio/wav', 'audio/ogg', 'text/plain'}
                low_dl = dl_name.lower()
                if not force_dl:
                    if mime == 'image/svg+xml' or low_dl.endswith(('.svg', '.svgz', '.html', '.htm', '.xhtml', '.xml', '.mhtml', '.hta')):
                        mime = 'text/plain; charset=utf-8'
                    elif mime == 'text/plain' or low_dl.endswith(('.txt', '.md', '.json', '.csv', '.log', '.py', '.js', '.ts', '.css', '.yml', '.yaml', '.ini', '.cfg', '.sh', '.bat')):
                        mime = 'text/plain; charset=utf-8'
                    elif mime not in safe_inline_e2e and not (mime.startswith('video/') or mime.startswith('audio/')):
                        force_dl = True
                csp_val = "default-src 'none'; media-src 'self' blob:; img-src 'self' data: blob:; style-src 'unsafe-inline'; sandbox"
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
                    resp.headers['X-Content-Type-Options'] = 'nosniff'
                    resp.headers['Content-Security-Policy'] = csp_val
                    return resp
                try:
                    if plain_size == 0:
                        r0 = send_file(
                            io.BytesIO(b''),
                            mimetype=mime,
                            as_attachment=force_dl,
                            download_name=dl_name if force_dl else None,
                        )
                        r0.headers['X-Content-Type-Options'] = 'nosniff'
                        r0.headers['Content-Security-Policy'] = csp_val
                        return r0
                    range_hdr = request.headers.get('Range')
                    want_full_inline = (
                        not range_hdr
                        and plain_size > 0
                        and plain_size <= E2EE_PREVIEW_FULL_MAX_BYTES
                        and (force_dl or preview_full)
                    )
                    if want_full_inline:
                        plain = decrypt_e2e_file_plain(path, e2ee_meta_stream)
                        rf = send_file(
                            io.BytesIO(plain),
                            mimetype=mime,
                            as_attachment=force_dl,
                            download_name=dl_name if force_dl else None,
                        )
                        rf.headers['X-Content-Type-Options'] = 'nosniff'
                        rf.headers['Content-Security-Policy'] = csp_val
                        return rf
                    if force_dl and not range_hdr:
                        safe_dl = urllib.parse.quote(dl_name.encode('utf-8'))
                        return Response(
                            stream_decrypted_e2e_file(path, e2ee_meta_stream),
                            mimetype=mime,
                            headers={
                                'Content-Length': str(plain_size),
                                'Content-Disposition': f"attachment; filename*=UTF-8''{safe_dl}",
                                'Cache-Control': 'no-cache',
                                'X-Content-Type-Options': 'nosniff',
                                'Content-Security-Policy': csp_val,
                            },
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
                    resp.headers['X-Content-Type-Options'] = 'nosniff'
                    resp.headers['Content-Security-Policy'] = csp_val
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

        safe_inline_mimes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'video/mp4', 'video/webm', 'audio/mpeg', 'audio/wav', 'audio/ogg', 'text/plain']
        force_download = bool(request.args.get('dl'))
        low_dl_plain = dl_name.lower()

        if not force_download and low_dl_plain.endswith(('.txt', '.md', '.json', '.csv', '.log', '.py', '.js', '.ts', '.html', '.htm', '.xhtml', '.xml', '.css', '.yml', '.yaml', '.ini', '.cfg', '.sh', '.bat')):
            mime = 'text/plain; charset=utf-8'
        elif mime not in safe_inline_mimes and not (mime.startswith('video/') or mime.startswith('audio/')):
            force_download = True
        if mime == 'image/svg+xml' or low_dl_plain.endswith(('.svg', '.svgz')):
            force_download = True

        response = send_file(path, mimetype=mime, as_attachment=force_download, download_name=dl_name, conditional=True)
        response.headers['Accept-Ranges'] = 'bytes'
        response.headers['Cache-Control'] = 'no-cache'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = "default-src 'none'; media-src 'self' blob:; img-src 'self' data: blob:; style-src 'unsafe-inline'; sandbox"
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


NESTED_ARCHIVE_EXTS = frozenset({
    '.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.bz2', '.tbz2', '.xz', '.txz',
    '.zst', '.tzst', '.cab', '.iso', '.arj', '.lzh', '.ace', '.lzma', '.cpio', '.sfx',
})
DANGEROUS_UPLOAD_EXTS = frozenset({
    '.sfx', '.scr', '.pif', '.hta', '.cpl', '.msc', '.scf', '.lnk',
    '.vbs', '.vbe', '.wsf', '.wsh', '.bat', '.cmd', '.com', '.ps1', '.reg', '.inf',
})
EXECUTABLE_EXTS = frozenset({
    '.exe', '.dll', '.sys', '.msi', '.bin', '.so', '.dylib', '.appimage', '.out', '.elf',
})
BIDI_CONTROL_CHARS = frozenset('\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\x00')
MAX_ARCHIVE_ENTRIES = int(os.getenv('MAX_ARCHIVE_ENTRIES', '10000'))
MAX_ARCHIVE_UNCOMPRESSED_BYTES = int(os.getenv('MAX_ARCHIVE_UNCOMPRESSED_BYTES', str(4 * 1024 * 1024 * 1024)))
MAX_ARCHIVE_RATIO = int(os.getenv('MAX_ARCHIVE_RATIO', '100'))


def _has_archive_magic(sig8):
    if not sig8 or len(sig8) < 4:
        return False
    if sig8[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08', b'Rar!', b'MSCF', b'(\xb5/\xfd'):
        return True
    if len(sig8) >= 6 and sig8[:6] in (b'7z\xbc\xaf\x27\x1c', b'\xfd7zXZ\x00'):
        return True
    if sig8[:3] == b'BZh' or sig8[:2] == b'\x1f\x8b':
        return True
    return False


def _has_executable_magic(head):
    if not head or len(head) < 4:
        return False
    if head[:2] == b'MZ':
        return True
    if head[:4] in (b'\x7fELF', b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe'):
        return True
    return False


def _is_nested_archive_entry_name(entry_name):
    low = str(entry_name or '').lower().strip().rstrip('/')
    if not low:
        return False
    for comp in ('.tar.gz', '.tar.bz2', '.tar.xz', '.tar.zst'):
        if low.endswith(comp):
            return True
    ext = os.path.splitext(low)[1]
    return ext in NESTED_ARCHIVE_EXTS


def validate_safe_upload_filename(filename):
    s = str(filename or '').strip()
    if not s:
        return 'Пустое имя файла'
    if any(ch in BIDI_CONTROL_CHARS or ord(ch) < 32 for ch in s):
        return 'Заблокирована маскировка имени файла (управляющие/RLO-символы)'
    if os.getenv('ALLOW_DANGEROUS_EXT', '0').strip().lower() in ('1', 'true', 'yes'):
        return None
    base = os.path.basename(s).strip().rstrip('. ')
    low = base.lower()
    ext = os.path.splitext(low)[1]
    if ext in DANGEROUS_UPLOAD_EXTS:
        return f'Запрещён потенциально опасный исполняемый/скриптовый формат ({ext})'
    parts = [p for p in low.split('.') if p]
    if len(parts) >= 3:
        last_ext = '.' + parts[-1]
        prev_ext = '.' + parts[-2]
        safe_doc_media = {'.jpg', '.jpeg', '.png', '.gif', '.webp', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.txt', '.mp4', '.mp3', '.zip', '.rar', '.7z'}
        if (last_ext in EXECUTABLE_EXTS or last_ext in DANGEROUS_UPLOAD_EXTS) and prev_ext in safe_doc_media:
            return f'Заблокирована двойная маскировка расширения ({prev_ext}{last_ext})'
    return None


def _check_sfx_or_polyglot(head_bytes, tail_bytes, display_name):
    low_name = str(display_name or '').lower()
    ext = archive_ext_from_filename(low_name) or os.path.splitext(low_name)[1]
    allow_danger = os.getenv('ALLOW_DANGEROUS_EXT', '0').strip().lower() in ('1', 'true', 'yes')
    window = head_bytes + (b'\n' + tail_bytes if tail_bytes else b'')

    is_exec_hdr = _has_executable_magic(head_bytes)
    is_script_hdr = head_bytes[:2] == b'#!' or head_bytes[:128].lstrip().lower().startswith((b'@echo', b'powershell', b'cmd.exe'))

    if is_exec_hdr or is_script_hdr:
        sfx_markers = (b'PK\x03\x04', b'Rar!\x1a\x07', b'7z\xbc\xaf\x27\x1c', b'WinRAR SFX', b'7zS.sfx', b'SFX', b'MSCF')
        body_after = window[64:] if len(window) > 64 else b''
        if any(m in body_after for m in sfx_markers):
            return 'Заблокирован самораспаковывающийся архив (SFX)'
        if not allow_danger and ext not in EXECUTABLE_EXTS:
            return 'Обнаружен исполняемый код, замаскированный под другой формат файла'
    return None


def _validate_image_safety(source_obj_or_path, head_bytes, tail_bytes, ext):
    if ext in ('.svg', '.svgz'):
        sample = (head_bytes + tail_bytes).lower()
        bad_svg = (b'<script', b'javascript:', b'onload=', b'onerror=', b'onclick=', b'onmouseover=', b'<foreignobject', b'<iframe', b'<embed')
        if any(tok in sample for tok in bad_svg):
            return 'Заблокирован опасный SVG-файл со встроенным скриптом'
        return None

    img_magic_ok = False
    if ext in ('.jpg', '.jpeg') and head_bytes[:3] == b'\xff\xd8\xff':
        img_magic_ok = True
    elif ext == '.png' and head_bytes[:8] == b'\x89PNG\r\n\x1a\n':
        img_magic_ok = True
    elif ext == '.gif' and head_bytes[:6] in (b'GIF87a', b'GIF89a'):
        img_magic_ok = True
    elif ext == '.webp' and len(head_bytes) >= 12 and head_bytes[:4] == b'RIFF' and head_bytes[8:12] == b'WEBP':
        img_magic_ok = True
    elif ext == '.bmp' and head_bytes[:2] == b'BM':
        img_magic_ok = True
    elif ext == '.ico' and head_bytes[:4] in (b'\x00\x00\x01\x00', b'\x89PNG'):
        img_magic_ok = True

    if not img_magic_ok:
        return f'Файл не является корректным изображением ({ext}) — несовпадение сигнатуры'

    combined = head_bytes + tail_bytes
    if any(sig in combined[32:] for sig in (b'PK\x03\x04', b'Rar!\x1a\x07', b'7z\xbc\xaf\x27\x1c')):
        return 'Заблокировано полиглот-изображение со скрытым архивом внутри'
    low_head = head_bytes[:4096].lower()
    if any(s in low_head for s in (b'<script', b'<?php', b'<hta:')):
        return 'Заблокировано изображение с внедрённым исполняемым скриптом'

    try:
        from PIL import Image
        if isinstance(source_obj_or_path, (bytes, bytearray)):
            im_ctx = Image.open(io.BytesIO(source_obj_or_path))
        else:
            if hasattr(source_obj_or_path, 'seek'):
                source_obj_or_path.seek(0)
            im_ctx = Image.open(source_obj_or_path)
        with im_ctx as im:
            w, h = im.size
            if w <= 0 or h <= 0 or (w * h) > 50_000_000:
                return 'Заблокирована декомпрессионная бомба в изображении (превышен лимит мегапикселей)'
            im.verify()
    except Image.DecompressionBombError:
        return 'Заблокирована декомпрессионная бомба в изображении'
    except Exception:
        return 'Повреждённое или вредоносное изображение'
    return None


def inspect_archive_safety(handler, source, compressed_size):
    total_uncompressed = 0
    seen_zip_offsets = set()

    def _check_entry_meta(name_str, uncomp_sz, is_dir=False, is_symlink=False):
        nonlocal total_uncompressed
        if any(ch in BIDI_CONTROL_CHARS for ch in str(name_str or '')):
            raise ValueError('archive_spoofed_name')
        norm_p = str(name_str or '').replace('\\', '/')
        if norm_p.startswith('/') or '..' in norm_p.split('/'):
            raise ValueError('archive_path_traversal')
        if is_symlink:
            raise ValueError('archive_symlink_blocked')
        if not is_dir:
            if _is_nested_archive_entry_name(norm_p):
                raise ValueError('nested_archive_blocked')
            ext_in = os.path.splitext(norm_p.lower())[1]
            if ext_in in DANGEROUS_UPLOAD_EXTS and os.getenv('ALLOW_DANGEROUS_EXT', '0').strip().lower() not in ('1', 'true', 'yes'):
                raise ValueError('archive_dangerous_exec')
        sz_val = max(0, int(uncomp_sz or 0))
        total_uncompressed += sz_val
        if total_uncompressed > get_effective_max_archive_uncompressed_bytes():
            raise ValueError('zip_bomb_size')
        if compressed_size > 0:
            ratio = total_uncompressed / float(compressed_size)
            if (total_uncompressed > 16 * 1024 * 1024 and ratio > MAX_ARCHIVE_RATIO) or (total_uncompressed > 1024 * 1024 and ratio > MAX_ARCHIVE_RATIO * 4):
                raise ValueError('zip_bomb_ratio')

    if handler == 'zip':
        if hasattr(source, 'seek'):
            source.seek(0)
        with zipfile.ZipFile(source, 'r') as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ValueError('zip_bomb_entries')
            for info in infos:
                is_sym = ((info.external_attr >> 16) & 0o170000) == 0o120000
                _check_entry_meta(info.filename, info.file_size, info.is_dir(), is_sym)
                if not info.is_dir() and info.file_size > 0:
                    off = getattr(info, 'header_offset', None)
                    if off is not None:
                        if off in seen_zip_offsets:
                            raise ValueError('zip_bomb_overlap')
                        seen_zip_offsets.add(off)
                    try:
                        with zf.open(info, 'r') as ef:
                            inner_sig = ef.read(8)
                        if _has_archive_magic(inner_sig):
                            raise ValueError('nested_archive_blocked')
                    except RuntimeError:
                        pass
    elif handler == 'tar':
        if hasattr(source, 'seek'):
            source.seek(0)
        with tarfile.open(fileobj=source if not isinstance(source, (str, os.PathLike)) else None,
                          name=source if isinstance(source, (str, os.PathLike)) else None,
                          mode='r:*') as tf:
            count = 0
            for member in tf:
                count += 1
                if count > MAX_ARCHIVE_ENTRIES:
                    raise ValueError('zip_bomb_entries')
                is_sym = member.issym() or member.islnk()
                _check_entry_meta(member.name, member.size, member.isdir(), is_sym)
                if member.isfile() and member.size >= 8:
                    ef = tf.extractfile(member)
                    if ef:
                        inner_sig = ef.read(8)
                        if _has_archive_magic(inner_sig):
                            raise ValueError('nested_archive_blocked')
    elif handler == 'rar':
        if not HAS_RAR:
            return
        if hasattr(source, 'seek'):
            source.seek(0)
        with rarfile.RarFile(source) as rf:
            infos = rf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ValueError('zip_bomb_entries')
            for info in infos:
                _check_entry_meta(info.filename, info.file_size, info.isdir(), False)
    elif handler == '7z':
        if not HAS_7Z:
            return
        if hasattr(source, 'seek'):
            source.seek(0)
        with py7zr.SevenZipFile(source, mode='r') as zf:
            infos = zf.list()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ValueError('zip_bomb_entries')
            for info in infos:
                is_dir = info.is_directory if hasattr(info, 'is_directory') else str(info.filename).endswith('/')
                _check_entry_meta(info.filename, getattr(info, 'uncompressed', 0) or 0, is_dir, False)


def _archive_error_message(code):
    eff_cap = get_effective_max_archive_uncompressed_bytes()
    mapping = {
        'nested_archive_blocked': 'Архивы внутри архивов запрещены: загружайте архив сразу с папками и файлами без вложенных архивов',
        'zip_bomb_ratio': 'Заблокирована zip-бомба (аномальная степень сжатия архива)',
        'zip_bomb_size': f'Превышен допустимый распакованный размер архива (доступно {_format_bytes_human(eff_cap)})',
        'zip_bomb_entries': f'Слишком много элементов в архиве (лимит {MAX_ARCHIVE_ENTRIES})',
        'zip_bomb_overlap': 'Заблокирована zip-бомба с перекрывающимися потоками (zbsm)',
        'archive_path_traversal': 'Заблокирован архив с небезопасными путями (Zip-Slip)',
        'archive_symlink_blocked': 'Символические ссылки внутри архивов запрещены',
        'archive_dangerous_exec': 'Внутри архива обнаружен запрещённый самораспаковывающийся/скриптовый файл',
        'archive_spoofed_name': 'Внутри архива обнаружена маскировка имени файла (RLO)',
    }
    return mapping.get(code, 'Архив заблокирован проверкой безопасности')


def inspect_stream_security(stream_obj, size_bytes, display_name):
    name_err = validate_safe_upload_filename(display_name)
    if name_err:
        return name_err
    if size_bytes <= 0:
        return None
    low_name = str(display_name or '').lower().strip()
    ext = archive_ext_from_filename(low_name) or os.path.splitext(low_name)[1]
    image_exts = {'.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.ico', '.svg', '.svgz'}
    try:
        stream_obj.seek(0)
        head_bytes = stream_obj.read(65536)
        tail_bytes = b''
        if size_bytes > 65536:
            stream_obj.seek(max(65536, size_bytes - 262144))
            tail_bytes = stream_obj.read(262144)
        sfx_err = _check_sfx_or_polyglot(head_bytes, tail_bytes, display_name)
        if sfx_err:
            return sfx_err
        if ext in image_exts:
            stream_obj.seek(0)
            img_err = _validate_image_safety(stream_obj, head_bytes, tail_bytes, ext)
            if img_err:
                return img_err
        arch_handler = archive_handler_for_ext(ext) or sniff_archive_handler(head_bytes[:8])
        if arch_handler:
            stream_obj.seek(0)
            try:
                inspect_archive_safety(arch_handler, stream_obj, size_bytes)
            except ValueError as ve:
                return _archive_error_message(str(ve))
            except (zipfile.BadZipFile, tarfile.ReadError):
                return 'Повреждённый архив'
    except Exception as exc:
        app.logger.warning(f"Stream security scan warning for {display_name}: {exc}")
    return None


def inspect_bytes_security_in_memory(raw_bytes, display_name):
    return inspect_stream_security(io.BytesIO(raw_bytes), len(raw_bytes), display_name)


def inspect_uploaded_file_security(file_path, display_name, encrypted=False, e2ee_meta=None):
    name_err = validate_safe_upload_filename(display_name)
    if name_err:
        return name_err

    low_name = str(display_name or '').lower().strip()
    ext = archive_ext_from_filename(low_name) or os.path.splitext(low_name)[1]
    image_exts = {'.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.ico', '.svg', '.svgz'}

    try:
        if encrypted:
            if not SHARED_VAULT or not e2ee_meta or not _e2ee_meta_complete(e2ee_meta):
                return None
            plain_size = _e2e_plain_size(e2ee_meta, file_path)
            if plain_size <= 0:
                return None
            head_end = min(plain_size - 1, 65535)
            head_bytes, _ = decrypt_e2e_plain_range(file_path, e2ee_meta, 0, head_end)
            tail_bytes = b''
            if plain_size > 65536:
                t_start = max(65536, plain_size - 262144)
                tail_bytes, _ = decrypt_e2e_plain_range(file_path, e2ee_meta, t_start, plain_size - 1)
            sfx_err = _check_sfx_or_polyglot(head_bytes, tail_bytes, display_name)
            if sfx_err:
                return sfx_err
            if ext in image_exts and plain_size <= 64 * 1024 * 1024:
                full_img = decrypt_e2e_file_plain(file_path, e2ee_meta)
                img_err = _validate_image_safety(full_img, head_bytes, tail_bytes, ext)
                if img_err:
                    return img_err
            arch_handler = archive_handler_for_ext(ext) or sniff_archive_handler(head_bytes[:8])
            if arch_handler and plain_size <= ARCHIVE_VIEW_MAX_BYTES:
                full_arch = decrypt_e2e_file_plain(file_path, e2ee_meta)
                try:
                    inspect_archive_safety(arch_handler, io.BytesIO(full_arch), plain_size)
                except ValueError as ve:
                    return _archive_error_message(str(ve))
                except (zipfile.BadZipFile, tarfile.ReadError):
                    return 'Повреждённый архив'
            return None

        fsize = os.path.getsize(file_path)
        if fsize <= 0:
            return None
        with open(file_path, 'rb') as fh:
            head_bytes = fh.read(65536)
            tail_bytes = b''
            if fsize > 65536:
                fh.seek(max(65536, fsize - 262144))
                tail_bytes = fh.read(262144)

        sfx_err = _check_sfx_or_polyglot(head_bytes, tail_bytes, display_name)
        if sfx_err:
            return sfx_err

        if ext in image_exts:
            img_err = _validate_image_safety(file_path, head_bytes, tail_bytes, ext)
            if img_err:
                return img_err

        arch_handler = archive_handler_for_ext(ext) or sniff_archive_handler(head_bytes[:8])
        if arch_handler:
            try:
                inspect_archive_safety(arch_handler, file_path, fsize)
            except ValueError as ve:
                return _archive_error_message(str(ve))
            except (zipfile.BadZipFile, tarfile.ReadError):
                return 'Повреждённый архив'
    except Exception as exc:
        app.logger.warning(f"Security scan warning for {display_name}: {exc}")
    return None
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
    if len(sig) >= 4 and sig[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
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
    comp_sz = source.getbuffer().nbytes if isinstance(source, io.BytesIO) else os.path.getsize(source)
    inspect_archive_safety(handler, source, comp_sz)
    if hasattr(source, 'seek'):
        source.seek(0)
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
        if not is_safe_path(base, path):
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
            if code == 'e2ee_incomplete':
                return jsonify({"status": "error", "msg": "Нет ключей E2E — перезагрузите файл"}), 422
            if code == 'file_too_large':
                return jsonify({"status": "error", "msg": f"Torrent-файл слишком большой (лимит {TORRENT_VIEW_MAX_BYTES // (1024*1024)} МБ)"}), 413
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

        if not is_safe_path(base, path):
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
            if code in ('nested_archive_blocked', 'zip_bomb_ratio', 'zip_bomb_size', 'zip_bomb_entries', 'zip_bomb_overlap', 'archive_path_traversal', 'archive_symlink_blocked', 'archive_dangerous_exec', 'archive_spoofed_name'):
                return jsonify({"status": "error", "msg": _archive_error_message(code)}), 400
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

        def stream_file(file_obj, max_bytes=None):
            if max_bytes is None:
                max_bytes = get_effective_max_archive_uncompressed_bytes()
            emitted = 0
            while True:
                chunk = file_obj.read(STREAM_BUFFER_SIZE)
                if not chunk:
                    break
                emitted += len(chunk)
                if emitted > max_bytes:
                    raise ValueError('zip_bomb_size')
                yield chunk

        if isinstance(source, io.BytesIO):
            archive_size = source.getbuffer().nbytes
        else:
            archive_size = os.path.getsize(archive_path)
        try:
            inspect_archive_safety(handler, source, archive_size)
        except ValueError as ve:
            abort(400, _archive_error_message(str(ve)))

        def archive_open_zip():
            if isinstance(source, io.BytesIO):
                source.seek(0)
                return zipfile.ZipFile(source, 'r')
            return zipfile.ZipFile(source, 'r')

        def archive_open_tar():
            if isinstance(source, io.BytesIO):
                source.seek(0)
                return tarfile.open(fileobj=source, mode='r:*')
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
@optional_limit("60 per minute")
def save_file_info(file_id):
    denied = require_upload_access(file_id)
    if denied:
        return denied
    data = request.json or {}

    with db_lock:
        meta = load_db(META_FILE, {})

        if file_id not in meta:
            req_e2ee = is_e2ee_required()
            meta[file_id] = {
                "original_name": fernet.encrypt(file_id.encode('utf-8')).decode('utf-8'),
                "desc": "", "desc_date": "", "comments": [],
                "owner": session['user'],
                "legacy": not req_e2ee,
                "e2ee": req_e2ee,
            }

        if 'desc' in data and isinstance(data['desc'], str):
            if len(data['desc']) > 8000:
                return jsonify({"status": "error", "msg": "Description too long"}), 400
            clean_desc = ''.join(ch for ch in data['desc'] if ch not in BIDI_CONTROL_CHARS)
            if not user_can_edit_upload_desc(meta[file_id], session['user']):
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if data.get('enc'):
                meta[file_id]['desc'] = clean_desc
                meta[file_id]['desc_enc'] = True
                meta[file_id]['desc_date'] = fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8')
            elif is_e2ee_required():
                return jsonify({"status": "error", "msg": "Encrypted description required"}), 400
            else:
                raw_desc = clean_desc.encode('utf-8')
                meta[file_id]['desc'] = fernet.encrypt(raw_desc).decode('utf-8')
                meta[file_id].pop('desc_enc', None)
                meta[file_id]['desc_date'] = fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8')

        comment_added = False
        if 'comment' in data and isinstance(data['comment'], str) and data['comment'].strip():
            clean_comment = ''.join(ch for ch in data['comment'] if ch not in BIDI_CONTROL_CHARS and (ch in '\r\n\t' or ord(ch) >= 32)).strip()
            if not clean_comment:
                return jsonify({"status": "error", "msg": "Empty comment"}), 400
            if len(clean_comment) > MAX_COMMENT_LEN:
                return jsonify({
                    "status": "error",
                    "msg": "comment_too_long",
                    "max": MAX_COMMENT_LEN,
                }), 400
            if len(meta[file_id].get('comments', [])) >= MAX_COMMENTS_PER_FILE:
                return jsonify({"status": "error", "msg": "Достигнут лимит комментариев к файлу"}), 400
            is_client_enc = str(data.get('enc', '')).lower() in ('1', 'true', 'yes') or data.get('enc') is True
            if is_e2ee_required() and not is_client_enc:
                return jsonify({"status": "error", "msg": "Encrypted comment required"}), 400
            client_id = str(data.get('client_id') or '').strip()[:64]
            if client_id:
                for c in meta[file_id].get('comments', []):
                    if c.get('client_id') == client_id and decrypt_meta_field(c.get('user')) == session['user']:
                        return jsonify({"status": "ok", "duplicate": True})
            if is_client_enc:
                meta[file_id]['comments'].append({
                    "user": fernet.encrypt(session['user'].encode('utf-8')).decode('utf-8'),
                    "date": fernet.encrypt(time.strftime('%d.%m.%Y %H:%M').encode('utf-8')).decode('utf-8'),
                    "text": clean_comment,
                    "enc": True,
                    "client_id": client_id
                })
            else:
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
@optional_limit("1200 per minute")
def upload_note_chunk():
    if get_usable_disk_free_bytes(NOTES_IMG_DIR) <= 0:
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
    note_chat_ephemeral = request.form.get('chat_ephemeral') == '1'

    if not upload_id or not re.match(r'^[a-zA-Z0-9_\-]+$', upload_id):
        abort(400)

    safe_ext_dot = ext if ext.startswith('.') else ('.' + ext if ext else '')
    fn_note_err = validate_safe_upload_filename(f"note_attach{safe_ext_dot}")
    if fn_note_err:
        return jsonify({"status": "error", "msg": fn_note_err}), 400

    try:
        declared_note_size = max(0, int(request.form.get('fileSize', 0) or 0))
    except (TypeError, ValueError):
        declared_note_size = 0

    chunk_bytes = f.read(MAX_CHUNK_BODY_BYTES + 1)
    if len(chunk_bytes) > MAX_CHUNK_BODY_BYTES:
        return jsonify({"status": "error", "msg": "Размер чанка превышает лимит"}), 413

    if chunk_index == 0:
        if total_chunks == 1:
            mem_err = inspect_bytes_security_in_memory(chunk_bytes, f"note_attach{safe_ext_dot}")
            if mem_err:
                return jsonify({"status": "error", "msg": mem_err}), 400
        else:
            head_b = chunk_bytes[:65536]
            tail_b = chunk_bytes[-262144:] if len(chunk_bytes) > 65536 else b''
            early_err = _check_sfx_or_polyglot(head_b, tail_b, f"note_attach{safe_ext_dot}")
            if early_err:
                return jsonify({"status": "error", "msg": early_err}), 400

    temp_path = upload_part_path(upload_id, 'notes')
    if not temp_path:
        abort(403)

    min_expected_note = max(declared_note_size, (max(1, total_chunks) - 1) * CHUNK_SIZE_BYTES + len(chunk_bytes))
    already_note_disk = os.path.getsize(temp_path) if os.path.isfile(temp_path) else 0
    if note_chat_ephemeral:
        usable_nep = get_usable_disk_free_bytes(target_dir=NOTES_IMG_DIR)
        need_nep = max(0, min_expected_note - already_note_disk)
        ok_space = usable_nep > 0 and need_nep <= usable_nep
        sp_code = 200 if ok_space else 413
        sp_msg = '' if ok_space else f"Недостаточно места на сервере: требуется {_format_bytes_human(min_expected_note)}, свободно {_format_bytes_human(usable_nep)}"
    else:
        ok_space, sp_code, sp_msg = check_upload_storage_allowance(session['user'], min_expected_note, already_written=already_note_disk, target_dir=NOTES_IMG_DIR)
    if not ok_space:
        if os.path.isfile(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
        delete_upload_state(upload_id)
        return jsonify({"status": "error", "msg": sp_msg}), sp_code

    if not track_upload_session(session['user'], upload_id):
        return jsonify({"status": "error", "msg": "Слишком много одновременных загрузок"}), 429

    if not acquire_upload_chunk_slot():
        return jsonify({"status": "error", "msg": "Сервер перегружен", "retry": True}), 503

    part_lock = get_upload_part_lock(upload_id)

    try:
        with part_lock:
            state = load_upload_state(upload_id)
            if state and state.get('owner') != session['user']:
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if state and recover_completed_upload_state(state):
                return upload_complete_response(state, duplicate=True)
            if not state:
                state = {
                    'upload_id': upload_id,
                    'owner': session['user'],
                    'total_chunks': total_chunks,
                    'file_size': declared_note_size,
                    'encrypted': False,
                    'masked': True,
                    'kind': 'notes',
                    'chat_ephemeral': note_chat_ephemeral,
                    'ext': ext,
                    'received': [],
                }
                save_upload_state(state)
            else:
                if total_chunks != int(state.get('total_chunks') or total_chunks):
                    return jsonify({"status": "error", "msg": "total_chunks mismatch"}), 400
                if ext and not state.get('ext'):
                    state['ext'] = ext
                    save_upload_state(state)
            note_masked = bool(state.get('masked', True))

            received_set = set(int(x) for x in state.get('received', []) if str(x).isdigit() or isinstance(x, int))
            if chunk_index in received_set:
                if state.get('complete') and state.get('file_id'):
                    return upload_complete_response(state, duplicate=True)
                return jsonify({"status": "ok", "duplicate": True})

        chunk_offset = chunk_index * CHUNK_SIZE_BYTES
        write_upload_chunk_bytes_at(temp_path, chunk_offset, chunk_bytes, masked=note_masked)

        with part_lock:
            state = load_upload_state(upload_id)
            if not state:
                return jsonify({"status": "error", "msg": "upload state lost", "retry": True}), 500
            received_set = merge_upload_received(state, chunk_index)
            if ext and not state.get('ext'):
                state['ext'] = ext
            if declared_note_size > 0:
                state['file_size'] = declared_note_size

            total_need = int(state.get('total_chunks') or total_chunks)
            if len(received_set) < total_need:
                save_upload_state(state)
                return jsonify({"status": "ok", "received": len(received_set), "total_chunks": total_need})

            if state.get('complete') and state.get('file_id'):
                return upload_complete_response(state, duplicate=True)

            file_size = int(state.get('file_size') or 0)
            if file_size > 0 and os.path.exists(temp_path):
                with open(temp_path, 'r+b') as out_file:
                    out_file.truncate(file_size)

            final_ext = state.get('ext') or ext
            disp_ext = final_ext if final_ext.startswith('.') else ('.' + final_ext if final_ext else '')
            if note_masked:
                if total_need > 1:
                    eff_sz = file_size if file_size > 0 else os.path.getsize(temp_path)
                    with open_masked_part_reader(temp_path, size_limit=eff_sz) as mstream:
                        sec_note_err = inspect_stream_security(mstream, eff_sz, f"note_attach{disp_ext}")
                else:
                    sec_note_err = None
            else:
                sec_note_err = inspect_uploaded_file_security(temp_path, f"note_attach{disp_ext}", encrypted=False)
            if sec_note_err:
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
                delete_upload_state(upload_id)
                with user_upload_sessions_lock:
                    user_upload_sessions.get(session['user'], {}).pop(upload_id, None)
                return jsonify({"status": "error", "msg": sec_note_err}), 400
            if note_masked:
                unmask_part_file_inplace(temp_path)
                state['masked'] = False

            file_id = f"{uuid.uuid4().hex}"
            state['file_id'] = file_id
            state['finalizing'] = True
            save_upload_state(state)
            final_path = os.path.normpath(os.path.abspath(os.path.join(NOTES_IMG_DIR, file_id)))
            os.replace(temp_path, final_path)
            if final_ext.lower() in ('.mp4', '.webm', '.mkv', '.avi', '.mov'):
                note_file_id = os.path.basename(final_path)
                schedule_video_preview_once(
                    note_file_id,
                    lambda fid=note_file_id, fp=final_path: _build_plain_video_preview(fid, fp),
                )
            mark_upload_complete(state, file_id, ext=final_ext)
            if note_chat_ephemeral or state.get('chat_ephemeral'):
                with db_lock:
                    meta_n = load_db(META_FILE, {})
                    meta_n[f'note:{file_id}'] = {
                        'owner': session['user'],
                        'chat_ephemeral': True,
                        'expires_at': time.time() + CHAT_FILE_TTL_SEC,
                    }
                    save_db(META_FILE, meta_n)
            with user_upload_sessions_lock:
                user_upload_sessions.get(session['user'], {}).pop(upload_id, None)
            return upload_complete_response(state, duplicate=False)
    except Exception as e:
        app.logger.error(f"Note Chunk Error: {e}")
        return jsonify({"status": "error", "msg": "Сбой потока данных", "retry": True}), 500
    finally:
        release_upload_chunk_slot()

def _notebook_descendants(notebooks, root_id):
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


def _parse_allowed_users_field(raw_val, owner_username, users_db=None):
    if raw_val is None:
        return None
    if users_db is None:
        users_db = load_db(USERS_FILE, {})
    raw_str = str(raw_val or '').strip()
    items = []
    if raw_str.startswith('['):
        try:
            parsed = json.loads(raw_str)
            if isinstance(parsed, list):
                items = [str(x or '').strip() for x in parsed]
        except Exception:
            items = []
    elif raw_str:
        items = [p.strip().lstrip('@') for p in re.split(r'[,;\s]+', raw_str) if p.strip()]
    out = []
    seen = set()
    owner_low = str(owner_username or '').strip().lower()
    for u in items:
        if not u or not re.match(USER_REGEX, u) or len(u) > USERNAME_MAX_LEN:
            continue
        canon = resolve_username_case(u, users_db) or u
        low = str(canon).lower()
        if low == owner_low or low in seen or low in RESERVED_USERNAMES:
            continue
        seen.add(low)
        out.append(canon)
        if len(out) >= 64:
            break
    return out


@app.route('/notebooks', methods=['POST'])
@login_required
def save_notebook():
    nid = (request.form.get('id') or '').strip()
    name = request.form.get('name', '').strip()
    parent_id = (request.form.get('parent_id') or '').strip() or None
    is_e2ee = request.form.get('e2ee') == '1'
    has_priv_param = 'is_private' in request.form
    is_priv_req = request.form.get('is_private') in ('1', 'true', 'yes', 'on')

    if is_e2ee_required() and not is_e2ee:
        return jsonify({"status": "error", "msg": "Notebooks must be E2E encrypted"}), 400
    if not name:
        return jsonify({"status": "error", "msg": "Empty name"}), 400

    with db_lock:
        users_db = load_db(USERS_FILE, {})
        notebooks = load_db(NOTEBOOKS_FILE, [])

        if parent_id and not any(nb.get('id') == parent_id for nb in notebooks):
            parent_id = None

        stored_name = name if is_e2ee else fernet.encrypt(name.encode('utf-8')).decode('utf-8')

        existing = next((nb for nb in notebooks if nb.get('id') == nid), None) if nid else None
        if existing:
            if not user_can_modify_notebook(existing, session['user'], users_db, notebooks_db=notebooks):
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if parent_id:
                parent_nb = next((nb for nb in notebooks if nb.get('id') == parent_id), None)
                if parent_nb and not user_can_modify_notebook(parent_nb, session['user'], users_db, notebooks_db=notebooks):
                    return jsonify({"status": "error", "msg": "Forbidden"}), 403
                bad = _notebook_descendants(notebooks, existing['id'])
                if parent_id in bad:
                    parent_id = existing.get('parent_id') or None
            existing['name'] = stored_name
            existing['parent_id'] = parent_id
            existing['e2ee'] = is_e2ee
            if user_owns_notebook(existing, session['user'], users_db):
                if has_priv_param:
                    existing['is_private'] = bool(is_priv_req)
                parsed_wl = _parse_allowed_users_field(request.form.get('allowed_users'), existing.get('owner') or session['user'], users_db)
                if parsed_wl is not None:
                    existing['allowed_users'] = parsed_wl if existing.get('is_private') else []
            nb_id = existing['id']
        else:
            if parent_id:
                parent_nb = next((nb for nb in notebooks if nb.get('id') == parent_id), None)
                if parent_nb and not user_can_modify_notebook(parent_nb, session['user'], users_db, notebooks_db=notebooks):
                    return jsonify({"status": "error", "msg": "Forbidden"}), 403
            nb_id = str(uuid.uuid4())
            parsed_wl = _parse_allowed_users_field(request.form.get('allowed_users'), session['user'], users_db) or []
            notebooks.append({
                "id": nb_id,
                "owner": session['user'],
                "name": stored_name,
                "parent_id": parent_id,
                "e2ee": is_e2ee,
                "is_private": bool(is_priv_req),
                "allowed_users": parsed_wl if is_priv_req else [],
            })

        save_db(NOTEBOOKS_FILE, notebooks)
    sse_manager.notify_all()
    return jsonify({"status": "ok", "id": nb_id})


@app.route('/notebooks/<nid>', methods=['DELETE'])
@login_required
@always_limit("20 per minute")
def delete_notebook(nid):
    orphan_files = []
    with db_lock:
        notebooks = load_db(NOTEBOOKS_FILE, [])
        target = next((nb for nb in notebooks if nb.get('id') == nid), None)
        denied = require_notebook_owner(target)
        if denied:
            return denied
        was_private = bool(target.get('is_private') or notebook_chain_is_private(nid, notebooks))
        new_parent = target.get('parent_id') or None
        notebooks_remaining = [nb for nb in notebooks if nb.get('id') != nid]
        parent_is_private = bool(new_parent and notebook_chain_is_private(new_parent, notebooks_remaining))
        for nb in notebooks_remaining:
            if (nb.get('parent_id') or None) == nid:
                if was_private and not parent_is_private and not nb.get('is_private'):
                    nb['is_private'] = True
                    nb['allowed_users'] = list(target.get('allowed_users') or [])
                nb['parent_id'] = new_parent
        save_db(NOTEBOOKS_FILE, notebooks_remaining)

        notes_db = load_db(NOTES_FILE, [])
        changed = False
        if was_private and not parent_is_private:
            kept_notes = []
            removed_notes = []
            for n in notes_db:
                if (n.get('notebook_id') or None) == nid:
                    removed_notes.append(n)
                    changed = True
                else:
                    kept_notes.append(n)
            for rn in removed_notes:
                for nf in (rn.get('files') or []):
                    if not any(nf in (kn.get('files') or []) for kn in kept_notes):
                        orphan_files.append(nf)
            if changed:
                save_db(NOTES_FILE, kept_notes)
        else:
            for n in notes_db:
                if (n.get('notebook_id') or None) == nid:
                    n['notebook_id'] = new_parent
                    changed = True
            if changed:
                save_db(NOTES_FILE, notes_db)
    for nf in orphan_files:
        np = os.path.abspath(os.path.join(NOTES_IMG_DIR, os.path.basename(nf)))
        if is_safe_path(NOTES_IMG_DIR, np):
            safe_delete_file_and_preview(np)
    sse_manager.notify_all()
    return jsonify({"status": "ok"})


@app.route('/notes/<nid>/move', methods=['POST'])
@login_required
@always_limit("40 per minute")
def move_note_to_notebook(nid):
    data = request.get_json(silent=True) or {}
    req_nb = str(data.get('notebook_id') or '').strip() or None
    me = session['user']
    with db_lock:
        users_db = load_db(USERS_FILE, {})
        notes_db = load_db(NOTES_FILE, [])
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
        note = next((n for n in notes_db if n.get('id') == nid), None)
        if not note:
            return jsonify({"status": "error", "msg": "Not found"}), 404
        if not user_can_modify_note(note, me, users_db, notebooks_db=notebooks_db):
            return jsonify({"status": "error", "msg": "Not found"}), 404
        if not user_can_set_note_notebook(note, me, users_db, notebooks_db=notebooks_db):
            return jsonify({"status": "error", "msg": "Forbidden"}), 403
        if req_nb is not None:
            target_nb = next((nb for nb in notebooks_db if nb.get('id') == req_nb), None)
            if not target_nb:
                return jsonify({"status": "error", "msg": "Notebook not found"}), 404
            if not user_can_put_note_in_notebook(target_nb, me, users_db, notebooks_db=notebooks_db):
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
            if notebook_chain_is_private(req_nb, notebooks_db) and not user_owns_note(note, me, users_db):
                return jsonify({"status": "error", "msg": "Forbidden"}), 403
        note['notebook_id'] = req_nb
        save_db(NOTES_FILE, notes_db)
    sse_manager.notify_all()
    return jsonify({"status": "ok", "id": nid, "notebook_id": req_nb})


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

        if is_e2ee_required() and request.form.get('e2ee') != '1':
            return jsonify({"status": "error", "msg": "Notes must be E2E encrypted"}), 400

        if 'notebook_id' in request.form and user_can_set_note_notebook(note, session['user']):
            req_nb = (request.form.get('notebook_id') or '').strip()
            if not req_nb:
                note['notebook_id'] = None
            else:
                notebooks_db = load_db(NOTEBOOKS_FILE, [])
                target_nb = next((nb for nb in notebooks_db if nb.get('id') == req_nb), None)
                if target_nb and user_can_put_note_in_notebook(target_nb, session['user'], notebooks_db=notebooks_db):
                    if notebook_chain_is_private(req_nb, notebooks_db) and not user_owns_note(note, session['user']):
                        note['notebook_id'] = note.get('notebook_id')
                    else:
                        note['notebook_id'] = req_nb
                else:
                    note['notebook_id'] = note.get('notebook_id')

        note['e2ee'] = request.form.get('e2ee') == '1'
        if note.get('e2ee'):
            note['title'] = request.form.get('title', '').strip()
            note['content'] = request.form.get('content', '').strip()
            note['e2ee_meta'] = request.form.get('e2ee_meta', '{}')
        elif not is_e2ee_required():
            note['title'] = fernet.encrypt(title.encode('utf-8')).decode('utf-8')
            note['content'] = fernet.encrypt(content.encode('utf-8')).decode('utf-8')
            note.pop('e2ee_meta', None)

        if 'file_exts' not in note:
            note['file_exts'] = {}

        old_files = list(note.get('files') or [])
        new_files_order = []

        for i in range(len(pre_files)):
            raw_uuid = os.path.basename(pre_files[i] or '').split('.')[0]
            if not raw_uuid:
                continue
            ext = pre_exts[i] if i < len(pre_exts) else ""

            final_path = os.path.abspath(os.path.join(NOTES_IMG_DIR, raw_uuid))
            if is_safe_path(NOTES_IMG_DIR, final_path) and os.path.exists(final_path):
                if not user_may_attach_note_file(raw_uuid, session['user'], note, notes_db):
                    return jsonify({"status": "error", "msg": "Forbidden attachment"}), 403
                new_files_order.append(raw_uuid)
                if ext:
                    note['file_exts'][raw_uuid] = fernet.encrypt(ext.encode('utf-8')).decode('utf-8')

        note['files'] = new_files_order

        removed_files = set(old_files) - set(new_files_order)
        for orphan_uuid in removed_files:
            note['file_exts'].pop(orphan_uuid, None)
            still_used = any(
                other is not note and orphan_uuid in (other.get('files') or [])
                for other in notes_db
            )
            if not still_used:
                orphan_path = os.path.abspath(os.path.join(NOTES_IMG_DIR, orphan_uuid))
                if is_safe_path(NOTES_IMG_DIR, orphan_path):
                    safe_delete_file_and_preview(orphan_path)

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
            notes_db.remove(note)
            for f in note.get('files', []):
                still_used = any(f in (other.get('files') or []) for other in notes_db)
                if not still_used:
                    p = os.path.abspath(os.path.join(NOTES_IMG_DIR, os.path.basename(f)))
                    if is_safe_path(NOTES_IMG_DIR, p):
                        safe_delete_file_and_preview(p)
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
            raw_uuid = os.path.basename(fname or '').split('.')[0]

            if raw_uuid and raw_uuid in note.get('files', []):
                p = os.path.abspath(os.path.join(NOTES_IMG_DIR, raw_uuid))
                if not is_safe_path(NOTES_IMG_DIR, p):
                    abort(403)

                note['files'].remove(raw_uuid)
                if raw_uuid in note.get('file_exts', {}):
                    del note['file_exts'][raw_uuid]

                still_used = any(raw_uuid in (other.get('files') or []) for other in notes_db)
                if not still_used:
                    safe_delete_file_and_preview(p)

                save_db(NOTES_FILE, notes_db)

    return jsonify({"status": "ok"})

@app.route('/delete_comment/<path:file_id>/<int:c_idx>', methods=['DELETE'])
@login_required
@optional_limit("60 per minute")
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
@optional_limit("60 per minute")
def edit_comment(file_id, c_idx):
    denied = require_upload_access(file_id)
    if denied:
        return denied
    data = request.json or {}
    raw_in = data.get('comment') if isinstance(data.get('comment'), str) else ''
    new_comment = ''.join(ch for ch in raw_in if ch not in BIDI_CONTROL_CHARS and (ch in '\r\n\t' or ord(ch) >= 32)).strip()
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
        if is_e2ee_required() and not is_client_enc:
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
    sse_manager.prune_user(user, max(0, MAX_SSE_PER_USER - 1))
    current = len(sse_manager.clients.get(user, [])) if user in sse_manager.clients else 0
    if current >= MAX_SSE_PER_USER:
        sse_manager.prune_user(user, max(0, MAX_SSE_PER_USER // 2))
        current = len(sse_manager.clients.get(user, [])) if user in sse_manager.clients else 0
    if current >= MAX_SSE_PER_USER:
        return jsonify({"status": "error", "msg": "SSE connection limit reached", "retry_after_ms": 2000}), 429

    def event_stream(stream_user):
        q = sse_manager.add(stream_user)
        try:
            yield f"data: {json.dumps({'type': 'ping'})}\n\n"
            while True:
                try:
                    msg = q.get(timeout=5.0)
                    if msg is None:
                        break
                    yield f"data: {msg}\n\n"
                except queue.Empty:
                    yield f"data: {json.dumps({'type': 'ping'})}\n\n"
        except GeneratorExit:
            pass
        finally:
            sse_manager.remove(stream_user, q)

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
        with db_lock:
            fresh_chats = load_db(CHAT_FILE, {"global": []})
            if compact_global_stickers(fresh_chats):
                save_db(CHAT_FILE, fresh_chats)
            chats = fresh_chats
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
@optional_limit("600 per minute")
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
    if target != "global":
        target = resolve_username_case(target, users_db)
    if not chat_peer_viewable(target, me, users_db):
        return jsonify({"messages": [], "total": 0}), 404

    chats = load_db(CHAT_FILE, {"global": []})
    chat_id = "global" if target == "global" else dm_chat_id(me, target)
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
        for m in out:
            if message_author_banned(m, users_db):
                continue
            if m.get("text") and (target == "global" or str(m.get("text")).startswith("gAAAA")):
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
@optional_limit("600 per minute")
def chat_send():
    users = load_db(USERS_FILE, {})
    user_id = session['user']
    data = request.json or {}
    target = str(data.get('target') or 'global').strip() or 'global'
    if target != 'global':
        target = resolve_username_case(target, users)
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
        spam_exceeded = False
        with _spam_lock:
            if len(user_spam_tracker) > 512:
                stale_users = [
                    u for u, ts_list in user_spam_tracker.items()
                    if not ts_list or (now - ts_list[-1]) >= 10.0
                ]
                for u in stale_users:
                    user_spam_tracker.pop(u, None)
            user_ts = [t for t in user_spam_tracker.get(user_id, []) if now - t < 5.0]
            if len(user_ts) > 8:
                spam_exceeded = True
            else:
                user_ts.append(now)
                user_spam_tracker[user_id] = user_ts
        if spam_exceeded:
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
    else:
        with _spam_lock:
            user_ts = [t for t in user_spam_tracker.get(user_id, []) if now - t < 5.0]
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
        msg["text"] = fernet.encrypt(data.get('text', '').encode('utf-8')).decode('utf-8') if data.get('text') else ""
    else:
        e2ee = data.get('e2ee_payload')
        if e2ee:
            try:
                if len(json.dumps(e2ee)) > int(os.getenv('MAX_CHAT_E2EE_PAYLOAD_BYTES', str(512 * 1024))):
                    return jsonify({"status": "error", "msg": "Encrypted message too large"}), 413
            except Exception:
                return jsonify({"status": "error", "msg": "Invalid encrypted payload"}), 400
            if data.get('text') and str(data.get('text', '')).strip():
                return jsonify({"status": "error", "msg": "Plaintext DM not allowed"}), 400
            msg["e2ee"] = e2ee
            msg["text"] = ""
        elif not is_e2ee_required():
            if '[STICKER:zc:' in str(data.get('text') or '') and 'data:image/' in str(data.get('text') or ''):
                return jsonify({"status": "error", "msg": "Sticker must be uploaded first"}), 413
            msg["text"] = fernet.encrypt(data.get('text', '').encode('utf-8')).decode('utf-8') if data.get('text') else ""
        else:
            return jsonify({"status": "error", "msg": "DM requires end-to-end encryption"}), 400

    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id not in chats: chats[chat_id] = []
        chats[chat_id].append(msg)
        save_db(CHAT_FILE, chats)

    typing_after = clear_user_typing(chat_id, user_id)
    if typing_after is not None:
        sse_manager.notify_all(json.dumps({"type": "typing", "typing": typing_after}))
    sse_manager.notify_all()
    out = {"status": "ok", "id": msg["id"], "ts": msg["ts"]}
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


def _mark_call_active(a, b, ttl=7200):
    try:
        redis_cli.set(_call_active_key(a, b), '1', ex=ttl)
    except Exception:
        pass


def _is_call_active(a, b):
    try:
        return bool(redis_cli.get(_call_active_key(a, b)))
    except Exception:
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
    elif payload.get('type') == 'candidate' and _is_call_active(session['user'], target):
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


@app.route('/api/chat/unread', methods=['GET'])
@login_required
@optional_limit("600 per minute")
def chat_unread_summary():
    unreads, total = compute_user_unread_summary(session['user'])
    return jsonify({"status": "ok", "total": total, "unreads": unreads})


@app.route('/api/chat/read_msgs', methods=['POST'])
@login_required
def chat_read_msgs():
    data = request.json or {}
    target = data.get('target', 'global')
    msg_ids = data.get('msg_ids') or []
    read_up_to_ts = data.get('read_up_to_ts')
    try:
        cutoff_ts = float(read_up_to_ts) if read_up_to_ts is not None else None
    except (TypeError, ValueError):
        cutoff_ts = None
    user_id = session['user']

    if target != 'global' and not re.match(USER_REGEX, str(target)):
        return jsonify({"status": "error", "msg": "Invalid target"}), 400
    if target != 'global':
        target = resolve_username_case(str(target).strip(), load_db(USERS_FILE, {}))

    msg_id_set = {str(x) for x in msg_ids if x is not None}
    if not msg_id_set and (cutoff_ts is None or cutoff_ts <= 0):
        unreads_cur, total_cur = compute_user_unread_summary(user_id)
        return jsonify({"status": "ok", "updated": False, "unreads": unreads_cur, "total_unread": total_cur})

    chat_id = "global" if target == "global" else dm_chat_id(user_id, target)
    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        users_db = load_db(USERS_FILE, {})
        updated = False
        if chat_id in chats:
            for m in chats[chat_id]:
                if msg_hidden_for_user(m, user_id) or m.get('user') == user_id:
                    continue
                mid = str(m.get('id') or '')
                mts = float(m.get('ts') or 0)
                if (mid in msg_id_set) or (cutoff_ts is not None and cutoff_ts > 0 and mts <= cutoff_ts + 1e-4):
                    if 'read_by' not in m:
                        m['read_by'] = []
                    if user_id not in m['read_by']:
                        m['read_by'].append(user_id)
                        updated = True
        if updated:
            save_db(CHAT_FILE, chats)
        unreads_after, total_unread = compute_user_unread_summary(user_id, users_db=users_db, chats_db=chats)

    if updated:
        sse_manager.notify_user(user_id, {"type": "chat_unread", "unreads": unreads_after, "total": total_unread})
        sse_manager.notify_all()

    return jsonify({"status": "ok", "updated": updated, "unreads": unreads_after, "total_unread": total_unread})

@app.route('/api/chat/edit_msg', methods=['POST'])
@login_required
@optional_limit("120 per minute")
def chat_edit_msg():
    data = request.json or {}
    target = str(data.get('target') or 'global').strip()
    msg_id = data.get('msgId')
    new_text = data.get('text', '')
    if not isinstance(new_text, str):
        new_text = ''
    new_text = ''.join(ch for ch in new_text if ch not in BIDI_CONTROL_CHARS)
    new_e2ee = data.get('e2ee_payload')
    user = session['user']
    users_db = load_db(USERS_FILE, {})
    now = time.time()
    if target == 'global':
        muted_until = float((users_db.get(user) or {}).get('muted_until') or 0)
        if muted_until > now:
            reason = ((users_db.get(user) or {}).get('mute_reason') or '').strip() or 'Модерация'
            return jsonify({"status": "error", "msg": "muted", "mute_reason": reason, "muted_until": muted_until}), 403
    else:
        target = resolve_username_case(target, users_db)
        if not chat_target_allowed(target, user, users_db):
            return jsonify({"status": "error", "msg": "peer_banned"}), 403
    if chat_plaintext_len(data, target) > MAX_CHAT_TEXT_LEN:
        return jsonify({"status": "error", "msg": "text_too_long", "max": MAX_CHAT_TEXT_LEN}), 400
    chat_id = "global" if target == "global" else dm_chat_id(user, target)

    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if m.get('id') == msg_id:
                    if user_can_edit_chat_message(m, user):
                        if target == "global":
                            m["text"] = fernet.encrypt(new_text.encode('utf-8')).decode('utf-8') if new_text else ""
                            m.pop("e2ee", None)
                        else:
                            if new_e2ee:
                                try:
                                    if len(json.dumps(new_e2ee)) > int(os.getenv('MAX_CHAT_E2EE_PAYLOAD_BYTES', str(512 * 1024))):
                                        return jsonify({"status": "error", "msg": "Encrypted message too large"}), 413
                                except Exception:
                                    return jsonify({"status": "error", "msg": "Invalid encrypted payload"}), 400
                                if new_text and str(new_text).strip():
                                    return jsonify({"status": "error", "msg": "Plaintext DM not allowed"}), 400
                                m["e2ee"] = new_e2ee
                                m["text"] = ""
                            elif not is_e2ee_required():
                                m.pop("e2ee", None)
                                m["text"] = fernet.encrypt(new_text.encode('utf-8')).decode('utf-8') if new_text else ""
                            else:
                                return jsonify({"status": "error", "msg": "DM requires E2E"}), 400
                        sig_val = data.get('sig')
                        if isinstance(sig_val, str) and 0 < len(sig_val) <= 256:
                            m["sig"] = sig_val
                        elif 'sig' in data and not sig_val:
                            m.pop("sig", None)
                        m["edited"] = True
                        save_db(CHAT_FILE, chats)
                        sse_manager.notify_all()
                        out = {"status": "ok", "id": msg_id}
                        if m.get("sig"):
                            out["sig"] = m["sig"]
                        return jsonify(out)
                    else:
                        return jsonify({"status": "error", "msg": "Forbidden"}), 403
    return jsonify({"status": "error", "msg": "Not found"}), 404

@app.route('/api/chat/delete_msg', methods=['POST'])
@login_required
@optional_limit("120 per minute")
def chat_delete_msg():
    data = request.json or {}
    target = str(data.get('target') or 'global').strip()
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
    users_db = load_db(USERS_FILE, {})
    if target != "global":
        target = resolve_username_case(target, users_db)
    chat_id = "global" if target == "global" else dm_chat_id(user, target)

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
@optional_limit("60 per minute")
def chat_pin_msg():
    data = request.json or {}
    target = str(data.get('target') or 'global').strip()
    msg_id = data.get('msgId')
    pinned = data.get('pinned', False)
    user = session['user']
    users_db = load_db(USERS_FILE, {})
    if target != "global":
        target = resolve_username_case(target, users_db)
        if not chat_target_allowed(target, user, users_db):
            return jsonify({"status": "error", "msg": "Forbidden"}), 403
    chat_id = "global" if target == "global" else dm_chat_id(user, target)

    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if m.get('id') == msg_id:
                    if target == "global" and not user_is_admin(user, users_db):
                        return jsonify({"status": "error", "msg": "Forbidden"}), 403
                    m['pinned'] = bool(pinned)
                    save_db(CHAT_FILE, chats)
                    sse_manager.notify_all()
                    return jsonify({"status": "ok"})
    return jsonify({"status": "error", "msg": "Not found"}), 404


def _is_valid_reaction_emoji(val):
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not (1 <= len(s) <= 16):
        return False
    forbidden = set('<>&"\'\\/`')
    for ch in s:
        if ch in forbidden or ch in BIDI_CONTROL_CHARS or ord(ch) < 32:
            return False
    return True


@app.route('/api/chat/react', methods=['POST'])
@login_required
@optional_limit("180 per minute")
def chat_react_msg():
    data = request.json or {}
    target = str(data.get('target') or 'global').strip()
    msg_id = data.get('msgId')
    emoji_raw = data.get('emoji')
    if not _is_valid_reaction_emoji(emoji_raw):
        return jsonify({"status": "error", "msg": "invalid_emoji"}), 400
    emoji = emoji_raw.strip()

    user = session['user']
    users_db = load_db(USERS_FILE, {})
    now = time.time()
    if target == "global":
        muted_until = float((users_db.get(user) or {}).get('muted_until') or 0)
        if muted_until > now:
            return jsonify({"status": "error", "msg": "muted"}), 403
    else:
        target = resolve_username_case(target, users_db)
        if not chat_target_allowed(target, user, users_db):
            return jsonify({"status": "error", "msg": "peer_banned"}), 403

    chat_id = "global" if target == "global" else dm_chat_id(user, target)

    with db_lock:
        chats = load_db(CHAT_FILE, {"global": []})
        if chat_id in chats:
            for m in chats[chat_id]:
                if m.get('id') == msg_id:
                    if 'reactions' not in m or not isinstance(m['reactions'], dict):
                        m['reactions'] = {}

                    for e in list(m['reactions'].keys()):
                        if e != emoji and user in m['reactions'][e]:
                            m['reactions'][e].remove(user)
                            if not m['reactions'][e]:
                                del m['reactions'][e]

                    if emoji not in m['reactions']:
                        if len(m['reactions']) >= 24:
                            return jsonify({"status": "error", "msg": "too_many_reactions"}), 400
                        m['reactions'][emoji] = []

                    if user in m['reactions'][emoji]:
                        m['reactions'][emoji].remove(user)
                        if not m['reactions'][emoji]:
                            del m['reactions'][emoji]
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
    target = str(data.get('target') or 'global').strip() or 'global'
    if target != 'global':
        target = resolve_username_case(target, load_db(USERS_FILE, {}))
    chat_id = "global" if target == "global" else dm_chat_id(session['user'], target)

    if data.get('stop_typing'):
        typing_after = clear_user_typing(chat_id, session['user'])
        if typing_after is not None:
            sse_manager.notify_all(json.dumps({"type": "typing", "typing": typing_after}))
        return jsonify({"status": "ok"})

    now = time.time()
    with _typing_lock:
        ty = _typing_state.setdefault(chat_id, {})
        last_t = ty.get(session['user'], 0)
        if now - last_t < TYPING_MIN_INTERVAL:
            return jsonify({"status": "ok"})
        ty[session['user']] = now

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

@app.route('/api/chat/og', methods=['POST'])
@login_required
@always_limit("10 per minute")
def fetch_og():
    if os.getenv('ALLOW_EXTERNAL_OG_PREVIEW', '0').strip().lower() not in ('1', 'true', 'yes'):
        return jsonify({"status": "ok", "title": "", "desc": "", "image": "", "disabled": True})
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
            try:
                raw_fp = getattr(getattr(resp, 'fp', None), 'raw', None)
                sock = getattr(raw_fp, '_sock', None)
                if sock is not None and hasattr(sock, 'getpeername'):
                    peer_addr = sock.getpeername()[0].split('%')[0]
                    if _ssrf_blocked_ip(ipaddress.ip_address(peer_addr)):
                        resp.close()
                        raise ValueError('blocked_address')
            except ValueError as ve:
                if str(ve) == 'blocked_address':
                    raise
            except Exception:
                pass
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

@app.route('/api/local/panel', methods=['POST'])
def api_local_panel():
    if not _is_valid_local_panel_request():
        abort(403)
    body = request.get_json(silent=True) or {}
    action = str(body.get('action') or 'status').strip().lower()
    now = time.time()

    if action == 'status':
        if _using_redis_fallback:
            _try_promote_to_live_redis(force=False, allow_docker_boot=False)
        users = load_db(USERS_FILE, {})
        invites = load_db(INVITES_FILE, [])
        ip_bans_raw = load_db(IP_BANS_FILE, {})
        meta_db = load_db(META_FILE, {})
        notes_db = load_db(NOTES_FILE, [])
        notebooks_db = load_db(NOTEBOOKS_FILE, [])
        ghost_paths = {os.path.normpath(x.get('path')) for x in load_db(GHOST_BIN_FILE, []) if x.get('path')}
        glob_unlim = is_global_quota_unlimited()
        notebooks_summary = []
        for nb in notebooks_db:
            if not isinstance(nb, dict) or not nb.get('id'):
                continue
            nid_s = nb.get('id')
            cnt_n = sum(1 for n in notes_db if (n.get('notebook_id') or None) == nid_s)
            notebooks_summary.append({
                'id': nid_s,
                'owner': nb.get('owner') or 'shared',
                'is_private': bool(nb.get('is_private')),
                'allowed_count': len(nb.get('allowed_users') or []),
                'notes_count': cnt_n,
            })
        user_list = []
        for uname in sorted(users.keys(), key=str.lower):
            rec = users.get(uname) or {}
            muted_until = float(rec.get('muted_until') or 0)
            used_b = get_user_used_bytes(uname, meta_db=meta_db, notes_db=notes_db, ghost_paths=ghost_paths)
            u_unlim = bool(rec.get('unlimited_quota'))
            user_list.append({
                'username': uname,
                'is_admin': bool(rec.get('is_admin')),
                'banned': bool(rec.get('banned')),
                'ban_reason': rec.get('ban_reason') or '',
                'muted': muted_until > now,
                'muted_left': max(0, int(muted_until - now)) if muted_until > now else 0,
                'has_password': bool(rec.get('password')),
                'last_ip': rec.get('last_ip') or '',
                'known_ips': list(rec.get('known_ips') or []),
                'used_bytes': int(used_b),
                'unlimited_quota': u_unlim,
            })
        ip_bans_list = []
        for ip_k, info in sorted(ip_bans_raw.items()):
            info = info if isinstance(info, dict) else {}
            ip_bans_list.append({
                'ip': ip_k,
                'reason': info.get('reason') or '',
                'linked_user': info.get('linked_user') or '',
                'banned_at': float(info.get('banned_at') or 0),
            })
        return jsonify({
            'ok': True,
            'pid': os.getpid(),
            'port': BIND_PORT,
            'auth_mode': get_auth_mode(),
            'e2ee_policy': os.getenv('E2EE_REQUIRED', 'auto'),
            'e2ee_active': is_e2ee_required(),
            'redis_fallback': _using_redis_fallback,
            'cert_fp': get_cert_fingerprint(),
            'disk_free_bytes': get_usable_disk_free_bytes(),
            'default_quota_gb': DEFAULT_USER_QUOTA_GB,
            'quota_unlimited_all': glob_unlim,
            'hardware': {
                **HW_PROFILE,
                'chunk_size_mb_active': CHUNK_SIZE_MB,
                'parallel_uploads_active': PARALLEL_UPLOADS,
                'autotune': HW_AUTOTUNE,
            },
            'users': user_list,
            'notebooks': notebooks_summary,
            'invites': list(invites),
            'ip_bans': ip_bans_list,
        })

    if action == 'del_notebook_host':
        nid_del = str(body.get('id') or '').strip()
        purge_notes = bool(body.get('purge_notes', True))
        if not nid_del:
            return jsonify({'ok': False, 'msg': 'missing_id'}), 400
        with db_lock:
            notebooks = load_db(NOTEBOOKS_FILE, [])
            target_nb = next((nb for nb in notebooks if nb.get('id') == nid_del), None)
            if not target_nb:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
            drop_ids = _notebook_descendants(notebooks, nid_del) if purge_notes else {nid_del}
            new_parent = target_nb.get('parent_id') or None
            notebooks = [nb for nb in notebooks if nb.get('id') not in drop_ids]
            if not purge_notes:
                for nb in notebooks:
                    if (nb.get('parent_id') or None) == nid_del:
                        nb['parent_id'] = new_parent
            save_db(NOTEBOOKS_FILE, notebooks)
            notes_db = load_db(NOTES_FILE, [])
            orphan_files = []
            if purge_notes:
                kept_notes = []
                removed_notes = []
                for n in notes_db:
                    if (n.get('notebook_id') or None) in drop_ids:
                        removed_notes.append(n)
                    else:
                        kept_notes.append(n)
                for rn in removed_notes:
                    for nf in (rn.get('files') or []):
                        if not any(nf in (kn.get('files') or []) for kn in kept_notes):
                            orphan_files.append(nf)
                save_db(NOTES_FILE, kept_notes)
            else:
                changed_n = False
                for n in notes_db:
                    if (n.get('notebook_id') or None) == nid_del:
                        n['notebook_id'] = new_parent
                        changed_n = True
                if changed_n:
                    save_db(NOTES_FILE, notes_db)
        for nf in orphan_files:
            np = os.path.abspath(os.path.join(NOTES_IMG_DIR, os.path.basename(nf)))
            if is_safe_path(NOTES_IMG_DIR, np):
                safe_delete_file_and_preview(np)
        sse_manager.notify_all()
        return jsonify({'ok': True, 'deleted_id': nid_del})

    if action == 'set_auth':
        mode = str(body.get('mode') or '').strip().lower()
        if mode not in ('login', 'password'):
            return jsonify({'ok': False, 'msg': 'invalid_mode'}), 400
        set_auth_mode(mode)
        sse_manager.notify_all()
        return jsonify({'ok': True, 'auth_mode': get_auth_mode(), 'e2ee_active': is_e2ee_required()})

    if action == 'promote_redis':
        promoted = _try_promote_to_live_redis(force=True, allow_docker_boot=True)
        return jsonify({'ok': True, 'promoted': promoted, 'redis_fallback': _using_redis_fallback})

    if action == 'set_e2ee':
        pol = set_e2ee_policy(body.get('policy') or 'auto')
        sse_manager.notify_all({'type': 'config_changed', 'e2ee_policy': pol, 'e2ee_required': is_e2ee_required()})
        sse_manager.notify_all()
        return jsonify({'ok': True, 'e2ee_policy': pol, 'e2ee_active': is_e2ee_required()})

    if action == 'gen_invite':
        if get_auth_mode() == 'login':
            return jsonify({'ok': False, 'msg': 'disabled_in_login_mode'}), 400
        with db_lock:
            invites = load_db(INVITES_FILE, [])
            new_code = f"INV-{secrets.token_hex(12).upper()}"
            invites.append(new_code)
            save_db(INVITES_FILE, invites)
        return jsonify({'ok': True, 'invite': new_code, 'invites': invites})

    if action in ('admin', 'unadmin'):
        raw_target = str(body.get('username') or '').strip()
        if not validate_auth_username(raw_target) or not re.match(USER_REGEX, raw_target) or raw_target.lower() in RESERVED_USERNAMES:
            return jsonify({'ok': False, 'msg': 'invalid_username'}), 400
        with db_lock:
            users = load_db(USERS_FILE, {})
            canon = resolve_username_case(raw_target, users)
            if action == 'admin':
                target_u = canon or raw_target
                if target_u not in users:
                    users[target_u] = {
                        'password': '',
                        'banned': False,
                        'ban_reason': '',
                        'muted_until': 0,
                        'mute_reason': '',
                        'is_admin': True,
                        'two_factor': False,
                    }
                else:
                    users[target_u]['is_admin'] = True
                save_db(USERS_FILE, users)
                sse_manager.notify_all()
                return jsonify({'ok': True, 'username': target_u, 'is_admin': True})
            if not canon or canon not in users:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
            users[canon]['is_admin'] = False
            save_db(USERS_FILE, users)
            sse_manager.notify_all()
            return jsonify({'ok': True, 'username': canon, 'is_admin': False})

    if action in ('ban', 'unban'):
        raw_target = str(body.get('username') or '').strip()
        reason = str(body.get('reason') or '').strip() or 'Нарушение правил'
        if action == 'ban':
            ban_ip_flag = body.get('ban_ip', True) is not False
            canon, banned_ips = ban_user_with_ip(raw_target, reason, ban_ip=ban_ip_flag)
            if not canon:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
            return jsonify({'ok': True, 'username': canon, 'banned': True, 'banned_ips': banned_ips})
        canon, unbanned_ips = unban_user_and_linked_ips(raw_target)
        if not canon:
            return jsonify({'ok': False, 'msg': 'not_found'}), 404
        return jsonify({'ok': True, 'username': canon, 'banned': False, 'unbanned_ips': unbanned_ips})

    if action == 'ban_ip':
        ip_res = ban_ip_address(body.get('ip'), body.get('reason') or 'Нарушение правил', body.get('linked_user') or '')
        if not ip_res:
            return jsonify({'ok': False, 'msg': 'invalid_ip'}), 400
        return jsonify({'ok': True, 'ip': ip_res})

    if action == 'unban_ip':
        ip_res = unban_ip_address(body.get('ip'))
        if not ip_res:
            return jsonify({'ok': False, 'msg': 'not_found'}), 404
        return jsonify({'ok': True, 'ip': ip_res})

    if action in ('mute', 'unmute'):
        raw_target = str(body.get('username') or '').strip()
        dur_str = str(body.get('duration') or '10m').strip()
        reason = str(body.get('reason') or '').strip() or 'Модерация'
        dur_sec = parse_admin_duration(dur_str) if action == 'mute' else 0
        if action == 'mute' and not dur_sec:
            return jsonify({'ok': False, 'msg': 'invalid_duration'}), 400
        with db_lock:
            users = load_db(USERS_FILE, {})
            canon = resolve_username_case(raw_target, users)
            if not canon or canon not in users:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
            users[canon]['muted_until'] = (now + dur_sec) if action == 'mute' else 0
            users[canon]['mute_reason'] = reason[:500] if action == 'mute' else ''
            mod_state = my_moderation_state(users[canon])
            save_db(USERS_FILE, users)
        sse_manager.notify_user(canon, {'type': 'moderation', 'my_mod': mod_state})
        sse_manager.notify_all()
        return jsonify({'ok': True, 'username': canon, 'muted': action == 'mute'})

    if action == 'deluser':
        raw_target = str(body.get('username') or '').strip()
        with db_lock:
            users = load_db(USERS_FILE, {})
            canon = resolve_username_case(raw_target, users)
            if not canon or canon not in users:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
            del users[canon]
            save_db(USERS_FILE, users)
        purge_user_data(canon)
        sse_manager.notify_user(canon, {'type': 'logout', 'reason': 'deleted'})
        sse_manager.notify_all()
        return jsonify({'ok': True, 'username': canon})

    if action == 'toggle_user_unlimited':
        raw_target = str(body.get('username') or '').strip()
        if not validate_auth_username(raw_target) or not re.match(USER_REGEX, raw_target) or raw_target.lower() in RESERVED_USERNAMES:
            return jsonify({'ok': False, 'msg': 'invalid_username'}), 400
        with db_lock:
            users = load_db(USERS_FILE, {})
            canon = resolve_username_case(raw_target, users) or raw_target
            if canon not in users:
                users[canon] = {
                    'password': '',
                    'banned': False,
                    'ban_reason': '',
                    'muted_until': 0,
                    'mute_reason': '',
                    'is_admin': False,
                    'two_factor': False,
                    'unlimited_quota': True,
                }
                new_flag = True
            else:
                new_flag = not bool(users[canon].get('unlimited_quota'))
                users[canon]['unlimited_quota'] = new_flag
            save_db(USERS_FILE, users)
        sse_manager.notify_all({'type': 'config_changed'})
        sse_manager.notify_all()
        return jsonify({'ok': True, 'username': canon, 'unlimited_quota': new_flag})

    if action == 'toggle_global_unlimited':
        cur = is_global_quota_unlimited()
        desired = body.get('enabled')
        new_flag = (not cur) if desired is None else bool(desired)
        set_global_quota_unlimited(new_flag, persist=True)
        sse_manager.notify_all({'type': 'config_changed'})
        sse_manager.notify_all()
        return jsonify({'ok': True, 'quota_unlimited_all': new_flag})

    if action == 'set_password':
        raw_target = str(body.get('username') or '').strip()
        new_pwd = body.get('password') or ''
        ok_pwd, pwd_msg, _ = validate_password_strength(new_pwd, username=raw_target)
        if not ok_pwd:
            return jsonify({'ok': False, 'msg': pwd_msg}), 400
        with db_lock:
            users = load_db(USERS_FILE, {})
            canon = resolve_username_case(raw_target, users)
            if not canon or canon not in users:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
            users[canon]['password'] = argon2_hash_polite(new_pwd)
            users[canon]['two_factor'] = True
            save_db(USERS_FILE, users)
        if body.get('clear_sessions', True):
            revoke_all_user_sessions(canon)
        record_security_event(canon, 'password_changed', ip='127.0.0.1', label='Security System')
        return jsonify({'ok': True, 'username': canon})

    if action == 'clear_user_sessions':
        raw_target = str(body.get('username') or '').strip()
        with db_lock:
            users = load_db(USERS_FILE, {})
            canon = resolve_username_case(raw_target, users)
            if not canon or canon not in users:
                return jsonify({'ok': False, 'msg': 'not_found'}), 404
        revoke_all_user_sessions(canon)
        record_security_event(canon, 'sessions_cleared', ip='127.0.0.1', label='Security System')
        return jsonify({'ok': True, 'username': canon})

    if action == 'shutdown':
        _flush_deferred_chat_db()
        threading.Timer(0.15, lambda: os._exit(0)).start()
        return jsonify({'ok': True})

    return jsonify({'ok': False, 'msg': 'unknown_action'}), 400


if __name__ == '__main__':
    managed_mode = '--managed' in sys.argv or os.getenv('ZZ_MANAGED_PANEL', '') == '1'
    get_or_create_panel_token()
    fp = ensure_tls_cert(CERT_PATH, KEY_PATH, quiet=managed_mode)
    if fp and not managed_mode:
        print(f'[TLS] Pin fingerprint (CERT SHA-256): {fp[:16]}…')

    import socket as _sock
    probe_host = '127.0.0.1' if BIND_ADDR in ('0.0.0.0', '::', '') else BIND_ADDR
    try:
        with _sock.create_connection((probe_host, int(BIND_PORT)), timeout=0.35):
            print(f'[ERROR] Port {BIND_PORT} is already in use by another process.', file=sys.stderr)
            sys.exit(2)
    except OSError:
        pass

    if os.name == 'nt':
        try:
            import socketserver as _ss
            from werkzeug.serving import BaseWSGIServer as _BaseWSGI
            _ss.TCPServer.allow_reuse_address = False
            _BaseWSGI.allow_reuse_address = False
        except Exception:
            pass

    pid_file = os.path.join(DATA_DIR, '.server.pid')
    try:
        with open(pid_file, 'w', encoding='utf-8') as pf:
            pf.write(str(os.getpid()))
    except OSError:
        pass

    threading.Thread(target=regular_trash_cleanup, daemon=True).start()
    threading.Thread(target=_redis_watchdog_loop, daemon=True).start()

    if managed_mode and os.getenv('ZZ_BG_POLITE', '1').strip().lower() not in ('0', 'false', 'no'):
        try:
            if os.name == 'nt':
                import ctypes
                ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x00004000)
            elif hasattr(os, 'nice'):
                os.nice(5)
        except Exception:
            pass

    if managed_mode:
        logging.getLogger('werkzeug').setLevel(logging.WARNING)
    else:
        try:
            from bootstrap import ensure_webrtc_turn_creds, print_access_banner
            ensure_webrtc_turn_creds()
            print_access_banner(BIND_PORT)
        except Exception:
            pass
        if SHARED_VAULT:
            print(f'[VAULT] Shared vault FP (do not delete server_data/vault_aes.key): {shared_vault_key_fingerprint()}')
        print_console_help()
        threading.Thread(target=console_manager, daemon=True).start()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(CERT_PATH, KEY_PATH)

    app.run(host=BIND_ADDR, port=BIND_PORT, ssl_context=ctx, threaded=True)
