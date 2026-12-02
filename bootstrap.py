import hashlib
import ipaddress
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)

DEFAULT_BIND_PORT = 47821

DEFAULT_ENV = f"""REDIS_URL=redis://127.0.0.1:6379/0
AUTH_MODE=login
E2EE_REQUIRED=auto
SESSION_COOKIE_SECURE=true
FLASK_ENV=production
LAN_MODE=1
BIND_ADDR=0.0.0.0
BIND_PORT={DEFAULT_BIND_PORT}
CHUNK_SIZE_MB=32
PARALLEL_UPLOADS=8
MOBILE_CHUNK_SIZE_MB=8
MOBILE_PARALLEL_UPLOADS=2
MAX_UPLOAD_SESSIONS_PER_USER=128
MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT=256
MAX_SSE_PER_USER=20
STREAM_BUFFER_SIZE=1048576
SYNC_MIN_INTERVAL_SEC=0
STALE_PART_MAX_AGE_HOURS=48
"""

EXIT_FILE = os.path.join(ROOT, '.bootstrap.exit')
LOG_FILE = os.path.join(ROOT, '.bootstrap.log')


def log(msg, quiet=False):
    line = f'[bootstrap] {msg}'
    if quiet:
        try:
            with open(LOG_FILE, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        except OSError:
            pass
    else:
        print(line, flush=True)


def is_termux():
    return 'TERMUX_VERSION' in os.environ


def is_windows():
    return os.name == 'nt'


def is_macos():
    return sys.platform == 'darwin'


def _is_root():
    if is_windows():
        return False
    geteuid = getattr(os, 'geteuid', None)
    return bool(geteuid and geteuid() == 0)


def run(cmd, **kwargs):
    kwargs.setdefault('stdin', subprocess.DEVNULL)
    return subprocess.run(cmd, cwd=ROOT, **kwargs)


REDIS_PORT_CANDIDATES = (6379, 16379, 6479, 7379)


def _strip_quotes(val):
    s = (val or '').strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return s[1:-1]
    return s


def _docker_cmd():
    exe = shutil.which('docker')
    if exe:
        return exe
    if is_windows():
        for c in (
            os.path.join(os.environ.get('ProgramFiles', ''), 'Docker', 'Docker', 'resources', 'bin', 'docker.exe'),
            os.path.join(os.environ.get('ProgramW6432', ''), 'Docker', 'Docker', 'resources', 'bin', 'docker.exe'),
        ):
            if c and os.path.isfile(c):
                return c
    if is_macos():
        for c in ('/usr/local/bin/docker', '/opt/homebrew/bin/docker', '/Applications/Docker.app/Contents/Resources/bin/docker'):
            if os.path.isfile(c):
                return c
    return None


def _docker_run(args, quiet=True):
    exe = _docker_cmd()
    if not exe:
        return subprocess.CompletedProcess(args, 1)
    kw = {'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL} if quiet else {}
    return run([exe] + list(args), **kw)


def _port_available(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1', int(port)))
        return True
    except OSError:
        return False


def _redis_url_from_env():
    load_dotenv_early()
    return os.environ.get('REDIS_URL', 'redis://127.0.0.1:6379/0')


def _redis_host_port_from_url(url=None):
    url = url or _redis_url_from_env()
    m = re.search(r'://(?:[^@/]*@)?([^:/]+)(?::(\d+))?', url)
    if m:
        host = m.group(1) or '127.0.0.1'
        port = int(m.group(2)) if m.group(2) else 6379
        return host, port
    return '127.0.0.1', 6379


def _redis_port_from_url(url=None):
    return _redis_host_port_from_url(url)[1]


WEAK_TURN_CREDS = frozenset({
    '', '1234', '12345', '12345678', 'password', 'test', 'turn', 'admin', 'secret', 'qwerty',
})


def _patch_env_keys(updates, quiet=False):
    path = os.path.join(ROOT, '.env')
    lines = []
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    pending = dict(updates)
    out = []
    for line in lines:
        key = line.split('=', 1)[0].strip() if '=' in line else ''
        if key in pending:
            out.append(f'{key}={pending.pop(key)}\n')
        else:
            out.append(line)
    for key, val in pending.items():
        out.append(f'{key}={val}\n')
    with open(path, 'w', encoding='utf-8') as f:
        f.writelines(out)
    for key, val in updates.items():
        os.environ[key] = val


def ensure_webrtc_turn_creds(quiet=False):
    load_dotenv_early()
    turn_url = (os.getenv('WEBRTC_TURN_URL') or '').strip()
    if not turn_url:
        return
    user = (os.getenv('WEBRTC_TURN_USER') or '').strip()
    cred = (os.getenv('WEBRTC_TURN_CRED') or '').strip()
    weak = (
        not user or not cred or user == cred or len(cred) < 16
        or cred.lower() in WEAK_TURN_CREDS or user.lower() in WEAK_TURN_CREDS
    )
    if not weak:
        return
    new_user = f'zzturn_{secrets.token_hex(8)}'
    new_cred = secrets.token_urlsafe(32)
    _patch_env_keys({'WEBRTC_TURN_USER': new_user, 'WEBRTC_TURN_CRED': new_cred}, quiet)
    log(
        'WEBRTC TURN login/password regenerated (not your account — only for coturn). '
        'Update turnserver user= to match .env WEBRTC_TURN_USER/CRED',
        quiet,
    )


def _set_redis_url_port(port):
    url = f'redis://127.0.0.1:{port}/0'
    _patch_env_keys({'REDIS_URL': url}, quiet=True)
    log(f'Redis URL set to {url}', quiet=True)
    return url


def _pick_redis_host_port(preferred=None):
    if preferred and _port_available(preferred):
        return preferred
    for p in REDIS_PORT_CANDIDATES:
        if _port_available(p):
            return p
    return 16379


def redis_alive(url=None):
    if url is None:
        url = _redis_url_from_env()
    try:
        from redis import Redis
        Redis.from_url(url, socket_connect_timeout=1.5).ping()
        return True
    except ImportError:
        host, port = _redis_host_port_from_url(url)
        try:
            with socket.create_connection((host, port), timeout=1.5) as sock:
                sock.sendall(b'*1\r\n$4\r\nPING\r\n')
                reply = sock.recv(64)
                return b'PONG' in reply or b'NOAUTH' in reply
        except OSError:
            return False
    except Exception:
        return False


REQUIRED_ENV_DEFAULTS = (
    ('REDIS_URL', 'redis://127.0.0.1:6379/0'),
    ('AUTH_MODE', 'login'),
    ('E2EE_REQUIRED', 'auto'),
    ('SESSION_COOKIE_SECURE', 'true'),
    ('FLASK_ENV', 'production'),
    ('LAN_MODE', '1'),
    ('BIND_ADDR', '0.0.0.0'),
    ('BIND_PORT', str(DEFAULT_BIND_PORT)),
)


def ensure_env(quiet=False):
    path = os.path.join(ROOT, '.env')
    if os.path.exists(path):
        existing_keys = set()
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith('#') and '=' in s:
                        existing_keys.add(s.split('=', 1)[0].strip())
        except OSError:
            existing_keys = set()
        missing = {k: v for k, v in REQUIRED_ENV_DEFAULTS if k not in existing_keys}
        if missing:
            _patch_env_keys(missing, quiet=True)
            log(f'.env updated with defaults ({", ".join(missing.keys())})', quiet)
        else:
            log('.env exists', quiet)
        return
    example = os.path.join(ROOT, '.env.example')
    if os.path.exists(example):
        with open(example, 'r', encoding='utf-8') as f:
            text = f.read()
        text = text.replace('redis://redis:6379', 'redis://127.0.0.1:6379')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
    else:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(DEFAULT_ENV)
    missing_after = {}
    with open(path, 'r', encoding='utf-8') as f:
        present = {l.split('=', 1)[0].strip() for l in f if '=' in l and not l.strip().startswith('#')}
    for k, v in REQUIRED_ENV_DEFAULTS:
        if k not in present:
            missing_after[k] = v
    if missing_after:
        _patch_env_keys(missing_after, quiet=True)
    if not is_windows():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    log('.env created (LAN/VPN defaults)', quiet)


def _deps_stamp_path(py_exe):
    exe_dir = os.path.dirname(os.path.abspath(py_exe))
    parent = os.path.dirname(exe_dir)
    if os.path.basename(parent) == '.venv' or os.path.isfile(os.path.join(parent, 'pyvenv.cfg')):
        return os.path.join(parent, '.deps_stamp')
    return os.path.join(ROOT, '.bootstrap.deps')


def _compute_reqs_signature(py_exe):
    req_path = os.path.join(ROOT, 'requirements.txt')
    raw = b''
    if os.path.isfile(req_path):
        with open(req_path, 'rb') as f:
            raw = f.read()
    h = hashlib.sha256()
    h.update(raw)
    h.update(os.path.abspath(py_exe).encode('utf-8'))
    return h.hexdigest()


def _core_imports_ok(py_exe):
    probe = (
        'import flask, werkzeug, cryptography, argon2, PIL, '
        'itsdangerous, redis, flask_session, flask_limiter'
    )
    r = run([py_exe, '-c', probe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


def _install_reqs_with_py(py_exe, kw):
    stamp_file = _deps_stamp_path(py_exe)
    sig = _compute_reqs_signature(py_exe)
    if os.path.isfile(stamp_file):
        try:
            with open(stamp_file, 'r', encoding='utf-8') as f:
                saved = f.read().strip()
            if saved == sig and _core_imports_ok(py_exe):
                return True
        except OSError:
            pass
    r = run([py_exe, '-m', 'pip', 'install', '--disable-pip-version-check', '-q', '-r', 'requirements.txt'], **kw)
    if r.returncode != 0 and is_termux():
        run(
            ['pkg', 'install', '-y', 'python-cryptography', 'python-pillow', 'libjpeg-turbo', 'libpng'],
            check=False, **kw,
        )
        req_path = os.path.join(ROOT, 'requirements.txt')
        if os.path.isfile(req_path):
            with open(req_path, 'r', encoding='utf-8') as rf:
                filtered = [
                    ln for ln in rf.readlines()
                    if ln.strip() and not ln.strip().lower().startswith('opencv-python')
                ]
            fd, tmp_req = tempfile.mkstemp(prefix='zz_termux_req_', suffix='.txt')
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as wf:
                    wf.writelines(filtered)
                r = run([py_exe, '-m', 'pip', 'install', '--disable-pip-version-check', '-q', '-r', tmp_req], **kw)
            finally:
                try:
                    os.remove(tmp_req)
                except OSError:
                    pass
    if r.returncode == 0 and _core_imports_ok(py_exe):
        try:
            with open(stamp_file, 'w', encoding='utf-8') as f:
                f.write(sig)
        except OSError:
            pass
        return True
    return False


def ensure_pip(quiet=False):
    log('Checking Python dependencies...', quiet)
    kw = {}
    if quiet:
        kw['stdout'] = subprocess.DEVNULL
        kw['stderr'] = subprocess.DEVNULL
    if _install_reqs_with_py(sys.executable, kw):
        log('Python dependencies OK', quiet)
        return True

    if not is_windows() and not is_termux() and sys.prefix == getattr(sys, 'base_prefix', sys.prefix):
        venv_dir = os.path.join(ROOT, '.venv')
        venv_py = os.path.join(venv_dir, 'bin', 'python')
        if not os.path.isfile(venv_py):
            log('System pip is externally managed (PEP 668); creating .venv...', quiet)
            run([sys.executable, '-m', 'venv', venv_dir], **kw)
        if os.path.isfile(venv_py) and _install_reqs_with_py(venv_py, kw):
            launcher = 'python panel.py --autostart' if is_windows() else 'python3 panel.py --autostart'
            log(f'Python dependencies OK (installed into .venv — run via {launcher} or .venv/bin/python)', quiet)
            return True

    log('ERROR: pip install failed — check Python/pip/venv installation', quiet)
    return False


def _docker_running():
    if not _docker_cmd():
        return False
    return _docker_run(['info']).returncode == 0


def _redis_container_host_port():
    exe = _docker_cmd()
    if not exe:
        return None
    r = run([exe, 'port', 'zipzapper-redis', '6379'], capture_output=True, text=True)
    if r.returncode != 0 or not r.stdout:
        return None
    line = r.stdout.strip().splitlines()[-1]
    if ':' not in line:
        return None
    try:
        return int(line.rsplit(':', 1)[-1])
    except ValueError:
        return None


def _remove_redis_container():
    _docker_run(['rm', '-f', 'zipzapper-redis'])


def stop_redis_docker():
    if not _docker_running():
        return False
    return _docker_run(['stop', 'zipzapper-redis']).returncode == 0


def _start_redis_docker():
    if not _docker_running():
        return False
    load_dotenv_early()
    preferred = _redis_port_from_url()
    host_port = _pick_redis_host_port(preferred)

    if _docker_run(['inspect', 'zipzapper-redis']).returncode == 0:
        mapped = _redis_container_host_port()
        if _docker_run(['start', 'zipzapper-redis']).returncode == 0 and mapped:
            time.sleep(1)
            url = f'redis://127.0.0.1:{mapped}/0'
            if redis_alive(url):
                if mapped != preferred:
                    _set_redis_url_port(mapped)
                return True
        log('Recreating Redis container (port conflict or stale container)...', quiet=True)
        _remove_redis_container()

    if not _port_available(host_port):
        host_port = _pick_redis_host_port(None)

    if _docker_run([
        'run', '-d', '--name', 'zipzapper-redis',
        '-p', f'127.0.0.1:{host_port}:6379',
        '--restart', 'unless-stopped', 'redis:7-alpine',
    ]).returncode != 0:
        return False
    _set_redis_url_port(host_port)
    time.sleep(1)
    return redis_alive()


def _start_redis_native():
    port = _redis_port_from_url()
    redis_srv = shutil.which('redis-server')
    if not redis_srv and is_macos():
        for cand in ('/opt/homebrew/bin/redis-server', '/usr/local/bin/redis-server'):
            if os.path.isfile(cand):
                redis_srv = cand
                break
    if redis_srv:
        run(
            [redis_srv, '--daemonize', 'yes', '--port', str(port), '--bind', '127.0.0.1'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)
        if redis_alive():
            return True
    if is_macos():
        brew = shutil.which('brew') or ('/opt/homebrew/bin/brew' if os.path.isfile('/opt/homebrew/bin/brew') else None) or ('/usr/local/bin/brew' if os.path.isfile('/usr/local/bin/brew') else None)
        if brew:
            run([brew, 'services', 'start', 'redis'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.6)
            if redis_alive():
                return True
    if is_termux():
        run(['pkg', 'install', '-y', 'redis'], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        run(
            ['redis-server', '--daemonize', 'yes', '--port', str(port), '--bind', '127.0.0.1'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)
        return redis_alive()
    if not is_windows() and not is_macos():
        prefix = []
        if not _is_root():
            if shutil.which('sudo'):
                prefix = ['sudo', '-n']
            else:
                return False
        for svc in (
            ['systemctl', 'start', 'redis-server'],
            ['systemctl', 'start', 'redis'],
            ['service', 'redis-server', 'start'],
        ):
            if shutil.which(svc[0]):
                run(prefix + svc, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(0.5)
                if redis_alive():
                    return True
    return False


def cpu_arch_normalized():
    raw = (os.environ.get('PROCESSOR_ARCHITEW6432') or os.environ.get('PROCESSOR_ARCHITECTURE') or platform.machine() or '').strip().lower()
    if raw in ('arm64', 'aarch64', 'armv8l', 'armv8b'):
        return 'arm64'
    if raw in ('amd64', 'x86_64', 'x64'):
        return 'amd64'
    return raw or 'amd64'


def get_system_memory_info():
    total_b = 0
    avail_b = 0
    if is_windows():
        try:
            import ctypes

            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ('dwLength', ctypes.c_ulong),
                    ('dwMemoryLoad', ctypes.c_ulong),
                    ('ullTotalPhys', ctypes.c_ulonglong),
                    ('ullAvailPhys', ctypes.c_ulonglong),
                    ('ullTotalPageFile', ctypes.c_ulonglong),
                    ('ullAvailPageFile', ctypes.c_ulonglong),
                    ('ullTotalVirtual', ctypes.c_ulonglong),
                    ('ullAvailVirtual', ctypes.c_ulonglong),
                    ('ullAvailExtendedVirtual', ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_b = int(stat.ullTotalPhys)
                avail_b = int(stat.ullAvailPhys)
        except Exception:
            pass
    elif os.path.isfile('/proc/meminfo'):
        try:
            mem_kb = {}
            with open('/proc/meminfo', 'r', encoding='utf-8', errors='ignore') as fh:
                for ln in fh:
                    if ':' in ln:
                        k, v = ln.split(':', 1)
                        nums = v.strip().split()
                        if nums and nums[0].isdigit():
                            mem_kb[k.strip()] = int(nums[0]) * 1024
            total_b = mem_kb.get('MemTotal', 0)
            avail_b = mem_kb.get('MemAvailable') or (mem_kb.get('MemFree', 0) + mem_kb.get('Cached', 0))
        except Exception:
            pass
    elif is_macos():
        try:
            r = subprocess.run(['sysctl', '-n', 'hw.memsize'], capture_output=True, text=True, timeout=2, stdin=subprocess.DEVNULL)
            if r.returncode == 0 and r.stdout.strip().isdigit():
                total_b = int(r.stdout.strip())
                avail_b = int(total_b * 0.55)
        except Exception:
            pass
    if total_b <= 0:
        total_b = 4 * (1024 ** 3)
    if avail_b <= 0:
        avail_b = total_b // 2
    return total_b, avail_b


def get_cpu_brand():
    if is_windows():
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as k:
                val, _ = winreg.QueryValueEx(k, 'ProcessorNameString')
                if val and str(val).strip():
                    return re.sub(r'\s+', ' ', str(val).strip())
        except Exception:
            pass
    elif os.path.isfile('/proc/cpuinfo'):
        try:
            with open('/proc/cpuinfo', 'r', encoding='utf-8', errors='ignore') as fh:
                for ln in fh:
                    if ln.lower().startswith(('model name', 'hardware', 'processor')):
                        parts = ln.split(':', 1)
                        if len(parts) == 2 and parts[1].strip() and not parts[1].strip().isdigit():
                            return re.sub(r'\s+', ' ', parts[1].strip())
        except Exception:
            pass
    elif is_macos():
        try:
            r = subprocess.run(['sysctl', '-n', 'machdep.cpu.brand_string'], capture_output=True, text=True, timeout=2, stdin=subprocess.DEVNULL)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except Exception:
            pass
    return platform.processor() or cpu_arch_normalized()


HW_PRESET_TABLE = {
    'minimal_safe': {
        'chunk_size_mb': 4,
        'parallel_uploads': 1,
        'mobile_chunk_size_mb': 4,
        'mobile_parallel_uploads': 1,
        'max_upload_sessions': 12,
        'max_inflight_chunks': 8,
        'stream_buffer_bytes': 256 * 1024,
        'argon2_sem': 1,
        'max_sse_per_user': 6,
        'redis_pool_max': 24,
    },
    'mobile_low': {
        'chunk_size_mb': 8,
        'parallel_uploads': 2,
        'mobile_chunk_size_mb': 4,
        'mobile_parallel_uploads': 2,
        'max_upload_sessions': 24,
        'max_inflight_chunks': 20,
        'stream_buffer_bytes': 512 * 1024,
        'argon2_sem': 2,
        'max_sse_per_user': 12,
        'redis_pool_max': 48,
    },
    'standard': {
        'chunk_size_mb': 32,
        'parallel_uploads': 6,
        'mobile_chunk_size_mb': 8,
        'mobile_parallel_uploads': 2,
        'max_upload_sessions': 96,
        'max_inflight_chunks': 96,
        'stream_buffer_bytes': 1024 * 1024,
        'argon2_sem': 4,
        'max_sse_per_user': 20,
        'redis_pool_max': 96,
    },
    'high_perf': {
        'chunk_size_mb': 32,
        'parallel_uploads': 10,
        'mobile_chunk_size_mb': 8,
        'mobile_parallel_uploads': 3,
        'max_upload_sessions': 160,
        'max_inflight_chunks': 192,
        'stream_buffer_bytes': 2 * 1024 * 1024,
        'argon2_sem': 6,
        'max_sse_per_user': 32,
        'redis_pool_max': 160,
    },
    'enthusiast': {
        'chunk_size_mb': 64,
        'parallel_uploads': 12,
        'mobile_chunk_size_mb': 12,
        'mobile_parallel_uploads': 4,
        'max_upload_sessions': 256,
        'max_inflight_chunks': 320,
        'stream_buffer_bytes': 4 * 1024 * 1024,
        'argon2_sem': 10,
        'max_sse_per_user': 48,
        'redis_pool_max': 256,
    },
    'workstation': {
        'chunk_size_mb': 96,
        'parallel_uploads': 16,
        'mobile_chunk_size_mb': 16,
        'mobile_parallel_uploads': 4,
        'max_upload_sessions': 384,
        'max_inflight_chunks': 448,
        'stream_buffer_bytes': 8 * 1024 * 1024,
        'argon2_sem': 14,
        'max_sse_per_user': 64,
        'redis_pool_max': 384,
    },
    'extreme_server': {
        'chunk_size_mb': 128,
        'parallel_uploads': 24,
        'mobile_chunk_size_mb': 16,
        'mobile_parallel_uploads': 6,
        'max_upload_sessions': 512,
        'max_inflight_chunks': 640,
        'stream_buffer_bytes': 16 * 1024 * 1024,
        'argon2_sem': 20,
        'max_sse_per_user': 96,
        'redis_pool_max': 512,
    },
}


def detect_hardware_profile(preset_override=None):
    load_dotenv_early()
    threads = max(1, int(os.cpu_count() or 4))
    total_b, avail_b = get_system_memory_info()
    total_gb = round(total_b / (1024 ** 3), 1)
    avail_gb = round(avail_b / (1024 ** 3), 1)
    cpu_name = get_cpu_brand()
    cpu_low = str(cpu_name or '').lower()

    raw_preset = str(preset_override if preset_override is not None else os.getenv('HW_PRESET', 'auto')).strip().lower()
    ultra_weak_soc = any(tag in cpu_low for tag in ('helio g8', 'helio g7', 'helio g3', 'helio p', 'mt676', 'mt673', 'sc9863', 'ums9230', 'unisoc t60'))

    if raw_preset in HW_PRESET_TABLE:
        tier = raw_preset
        preset_mode = raw_preset
    else:
        preset_mode = 'auto'
        if ultra_weak_soc or total_gb < 3.2 or threads <= 2:
            tier = 'minimal_safe'
        elif is_termux() or total_gb < 5.5 or threads <= 4:
            tier = 'mobile_low'
        elif total_gb >= 90.0 and threads >= 28:
            tier = 'extreme_server'
        elif total_gb >= 46.0 and threads >= 20:
            tier = 'workstation'
        elif total_gb >= 24.0 and threads >= 12:
            tier = 'enthusiast'
        elif total_gb >= 14.0 and threads >= 8:
            tier = 'high_perf'
        else:
            tier = 'standard'

    cfg = dict(HW_PRESET_TABLE[tier])
    return {
        'tier': tier,
        'preset_mode': preset_mode,
        'cpu_name': cpu_name,
        'cpu_threads': threads,
        'total_ram_gb': total_gb,
        'avail_ram_gb': avail_gb,
        'total_ram_bytes': total_b,
        **cfg,
    }


def get_docker_download_info():
    arch = cpu_arch_normalized()
    if is_termux():
        return ('Android Termux (native pkg install redis)', 'https://wiki.termux.com/wiki/Package_Management')
    if is_windows():
        if arch == 'arm64':
            return ('Windows 10/11 ARM64', 'https://desktop.docker.com/win/main/arm64/Docker%20Desktop%20installer.exe')
        return ('Windows 10/11 x64 (AMD64/Intel)', 'https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20installer.exe')
    if is_macos():
        if arch == 'arm64':
            return ('macOS Apple Silicon (M1/M2/M3/M4)', 'https://desktop.docker.com/mac/main/arm64/Docker.dmg')
        return ('macOS Intel (x86_64)', 'https://desktop.docker.com/mac/main/amd64/Docker.dmg')
    return (f'Linux ({arch})', 'https://docs.docker.com/engine/install/')


def get_python_download_info():
    arch = cpu_arch_normalized()
    if is_windows():
        if arch == 'arm64':
            return ('Windows ARM64', 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-arm64.exe')
        return ('Windows x64', 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe')
    if is_macos():
        return ('macOS Universal2 (Apple Silicon + Intel)', 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-macos11.pkg')
    return (f'Linux ({arch})', 'https://www.python.org/downloads/source/')


def docker_redis_container_running():
    exe = _docker_cmd()
    if not exe or not _docker_running():
        return False
    r = run([exe, 'inspect', '-f', '{{.State.Running}}', 'zipzapper-redis'], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip().lower() == 'true'


def ensure_redis(quiet=False, install=False):
    load_dotenv_early()
    disable_docker = os.getenv('DISABLE_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes')
    if not disable_docker and _docker_running():
        mapped = _redis_container_host_port()
        if mapped:
            cand_url = f'redis://127.0.0.1:{mapped}/0'
            if redis_alive(cand_url):
                cur_host, cur_port = _redis_host_port_from_url()
                if cur_port != mapped and os.getenv('ZZ_CUSTOM_REDIS_URL') != '1':
                    _set_redis_url_port(mapped)
                log(f'Redis OK (attached to running Docker zipzapper-redis :{mapped})', quiet)
                return True
        if _start_redis_docker():
            log('Redis OK (Docker zipzapper-redis started)', quiet)
            return True

    if redis_alive():
        log('Redis already running', quiet)
        return True
    use_docker = os.getenv('AUTO_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes')
    if _start_redis_native():
        log('Redis OK (native)', quiet)
        return True
    if use_docker and not disable_docker and _start_redis_docker():
        log('Redis OK (Docker)', quiet)
        return True
    if install and not is_windows() and not is_termux():
        if _run_installer_script(quiet) and (_start_redis_native() or redis_alive()):
            log('Redis OK', quiet)
            return True
    log('Using built-in local session storage (external Redis not required)', quiet)
    return False


def _find_docker_desktop():
    cands = [
        os.path.join(os.environ.get('ProgramFiles', ''), 'Docker', 'Docker', 'Docker Desktop.exe'),
        os.path.join(os.environ.get('ProgramW6432', ''), 'Docker', 'Docker', 'Docker Desktop.exe'),
        os.path.join(os.environ.get('LocalAppData', ''), 'Docker', 'Docker', 'Docker Desktop.exe'),
    ]
    for c in cands:
        if c and os.path.exists(c):
            return c
    return None


def _find_docker_app_mac():
    cands = [
        '/Applications/Docker.app',
        os.path.expanduser('~/Applications/Docker.app'),
    ]
    for c in cands:
        if os.path.isdir(c):
            return c
    return None


def start_docker_desktop(quiet=False):
    if is_macos():
        app_p = _find_docker_app_mac()
        if not app_p:
            return False
        try:
            subprocess.Popen(['open', '-a', app_p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            log('Launching Docker.app on macOS...', quiet)
            return True
        except OSError:
            return False
    exe = _find_docker_desktop()
    if not exe:
        return False
    try:
        subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log('Launching Docker Desktop engine...', quiet)
        return True
    except OSError:
        return False


def wait_for_docker(timeout=45, quiet=False):
    deadline = time.time() + timeout
    announced = False
    while time.time() < deadline:
        if _docker_running():
            return True
        if not announced:
            log('Waiting for Docker engine to come online...', quiet)
            announced = True
        time.sleep(2)
    return False


def winget_available():
    return is_windows() and shutil.which('winget') is not None


def winget_install_docker(quiet=False):
    if not winget_available():
        return False
    log('Installing Docker Desktop via winget (this can take a few minutes)...', quiet)
    r = run([
        'winget', 'install', '-e', '--id', 'Docker.DockerDesktop',
        '--silent', '--accept-package-agreements', '--accept-source-agreements'
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode in (0, -1978335189)


def _run_installer_script(quiet=False):
    if is_windows():
        ps = os.path.join(ROOT, 'scripts', 'install-windows.ps1')
        if os.path.exists(ps) and shutil.which('powershell'):
            log('Running background dependency installer (install-windows.ps1)...', quiet)
            run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ps],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        return False
    sh = os.path.join(ROOT, 'scripts', 'install-unix.sh')
    if os.path.exists(sh) and shutil.which('bash'):
        log('Running background dependency installer (install-unix.sh)...', quiet)
        kw = {'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL} if quiet else {}
        run(['bash', sh], **kw)
        return True
    return False


def ensure_docker(quiet=False, install=False, wait=True):
    if is_macos():
        if _docker_running():
            log('Docker OK', quiet)
            return True
        if start_docker_desktop(quiet) and wait and wait_for_docker(45, quiet):
            log('Docker engine ready', quiet)
            return True
        return False
    if not is_windows():
        return _docker_running() or True
    exe = _docker_cmd()
    if exe:
        if _docker_running():
            log('Docker OK', quiet)
            return True
        if start_docker_desktop(quiet) and wait and wait_for_docker(45, quiet):
            log('Docker engine ready', quiet)
            return True
        if _docker_running():
            return True
        log('Docker is installed but engine is not running.', quiet)
        return False
    if install and (winget_install_docker(quiet) or _run_installer_script(quiet)):
        if _docker_running():
            return True
        if start_docker_desktop(quiet) and wait_for_docker(60, quiet):
            return True
    return False


def try_firewall(quiet=False):
    load_dotenv_early()
    port = os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT))
    if is_windows() and shutil.which('netsh'):
        run(['netsh', 'advfirewall', 'firewall', 'add', 'rule',
             'name=ZipZapper', 'dir=in', 'action=allow', 'protocol=TCP', f'localport={port}'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log('Firewall rule added (if admin)', quiet)
    elif not is_windows() and not is_termux() and shutil.which('ufw'):
        if _is_root():
            run(['ufw', 'allow', f'{port}/tcp'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            log('ufw allow applied', quiet)
        elif shutil.which('sudo'):
            r = run(['sudo', '-n', 'ufw', 'allow', f'{port}/tcp'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r.returncode == 0:
                log('ufw allow applied via passwordless sudo', quiet)


def load_dotenv_early():
    env_path = os.path.join(ROOT, '.env')
    if not os.path.exists(env_path):
        return
    with open(env_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                os.environ.setdefault(k.strip(), _strip_quotes(v))


TRUSTED_NETS = (
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('100.64.0.0/10'),
    ipaddress.ip_network('26.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
)

BRAILLE_SPINNER = ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')
SPLASH_PHASES = (
    (0, 8, 'LOADING CORE'),
    (8, 16, 'CHECKING STORAGE'),
    (16, 24, 'PREPARING CRYPTO'),
    (24, 999, 'STARTING HUB'),
)


def _clean_ip(raw):
    if not raw:
        return None
    clean = raw.split('%')[0].strip()
    if clean.startswith('::ffff:'):
        clean = clean[7:]
    return clean


def is_trusted_client_ip(ip):
    clean = _clean_ip(ip)
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return any(addr in net for net in TRUSTED_NETS)


def is_private_ip(ip):
    return is_trusted_client_ip(ip)


def _looks_like_ip(name):
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def classify_ip(ip):
    clean = _clean_ip(ip)
    if not clean:
        return None
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return None
    if addr.is_loopback:
        return 'local'
    if addr in TRUSTED_NETS[3]:
        return 'tailscale'
    if addr in TRUSTED_NETS[4]:
        return 'vpn'
    if any(addr in net for net in TRUSTED_NETS[:3]):
        return 'lan'
    if addr in TRUSTED_NETS[5]:
        return 'lan'
    return 'other'


def gather_ip_names():
    names = {'127.0.0.1', 'localhost'}
    skip_if_re = re.compile(r'^(?:lo|docker\d*|br-|veth|virbr|vboxnet|vmnet)', re.I)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.8)
            s.connect(('1.1.1.1', 80))
            names.add(s.getsockname()[0])
    except OSError:
        pass
    try:
        if os.name == 'nt':
            out = subprocess.run(
                ['powershell', '-NoProfile', '-Command',
                 "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254*' -and $_.InterfaceAlias -notmatch 'vEthernet|WSL|Hyper-V|VirtualBox|VMware|Docker|Loopback' }).IPAddress"],
                capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL,
            )
            if out.returncode == 0:
                for line in out.stdout.splitlines():
                    line = line.strip()
                    if line and re.match(r'^\d+\.\d+\.\d+\.\d+$', line):
                        names.add(line)
            if len(names) <= 2:
                hostname = socket.gethostname()
                for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
                    names.add(info[4][0])
        else:
            if shutil.which('ip'):
                out = subprocess.run(
                    ['ip', '-4', '-o', 'addr', 'show'],
                    capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                )
                if out.returncode == 0:
                    for line in out.stdout.splitlines():
                        parts = line.split()
                        ifname = parts[1] if len(parts) > 1 else ''
                        if skip_if_re.match(ifname):
                            continue
                        m = re.search(r'\binet\s+(\d+\.\d+\.\d+\.\d+)', line)
                        if m:
                            ip_str = m.group(1)
                            if not ip_str.startswith('169.254.'):
                                names.add(ip_str)
            if is_macos() and shutil.which('ipconfig'):
                for iface in ('en0', 'en1', 'bridge100'):
                    out = subprocess.run(
                        ['ipconfig', 'getifaddr', iface],
                        capture_output=True, text=True, timeout=3, stdin=subprocess.DEVNULL,
                    )
                    if out.returncode == 0:
                        ip_str = out.stdout.strip()
                        if re.match(r'^\d+\.\d+\.\d+\.\d+$', ip_str) and not ip_str.startswith('169.254.'):
                            names.add(ip_str)
            if len(names) <= 2 and not is_macos() and shutil.which('hostname'):
                out = subprocess.run(
                    ['hostname', '-I'],
                    capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                )
                if out.returncode == 0:
                    for part in out.stdout.split():
                        if re.match(r'^\d+\.\d+\.\d+\.\d+$', part) and not part.startswith('169.254.'):
                            names.add(part)
            if len(names) <= 2 and shutil.which('ifconfig'):
                out = subprocess.run(
                    ['ifconfig'],
                    capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                )
                if out.returncode == 0:
                    for m in re.finditer(r'\binet(?:\s+addr:|\s+)(\d+\.\d+\.\d+\.\d+)', out.stdout):
                        ip_str = m.group(1)
                        if not ip_str.startswith('169.254.'):
                            names.add(ip_str)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        if shutil.which('tailscale'):
            out = subprocess.run(
                ['tailscale', 'ip', '-4'],
                capture_output=True, text=True, timeout=4, stdin=subprocess.DEVNULL,
            )
            if out.returncode == 0:
                for line in out.stdout.splitlines():
                    line = line.strip()
                    if line and re.match(r'^\d+\.\d+\.\d+\.\d+$', line):
                        names.add(line)
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted(names, key=lambda x: (not _looks_like_ip(x), x))


def zipzapper_scan_ports(primary=None):
    p = int(primary or os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))
    ports = [p]
    for leg in (DEFAULT_BIND_PORT, 5000):
        if leg not in ports:
            ports.append(leg)
    return ports


def build_access_urls(port=None):
    port = int(port or os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))
    grouped = {'local': [], 'lan': [], 'tailscale': [], 'vpn': [], 'other': []}
    seen = set()
    for name in gather_ip_names():
        if name == 'localhost':
            url = f'https://127.0.0.1:{port}'
            if url not in seen:
                grouped['local'].append(url)
                seen.add(url)
            continue
        cat = classify_ip(name)
        if not cat:
            continue
        url = f'https://{name}:{port}'
        if url in seen:
            continue
        seen.add(url)
        grouped.get(cat, grouped['other']).append(url)
    if not grouped['local']:
        grouped['local'].append(f'https://127.0.0.1:{port}')
    return grouped


def print_access_banner(port=None):
    port = int(port or os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))
    urls = build_access_urls(port)
    print('=' * 54)
    print('  ZipZapper - open in browser (accept cert once)')
    print('-' * 54)
    labels = (
        ('local', 'LOCAL'),
        ('lan', 'Wi-Fi / LAN'),
        ('tailscale', 'Tailscale'),
        ('vpn', 'VPN (Radmin etc.)'),
    )
    for key, label in labels:
        for url in urls.get(key, []):
            print(f'  [{label:<14}] {url}')
    for url in urls.get('other', []):
        print(f'  [{"OTHER":<14}] {url}')
    print('=' * 54)
    print('  LAN + Tailscale + Radmin VPN clients use relaxed LAN mode.')
    if not is_windows() and not is_termux() and shutil.which('ufw'):
        print(f'  [Linux UFW] If LAN devices cannot connect: sudo ufw allow {port}/tcp')
    print('=' * 54)


def _splash_phase_label(tick):
    for start, end, label in SPLASH_PHASES:
        if start <= tick < end:
            return label
    return SPLASH_PHASES[-1][2]


def _is_tty():
    return bool(getattr(sys.stdout, 'isatty', lambda: False)())


def _splash_clear():
    if not _is_tty():
        return
    if os.name == 'nt':
        os.system('cls')
    else:
        sys.stdout.write('\033[2J\033[H')
        sys.stdout.flush()


def _splash_poll_done(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw = f.read().strip()
        if raw == '':
            return None
        return int(raw)
    except (OSError, ValueError):
        return None


def _splash_frame(tick, title, subtitle, phase, poll_file):
    if not _is_tty():
        return
    b = BRAILLE_SPINNER[tick % len(BRAILLE_SPINNER)]
    print('=' * 54)
    print(f'  {title}')
    if subtitle:
        print(f'  {subtitle}')
    print('=' * 54)
    print()
    print(f'           {phase}  [ {b} ]')
    if poll_file:
        print()
        print('           Preparing environment in background...')
    print()
    print('=' * 54)


def run_splash(title, subtitle, poll_file, min_frames=16):
    if not _is_tty():
        while True:
            done = _splash_poll_done(poll_file)
            if done is not None:
                return done
            time.sleep(0.1)
    tick = 0
    while True:
        done = _splash_poll_done(poll_file)
        if done is not None and tick >= min_frames:
            return done
        _splash_clear()
        _splash_frame(tick, title, subtitle, _splash_phase_label(tick), poll_file)
        tick += 1
        time.sleep(0.08)


def print_urls():
    load_dotenv_early()
    print_access_banner(os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))


def run_infra(quiet=False):
    ensure_python(quiet)
    load_dotenv_early()
    disable_docker = os.getenv('DISABLE_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes')
    if not disable_docker and is_windows() and not redis_alive() and os.getenv('AUTO_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes'):
        ensure_docker(quiet, install=False, wait=True)
    ensure_redis(quiet, install=False)
    return 0


def run_autostart(quiet=True):
    if quiet:
        try:
            open(LOG_FILE, 'w', encoding='utf-8').close()
        except OSError:
            pass
    ensure_python(quiet)
    ensure_env(quiet)
    load_dotenv_early()
    if not ensure_pip(quiet):
        return 1
    disable_docker = os.getenv('DISABLE_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes')
    if not disable_docker and is_windows() and not redis_alive() and os.getenv('AUTO_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes'):
        ensure_docker(quiet, install=False, wait=True)
    ensure_redis(quiet, install=False)
    try_firewall(quiet)
    ensure_webrtc_turn_creds(quiet)
    log('All systems ready', quiet)
    return 0


def run_prepare(quiet=False):
    if quiet:
        try:
            open(LOG_FILE, 'w', encoding='utf-8').close()
        except OSError:
            pass
    ensure_env(quiet)
    load_dotenv_early()
    if not ensure_pip(quiet):
        return 1
    try_firewall(quiet)
    return 0


def ensure_python(quiet=False):
    if sys.version_info < (3, 10):
        log(f'WARN: Python {sys.version_info.major}.{sys.version_info.minor} — 3.10+ recommended', quiet)


def write_exit(code):
    try:
        with open(EXIT_FILE, 'w', encoding='utf-8') as f:
            f.write(str(int(code)))
    except OSError:
        pass


def main():
    import argparse
    ap = argparse.ArgumentParser(description='ZipZapper zero-click setup')
    ap.add_argument('--infra', action='store_true', help='Docker + Redis check (sync)')
    ap.add_argument('--autostart', action='store_true', help='Full background chain: env + pip + Redis + firewall')
    ap.add_argument('--wait-docker', action='store_true', help='Start Docker Desktop and wait until the engine is ready')
    ap.add_argument('--prepare', action='store_true', help='.env + pip + firewall (background-safe)')
    ap.add_argument('--env', action='store_true')
    ap.add_argument('--pip', action='store_true')
    ap.add_argument('--redis', action='store_true')
    ap.add_argument('--urls', action='store_true')
    ap.add_argument('--firewall', action='store_true')
    ap.add_argument('--all', action='store_true')
    ap.add_argument('--quiet', action='store_true', help='Log to .bootstrap.log only')
    ap.add_argument('--splash', action='store_true', help='Braille terminal loader')
    ap.add_argument('--poll', default='.bootstrap.exit')
    ap.add_argument('--min-frames', type=int, default=16)
    ap.add_argument('--once', type=int, default=0)
    ap.add_argument('--title', default='ZIPZAPPER LOCAL ENCRYPTED HUB')
    ap.add_argument('--subtitle', default='ZipZapper bootstrap')
    args = ap.parse_args()

    if args.splash:
        if args.once:
            if _is_tty():
                for tick in range(args.once):
                    _splash_clear()
                    _splash_frame(tick, args.title, args.subtitle, _splash_phase_label(tick), None)
                    time.sleep(0.08)
            return 0
        code = run_splash(args.title, args.subtitle, args.poll, args.min_frames)
        return max(0, min(code, 255))

    if args.autostart:
        code = run_autostart(args.quiet)
        if args.quiet:
            write_exit(code)
        return code

    if args.wait_docker:
        ok = ensure_docker(args.quiet, install=True, wait=True)
        return 0 if ok else 1

    if args.prepare and not any((args.infra, args.all, args.env, args.pip, args.redis, args.urls, args.firewall)):
        code = run_prepare(args.quiet)
        if args.quiet:
            write_exit(code)
        return code

    if not any((args.infra, args.prepare, args.env, args.pip, args.redis, args.urls, args.firewall, args.all)):
        args.all = True

    q = args.quiet
    code = 0
    if args.all or args.infra:
        code = run_infra(q)
        if code != 0:
            if q:
                write_exit(code)
            return code
    if args.all or args.prepare or args.env or args.pip or args.firewall:
        if args.env or args.all:
            ensure_env(q)
        load_dotenv_early()
        if args.pip or args.all or args.prepare:
            if not ensure_pip(q):
                code = 1
        if args.firewall or args.all or args.prepare:
            try_firewall(q)
    if args.all or args.redis:
        if not args.infra:
            ensure_redis(q)
    if (args.all or args.urls) and not q:
        print_urls()
    if q:
        write_exit(code)
    return code


if __name__ == '__main__':
    sys.exit(main())
