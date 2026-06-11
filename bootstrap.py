import ipaddress
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)

DEFAULT_BIND_PORT = 47821

DEFAULT_ENV = f"""REDIS_URL=redis://127.0.0.1:6379/0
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
MAX_SSE_PER_USER=20
STREAM_BUFFER_SIZE=1048576
SYNC_MIN_INTERVAL_SEC=0
MAX_UPLOAD_SESSIONS_PER_USER=16
MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT=0
STALE_PART_MAX_AGE_HOURS=48
E2EE_REQUIRED=1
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


def run(cmd, **kwargs):
    return subprocess.run(cmd, cwd=ROOT, **kwargs)


REDIS_PORT_CANDIDATES = (6379, 16379, 6479, 7379)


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


def _redis_port_from_url(url=None):
    url = url or _redis_url_from_env()
    m = re.search(r':(\d+)(?:/|$)', url)
    return int(m.group(1)) if m else 6379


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
    """TURN user/password are separate from ZipZapper accounts — auto-randomize weak values."""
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
    path = os.path.join(ROOT, '.env')
    lines = []
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    out, found = [], False
    for line in lines:
        if line.strip().startswith('REDIS_URL='):
            out.append(f'REDIS_URL={url}\n')
            found = True
        else:
            out.append(line)
    if not found:
        out.append(f'REDIS_URL={url}\n')
    with open(path, 'w', encoding='utf-8') as f:
        f.writelines(out)
    os.environ['REDIS_URL'] = url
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
        Redis.from_url(url, socket_connect_timeout=2).ping()
        return True
    except Exception:
        return False


def ensure_env(quiet=False):
    path = os.path.join(ROOT, '.env')
    if os.path.exists(path):
        log('.env exists', quiet)
        return
    example = os.path.join(ROOT, '.env.example')
    if os.path.exists(example):
        with open(example, 'r', encoding='utf-8') as f:
            text = f.read()
        text = text.replace('redis://redis:6379', 'redis://127.0.0.1:6379')
        if 'BIND_ADDR=' not in text:
            text += f'\nBIND_ADDR=0.0.0.0\nBIND_PORT={DEFAULT_BIND_PORT}\n'
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
    else:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(DEFAULT_ENV)
    log('.env created (LAN/VPN defaults)', quiet)


def ensure_pip(quiet=False):
    log('Installing Python dependencies...', quiet)
    kw = {}
    if quiet:
        kw['stdout'] = subprocess.DEVNULL
        kw['stderr'] = subprocess.DEVNULL
    r = run([sys.executable, '-m', 'pip', 'install', '-q', '-r', 'requirements.txt'], **kw)
    if r.returncode != 0:
        log('WARN: pip install had errors', quiet)
        return False
    log('Python dependencies OK', quiet)
    return True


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
    if shutil.which('redis-server'):
        run(['redis-server', '--daemonize', 'yes', '--port', '6379', '--bind', '127.0.0.1'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        return redis_alive()
    if is_termux():
        run(['pkg', 'install', '-y', 'redis'], check=False)
        run(['redis-server', '--daemonize', 'yes'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        return redis_alive()
    for svc in (['systemctl', 'start', 'redis-server'],
                ['systemctl', 'start', 'redis'],
                ['service', 'redis-server', 'start']):
        if shutil.which(svc[0]):
            run(svc, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)
            if redis_alive():
                return True
    return False


def ensure_redis(quiet=False, install=True):
    if redis_alive():
        log('Redis already running', quiet)
        return True
    log('Starting Redis...', quiet)
    if _start_redis_docker() or _start_redis_native():
        log('Redis OK', quiet)
        return True
    if install and not is_windows() and not is_termux():
        if _run_installer_script(quiet) and (_start_redis_native() or redis_alive()):
            log('Redis OK', quiet)
            return True
    log('ERROR: Could not start Redis', quiet)
    if not quiet:
        if is_windows():
            if _docker_cmd():
                log('Docker is installed but Redis did not start.')
                log('Windows may reserve port 6379 — bootstrap tries 16379 automatically. Start Docker Desktop and rerun auto.bat.')
            else:
                log('Install Docker Desktop, start it, rerun.')
                run(['cmd', '/c', 'start', '', 'https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe'])
        elif is_termux():
            log('Run: pkg install redis && redis-server --daemonize yes')
        else:
            log('Run: sudo apt install redis-server  OR  install Docker')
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


def start_docker_desktop(quiet=False):
    exe = _find_docker_desktop()
    if not exe:
        return False
    try:
        subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log('Launching Docker Desktop engine...', quiet)
        return True
    except OSError:
        return False


def wait_for_docker(timeout=120, quiet=False):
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
        run(['bash', sh], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    return False


def ensure_docker(quiet=False, install=True, wait=True):
    if not is_windows():
        return True
    exe = _docker_cmd()
    if exe:
        if _docker_running():
            log('Docker OK', quiet)
            return True
        if start_docker_desktop(quiet) and wait and wait_for_docker(150, quiet):
            log('Docker engine ready', quiet)
            return True
        if _docker_running():
            return True
        log('Docker is installed but the engine is not running — start Docker Desktop and rerun.', quiet)
        return False
    if install and (winget_install_docker(quiet) or _run_installer_script(quiet)):
        if _docker_running():
            return True
        if start_docker_desktop(quiet) and wait_for_docker(180, quiet):
            return True
    log('Docker not found — opening installer page', quiet)
    if not quiet:
        run(['cmd', '/c', 'start', '', 'https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe'])
    return False


def try_firewall(quiet=False):
    load_dotenv_early()
    port = os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT))
    if is_windows() and shutil.which('netsh'):
        run(['netsh', 'advfirewall', 'firewall', 'add', 'rule',
             'name=ZipZapper', 'dir=in', 'action=allow', 'protocol=TCP', f'localport={port}'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log('Firewall rule added (if admin)', quiet)
    elif shutil.which('ufw'):
        run(['ufw', 'allow', f'{port}/tcp'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log('ufw allow attempted', quiet)


def load_dotenv_early():
    env_path = os.path.join(ROOT, '.env')
    if not os.path.exists(env_path):
        return
    with open(env_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                os.environ.setdefault(k.strip(), v.strip())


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
    (8, 16, 'MOUNTING DISKS'),
    (16, 24, 'STABILIZING FLOW'),
    (24, 999, 'ENCRYPTING PATHS'),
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
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.8)
            s.connect(('1.1.1.1', 80))
            names.add(s.getsockname()[0])
    except OSError:
        pass
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            names.add(info[4][0])
    except OSError:
        pass
    try:
        if os.name == 'nt':
            out = subprocess.run(
                ['powershell', '-NoProfile', '-Command',
                 "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254*' }).IPAddress"],
                capture_output=True, text=True, timeout=8
            )
            if out.returncode == 0:
                for line in out.stdout.splitlines():
                    line = line.strip()
                    if line and re.match(r'^\d+\.\d+\.\d+\.\d+$', line):
                        names.add(line)
        else:
            out = subprocess.run(['hostname', '-I'], capture_output=True, text=True, timeout=5)
            if out.returncode == 0:
                for part in out.stdout.split():
                    if re.match(r'^\d+\.\d+\.\d+\.\d+$', part):
                        names.add(part)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        out = subprocess.run(['tailscale', 'ip', '-4'], capture_output=True, text=True, timeout=4)
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                line = line.strip()
                if line:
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


def build_kubeconfig_text(port=None):
    port = int(port or os.getenv('BIND_PORT', str(DEFAULT_BIND_PORT)))
    scan_ports = zipzapper_scan_ports(port)
    urls = build_access_urls(port)
    lines = [
        '# ZipZapper cluster config (auto-generated)',
        'apiVersion: zipzapper/v1',
        'kind: Config',
        'preferences: {}',
        'clusters:',
        '  - name: zipzapper-hub',
        '    cluster:',
        f'      server: https://127.0.0.1:{port}',
        f'      bind-port: {port}',
        f'      scan-ports: [{", ".join(str(x) for x in scan_ports)}]',
        '      engine: zipzapper-vault',
        'contexts:',
        '  - name: zipzapper-default',
        '    context:',
        '      cluster: zipzapper-hub',
        '      namespace: default',
        'current-context: zipzapper-default',
        'users: []',
        'zipzapper:',
        f'  bind_port: {port}',
        '  scan_ports:',
    ]
    for sp in scan_ports:
        lines.append(f'    - {sp}')
    lines.append('  urls:')
    for cat in ('local', 'lan', 'tailscale', 'vpn', 'other'):
        for url in urls.get(cat, []):
            lines.append(f'    - {url}')
    return '\n'.join(lines) + '\n'


def write_kubeconfig(port=None, quiet=False):
    path = os.path.join(ROOT, 'kubeconfig.yaml')
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(build_kubeconfig_text(port))
        log(f'kubeconfig.yaml updated (port {int(port or os.getenv("BIND_PORT", str(DEFAULT_BIND_PORT)))})', quiet)
    except OSError as exc:
        log(f'kubeconfig.yaml write failed: {exc}', quiet)
    return path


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
    print('  Share the matching link with people on the same network.')
    print('=' * 54)


def _splash_phase_label(tick):
    for start, end, label in SPLASH_PHASES:
        if start <= tick < end:
            return label
    return SPLASH_PHASES[-1][2]


def _splash_clear():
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


def run_splash(title, subtitle, poll_file, min_frames=24):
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
    if is_windows():
        if not ensure_docker(quiet) and not redis_alive():
            return 1
    if not ensure_redis(quiet):
        return 1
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
    if is_windows():
        if not ensure_docker(quiet, install=True, wait=True) and not redis_alive():
            log('Docker unavailable — cannot provide Redis on Windows', quiet)
            return 1
    if not ensure_redis(quiet, install=True):
        return 1
    ensure_pip(quiet)
    try_firewall(quiet)
    ensure_webrtc_turn_creds(quiet)
    write_kubeconfig(quiet=quiet)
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
    ensure_pip(quiet)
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
    ap.add_argument('--infra', action='store_true', help='Docker + Redis only (sync)')
    ap.add_argument('--autostart', action='store_true', help='Full background chain: Docker autostart + Redis + env + pip + firewall')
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
    ap.add_argument('--min-frames', type=int, default=20)
    ap.add_argument('--once', type=int, default=0)
    ap.add_argument('--title', default='INITIALIZING QUANTUM STORAGE INTERFACE')
    ap.add_argument('--subtitle', default='ZipZapper bootstrap')
    args = ap.parse_args()

    if args.splash:
        if args.once:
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
        if not args.infra and not ensure_redis(q):
            code = 1
    if (args.all or args.urls) and not q:
        print_urls()
    if q:
        write_exit(code)
    return code


if __name__ == '__main__':
    sys.exit(main())
