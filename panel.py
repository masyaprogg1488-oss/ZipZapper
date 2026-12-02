import argparse
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _maybe_reexec_venv():
    if os.environ.get('ZZ_VENV_ACTIVE') == '1':
        return
    if os.environ.get('TERMUX_VERSION') or os.path.exists('/data/data/com.termux'):
        return
    venv_dir = os.path.join(ROOT, '.venv')
    cand = (
        os.path.join(venv_dir, 'Scripts', 'python.exe')
        if os.name == 'nt'
        else os.path.join(venv_dir, 'bin', 'python')
    )
    if not os.path.isfile(cand) and '--stop' not in sys.argv and sys.prefix == getattr(sys, 'base_prefix', sys.prefix):
        try:
            print('[setup] Creating local Python virtual environment (.venv)...')
            subprocess.run([sys.executable, '-m', 'venv', venv_dir], check=False)
        except Exception:
            pass
    if os.path.isfile(cand) and os.path.normcase(os.path.abspath(sys.executable)) != os.path.normcase(os.path.abspath(cand)):
        env = os.environ.copy()
        env['ZZ_VENV_ACTIVE'] = '1'
        sys.exit(subprocess.call([cand, os.path.abspath(__file__)] + sys.argv[1:], env=env))


_maybe_reexec_venv()

DATA_DIR = os.path.join(ROOT, 'server_data')
ENV_FILE = os.path.join(ROOT, '.env')
SERVER_LOG = os.path.join(ROOT, 'server.log')
PID_FILE = os.path.join(DATA_DIR, '.server.pid')
PANEL_TOKEN_FILE = os.path.join(DATA_DIR, '.panel_token')
USERS_FILE = os.path.join(DATA_DIR, 'users.dat')
INVITES_FILE = os.path.join(DATA_DIR, 'invites.dat')
IP_BANS_FILE = os.path.join(DATA_DIR, 'ip_bans.dat')
NOTEBOOKS_FILE = os.path.join(DATA_DIR, 'notebooks.dat')
NOTES_FILE = os.path.join(DATA_DIR, 'notes.dat')

USER_RE = re.compile(r'^[a-zA-Z0-9\u0400-\u04FF\-_!@#%]{1,32}$')
RESERVED_NAMES = {'admin', 'root', 'system', 'support', 'global', 'null', 'undefined'}


def _enable_ansi():
    if os.getenv('NO_COLOR'):
        return False
    if not getattr(sys.stdout, 'isatty', lambda: False)():
        return False
    if os.name == 'nt':
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                if k32.SetConsoleMode(handle, mode.value | 0x0004):
                    return True
        except Exception:
            return False
        return bool(os.getenv('WT_SESSION') or os.getenv('ANSICON'))
    return True


USE_COLOR = _enable_ansi()


def _c(code, text):
    if not USE_COLOR:
        return str(text)
    return f'\033[{code}m{text}\033[0m'


def c_bold(t):
    return _c('1', t)


def c_cyan(t):
    return _c('96', t)


def c_green(t):
    return _c('92', t)


def c_yellow(t):
    return _c('93', t)


def c_red(t):
    return _c('91', t)


def c_dim(t):
    return _c('90', t)


def clear_screen():
    if not getattr(sys.stdout, 'isatty', lambda: False)():
        return
    if os.name == 'nt':
        os.system('cls')
    else:
        sys.stdout.write('\033[2J\033[H')
        sys.stdout.flush()


def os_badge():
    if os.environ.get('TERMUX_VERSION') or os.path.exists('/data/data/com.termux'):
        return 'Android Termux'
    sys_name = platform.system()
    if sys_name == 'Windows':
        return 'Windows'
    if sys_name == 'Darwin':
        return 'macOS'
    if sys_name == 'Linux':
        return 'Linux'
    return sys_name or 'Local'


def read_env_map():
    data = {}
    if not os.path.isfile(ENV_FILE):
        return data
    try:
        with open(ENV_FILE, 'r', encoding='utf-8') as fh:
            for raw in fh:
                s = raw.strip()
                if not s or s.startswith('#') or '=' not in s:
                    continue
                k, v = s.split('=', 1)
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                data[k.strip()] = v
    except OSError:
        pass
    return data


def write_env_updates(updates):
    lines = []
    if os.path.isfile(ENV_FILE):
        try:
            with open(ENV_FILE, 'r', encoding='utf-8') as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
    remaining = dict(updates)
    out = []
    for ln in lines:
        s = ln.strip()
        if s and not s.startswith('#') and '=' in s:
            k = s.split('=', 1)[0].strip()
            if k in remaining:
                out.append(f'{k}={remaining.pop(k)}')
                continue
        out.append(ln)
    for k, v in remaining.items():
        out.append(f'{k}={v}')
    with open(ENV_FILE, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(out) + '\n')
    for k, v in updates.items():
        os.environ[k] = str(v)


def get_port():
    env = read_env_map()
    try:
        return int(env.get('BIND_PORT') or os.getenv('BIND_PORT') or 47821)
    except ValueError:
        return 47821


def ensure_panel_token():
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
        if os.name != 'nt':
            os.chmod(PANEL_TOKEN_FILE, 0o600)
    except OSError:
        pass
    return tok


def panel_rpc(action, payload=None, timeout=1.5):
    port = get_port()
    tok = ensure_panel_token()
    body_dict = {'action': action}
    if payload:
        body_dict.update(payload)
    raw = json.dumps(body_dict).encode('utf-8')
    req = urllib.request.Request(
        f'https://127.0.0.1:{port}/api/local/panel',
        data=raw,
        headers={
            'Content-Type': 'application/json',
            'X-Panel-Token': tok,
        },
        method='POST',
    )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as he:
        try:
            return json.loads(he.read().decode('utf-8'))
        except Exception:
            return None
    except Exception:
        return None


def _ensure_fernet():
    from cryptography.fernet import Fernet
    env = read_env_map()
    db_key = env.get('ZIPZAPPER_DB_KEY') or os.getenv('ZIPZAPPER_DB_KEY')
    if not db_key:
        db_key = Fernet.generate_key().decode('utf-8')
        write_env_updates({'ZIPZAPPER_DB_KEY': db_key})
    if not env.get('ZIPZAPPER_FLASK_SECRET_KEY'):
        write_env_updates({'ZIPZAPPER_FLASK_SECRET_KEY': secrets.token_hex(32)})
    if not env.get('ZIPZAPPER_FILE_SERIALIZER_KEY'):
        write_env_updates({'ZIPZAPPER_FILE_SERIALIZER_KEY': secrets.token_hex(32)})
    return Fernet(db_key.encode('utf-8'))


def _offline_load_db(path, default_val):
    if not os.path.isfile(path):
        return default_val
    try:
        f = _ensure_fernet()
        with open(path, 'rb') as fh:
            raw = fh.read()
        if not raw:
            return default_val
        return json.loads(f.decrypt(raw).decode('utf-8'))
    except Exception:
        return default_val


def _offline_save_db(path, val):
    os.makedirs(DATA_DIR, exist_ok=True)
    f = _ensure_fernet()
    enc = f.encrypt(json.dumps(val, ensure_ascii=False).encode('utf-8'))
    tmp = path + '.tmp'
    with open(tmp, 'wb') as fh:
        fh.write(enc)
    os.replace(tmp, path)


def _fmt_bytes(n):
    n = max(0, int(n or 0))
    if n >= 1024 ** 3:
        return f'{n / (1024 ** 3):.2f} GB'
    if n >= 1024 ** 2:
        return f'{n / (1024 ** 2):.1f} MB'
    if n >= 1024:
        return f'{n / 1024:.0f} KB'
    return f'{n} B'


def _offline_disk_free():
    up_dir = os.path.join(ROOT, 'uploads')
    os.makedirs(up_dir, exist_ok=True)
    try:
        return max(0, shutil.disk_usage(up_dir).free - 512 * 1024 * 1024)
    except OSError:
        return 0


def add_windows_defender_exclusions():
    if os.name != 'nt' or not shutil.which('powershell'):
        return False
    folders = [
        os.path.abspath(os.path.join(ROOT, 'uploads')),
        os.path.abspath(os.path.join(ROOT, 'notes_data')),
        os.path.abspath(os.path.join(ROOT, 'server_data')),
    ]
    for d in folders:
        os.makedirs(d, exist_ok=True)
    escaped = ', '.join("'" + p.replace("'", "''") + "'" for p in folders)
    ps_inner = f"Add-MpPreference -ExclusionPath @({escaped})"
    ps_cmd = f"Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command',\"{ps_inner}\""
    try:
        r = subprocess.run(['powershell', '-NoProfile', '-Command', ps_cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    except Exception:
        return False


def maybe_prompt_windows_defender(interactive=True):
    if os.name != 'nt' or not interactive:
        return
    if not getattr(sys.stdin, 'isatty', lambda: False)():
        return
    env = read_env_map()
    if (env.get('DEFENDER_PROMPT_SHOWN') or '').strip() == '1':
        return
    print()
    print(c_yellow('===================================================================='))
    print(c_bold('  [RU] ПРЕДУПРЕЖДЕНИЕ ОБ АНТИВИРУСЕ (Windows Defender)'))
    print('  Некоторые файлы, загружаемые пользователями в хаб (папки uploads,')
    print('  notes_data, server_data), могут быть ошибочно помещены антивирусом')
    print('  в карантин, удалены или вызвать зависание ПК при распаковке архивов.')
    print('  Сервер уже проверяет и маскирует чанки в ОЗУ до записи на диск,')
    print('  но рекомендуется добавить рабочие папки хаба в исключения Defender.')
    print(c_dim('--------------------------------------------------------------------'))
    print(c_bold('  [EN] ANTIVIRUS NOTICE (Windows Defender)'))
    print('  Some files uploaded by users to this hub (uploads, notes_data,')
    print('  server_data folders) may otherwise be quarantined/deleted by')
    print('  Windows Defender or cause high disk/CPU load during archive scans.')
    print('  Adding folder exclusions for the hub storage is recommended.')
    print(c_yellow('===================================================================='))
    ans = input('  Добавить папки хаба в исключения Windows Defender сейчас? / Add exclusions now? [Y/n]: ').strip().lower()
    write_env_updates({'DEFENDER_PROMPT_SHOWN': '1'})
    if ans in ('', 'y', 'yes', 'д', 'да'):
        ok = add_windows_defender_exclusions()
        if ok:
            print(c_green('  [+] Запрос на добавление исключений выполнен / Exclusion request completed.'))
        else:
            print(c_yellow('  [!] Не удалось применить автоматически (можно повторить в меню [8]).'))
        time.sleep(1.0)


_last_auto_redis_probe = 0.0


def _port_is_listening(port):
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=0.35):
            return True
    except OSError:
        return False


def get_hub_state():
    global _last_auto_redis_probe
    live = panel_rpc('status', timeout=0.9)
    if live and live.get('ok'):
        if live.get('redis_fallback') and (time.time() - _last_auto_redis_probe) > 6.0:
            _last_auto_redis_probe = time.time()
            import bootstrap
            if bootstrap.ensure_redis(quiet=True, install=False):
                promo = panel_rpc('promote_redis', timeout=1.5)
                if promo and promo.get('promoted'):
                    live2 = panel_rpc('status', timeout=0.9)
                    if live2 and live2.get('ok'):
                        live = live2
                else:
                    restart_server('ru')
                    live2 = panel_rpc('status', timeout=1.2)
                    if live2 and live2.get('ok'):
                        live = live2
        live['running'] = True
        return live

    env = read_env_map()
    auth_mode = (env.get('AUTH_MODE') or 'login').strip().lower()
    if auth_mode not in ('login', 'password'):
        auth_mode = 'login'
    e2ee_pol = (env.get('E2EE_REQUIRED') or 'auto').strip().lower()
    if e2ee_pol in ('1', 'true', 'yes', 'on'):
        e2ee_active = True
    elif e2ee_pol in ('0', 'false', 'no', 'off'):
        e2ee_active = False
    else:
        e2ee_pol = 'auto'
        e2ee_active = (auth_mode != 'login')

    glob_unlim = (env.get('QUOTA_UNLIMITED_ALL') or '0').strip().lower() in ('1', 'true', 'yes', 'on')
    try:
        def_quota_gb = float(env.get('DEFAULT_USER_QUOTA_GB') or 15)
    except ValueError:
        def_quota_gb = 15.0

    users_raw = _offline_load_db(USERS_FILE, {})
    invites = _offline_load_db(INVITES_FILE, [])
    ip_bans_raw = _offline_load_db(IP_BANS_FILE, {})
    nbs_raw = _offline_load_db(NOTEBOOKS_FILE, [])
    notes_raw = _offline_load_db(NOTES_FILE, [])
    notebooks_summary = []
    if isinstance(nbs_raw, list):
        for nb in nbs_raw:
            if not isinstance(nb, dict) or not nb.get('id'):
                continue
            nid_s = nb.get('id')
            cnt_n = sum(1 for n in (notes_raw if isinstance(notes_raw, list) else []) if isinstance(n, dict) and (n.get('notebook_id') or None) == nid_s)
            notebooks_summary.append({
                'id': nid_s,
                'owner': nb.get('owner') or 'shared',
                'is_private': bool(nb.get('is_private')),
                'allowed_count': len(nb.get('allowed_users') or []),
                'notes_count': cnt_n,
            })
    now = time.time()
    user_list = []
    for uname in sorted(users_raw.keys(), key=str.lower):
        rec = users_raw.get(uname) or {}
        muted_until = float(rec.get('muted_until') or 0)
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
            'used_bytes': 0,
            'unlimited_quota': bool(rec.get('unlimited_quota')),
        })
    ip_bans_list = []
    if isinstance(ip_bans_raw, dict):
        for ip_k, info in sorted(ip_bans_raw.items()):
            info = info if isinstance(info, dict) else {}
            ip_bans_list.append({
                'ip': ip_k,
                'reason': info.get('reason') or '',
                'linked_user': info.get('linked_user') or '',
                'banned_at': float(info.get('banned_at') or 0),
            })
    import bootstrap
    hw = bootstrap.detect_hardware_profile()
    return {
        'ok': True,
        'running': False,
        'pid': None,
        'port': get_port(),
        'auth_mode': auth_mode,
        'e2ee_policy': e2ee_pol,
        'e2ee_active': e2ee_active,
        'redis_fallback': not bootstrap.redis_alive(),
        'cert_fp': None,
        'disk_free_bytes': _offline_disk_free(),
        'default_quota_gb': def_quota_gb,
        'quota_unlimited_all': glob_unlim,
        'hardware': {
            **hw,
            'chunk_size_mb_active': hw['chunk_size_mb'],
            'parallel_uploads_active': hw['parallel_uploads'],
            'autotune': True,
        },
        'users': user_list,
        'notebooks': notebooks_summary,
        'invites': list(invites) if isinstance(invites, list) else [],
        'ip_bans': ip_bans_list,
    }


def provision_environment(lang='ru'):
    import bootstrap
    ru = (lang == 'ru')
    print(c_cyan('===================================================================='))
    print(c_bold(f'  ZipZapper Hub — {"Автоматическая подготовка" if ru else "Automatic Setup"} ({os_badge()})'))
    print(c_cyan('===================================================================='))

    print(f'  [1/3] {"Проверка .env и ключей доступа..." if ru else "Checking .env and access tokens..."}')
    bootstrap.ensure_env(quiet=True)
    bootstrap.load_dotenv_early()
    ensure_panel_token()

    print(f'  [2/3] {"Проверка Python-библиотек (requirements.txt)..." if ru else "Checking Python packages (requirements.txt)..."}')
    if not bootstrap.ensure_pip(quiet=False):
        print(c_red(f'  [!] {"Не удалось установить зависимости Python." if ru else "Failed to install Python dependencies."}'))
        return False
    _ensure_fernet()

    print(f'  [3/3] {"Проверка сети, сертификата TLS 1.3 и хранилища..." if ru else "Checking network, TLS 1.3 certificate, and storage..."}')
    bootstrap.try_firewall(quiet=True)
    bootstrap.ensure_webrtc_turn_creds(quiet=True)
    if os.getenv('AUTO_DOCKER_REDIS', '0').strip().lower() in ('1', 'true', 'yes'):
        if bootstrap.is_windows() and not bootstrap.redis_alive():
            bootstrap.ensure_docker(quiet=False, install=False, wait=True)
    bootstrap.ensure_redis(quiet=True, install=False)
    return True


def start_server(lang='ru'):
    import bootstrap
    ru = (lang == 'ru')
    st = get_hub_state()
    if st['running']:
        if st.get('redis_fallback') and bootstrap.ensure_redis(quiet=True, install=False):
            stop_server(lang)
            time.sleep(0.25)
        else:
            return True, (f'Сервер уже запущен (PID {st["pid"]}).' if ru else f'Server is already running (PID {st["pid"]}).')

    bootstrap.ensure_redis(quiet=True, install=False)
    ensure_panel_token()
    env = os.environ.copy()
    for k, v in read_env_map().items():
        env[k] = v
    env['ZZ_MANAGED_PANEL'] = '1'
    env['PYTHONUTF8'] = '1'

    log_fh = open(SERVER_LOG, 'a', encoding='utf-8')
    log_fh.write(f'\n=== ZipZapper start {time.strftime("%Y-%m-%d %H:%M:%S")} ===\n')
    log_fh.flush()

    popen_kw = {
        'cwd': ROOT,
        'env': env,
        'stdin': subprocess.DEVNULL,
        'stdout': log_fh,
        'stderr': subprocess.STDOUT,
    }
    if os.name == 'nt':
        popen_kw['creationflags'] = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    else:
        popen_kw['start_new_session'] = True

    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, 'app.py'), '--managed'], **popen_kw)

    deadline = time.time() + 14.0
    while time.time() < deadline:
        if proc.poll() is not None:
            log_fh.close()
            tail = read_log_tail(25)
            msg = ('Ошибка запуска сервера:\n' if ru else 'Server failed to start:\n') + tail
            return False, msg
        live = panel_rpc('status', timeout=0.6)
        if live and live.get('ok'):
            log_fh.close()
            return True, (f'Сервер запущен (PID {live["pid"]}, порт {live["port"]}).' if ru else f'Server started (PID {live["pid"]}, port {live["port"]}).')
        time.sleep(0.25)

    log_fh.close()
    tail = read_log_tail(20)
    return False, (('Сервер не ответил вовремя. Лог:\n' if ru else 'Server startup timed out. Log:\n') + tail)


def maybe_recover_server_with_minimal_safe(err_msg, lang='ru'):
    ru = (lang == 'ru')
    if not getattr(sys.stdin, 'isatty', lambda: False)():
        return False, err_msg
    env = read_env_map()
    cur_preset = (env.get('HW_PRESET') or 'auto').strip().lower()
    if cur_preset == 'minimal_safe':
        return False, err_msg
    print()
    print(c_red('===================================================================='))
    print(c_bold('  ' + ('СБОЙ ЗАПУСКА СЕРВЕРА — ДОСТУПЕН БЕЗОПАСНЫЙ ПРЕСЕТ (MINIMAL SAFE)' if ru else 'SERVER STARTUP FAILED — MINIMAL SAFE PRESET AVAILABLE')))
    print(c_red('===================================================================='))
    print(err_msg)
    print(c_dim('--------------------------------------------------------------------'))
    print('  ' + ('Переключить лимиты в минимальный безопасный режим (4 МБ × 1 поток,' if ru else 'Switch limits to Minimal Safe preset (4 MB × 1 stream,'))
    print('  ' + ('подходит для слабых чипов вроде Helio G88 / мало ОЗУ) и повторить запуск?' if ru else 'ideal for weak SoCs like Helio G88 / low RAM) and retry startup?'))
    print(f'  [1] {"Да — включить Minimal Safe и запустить сервер" if ru else "Yes — apply Minimal Safe preset and start server"}')
    print(f'  [0] {"Нет — вернуться в меню" if ru else "No — return to menu"}')
    ans = input('  > ').strip()
    if ans == '1':
        apply_hw_preset('minimal_safe')
        ok2, m2 = start_server(lang)
        prefix = ('[Minimal Safe] ' if ok2 else '[Minimal Safe Err] ')
        return ok2, prefix + m2
    return False, err_msg


def apply_hw_preset(preset):
    import bootstrap
    norm = str(preset or 'auto').strip().lower()
    if norm != 'auto' and norm not in bootstrap.HW_PRESET_TABLE:
        norm = 'auto'
    hw = bootstrap.detect_hardware_profile(preset_override=norm)
    write_env_updates({
        'HW_PRESET': norm,
        'HW_AUTOTUNE': '1' if norm == 'auto' else '0',
        'CHUNK_SIZE_MB': str(hw['chunk_size_mb']),
        'PARALLEL_UPLOADS': str(hw['parallel_uploads']),
        'MOBILE_CHUNK_SIZE_MB': str(hw['mobile_chunk_size_mb']),
        'MOBILE_PARALLEL_UPLOADS': str(hw['mobile_parallel_uploads']),
        'MAX_UPLOAD_SESSIONS_PER_USER': str(hw['max_upload_sessions']),
        'MAX_GLOBAL_UPLOAD_CHUNKS_INFLIGHT': str(hw['max_inflight_chunks']),
        'STREAM_BUFFER_SIZE': str(hw['stream_buffer_bytes']),
        'MAX_SSE_PER_USER': str(hw['max_sse_per_user']),
    })
    return hw


def _kill_pid(pid):
    if not pid:
        return
    try:
        if os.name == 'nt':
            subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            os.kill(int(pid), signal.SIGTERM)
    except Exception:
        pass


def _find_workspace_app_pids():
    app_target = os.path.normcase(os.path.abspath(os.path.join(ROOT, 'app.py')))
    my_pid = os.getpid()
    found = []
    if os.name == 'nt' and shutil.which('powershell'):
        ps_q = (
            "Get-CimInstance Win32_Process | "
            "Where-Object { $_.Name -match '^pythonw?\\.exe$' -and $_.CommandLine -like '*app.py*' } | "
            "ForEach-Object { \"$($_.ProcessId)|$($_.CommandLine)\" }"
        )
        try:
            r = subprocess.run(
                ['powershell', '-NoProfile', '-Command', ps_q],
                capture_output=True, text=True, timeout=4, stdin=subprocess.DEVNULL,
            )
            for ln in (r.stdout or '').splitlines():
                if '|' not in ln:
                    continue
                pid_s, cmd_s = ln.split('|', 1)
                pid_s = pid_s.strip()
                if not pid_s.isdigit() or int(pid_s) == my_pid:
                    continue
                cmd_norm = os.path.normcase(cmd_s)
                if app_target in cmd_norm or ('app.py' in cmd_norm and '--managed' in cmd_norm and os.path.normcase(ROOT) in cmd_norm):
                    found.append(int(pid_s))
        except Exception:
            pass
    elif shutil.which('pgrep'):
        try:
            r = subprocess.run(['pgrep', '-f', app_target], capture_output=True, text=True, timeout=3, stdin=subprocess.DEVNULL)
            for ln in (r.stdout or '').splitlines():
                ln = ln.strip()
                if ln.isdigit() and int(ln) != my_pid:
                    found.append(int(ln))
        except Exception:
            pass
    return found


def stop_server(lang='ru'):
    ru = (lang == 'ru')
    port = get_port()
    for _ in range(3):
        live = panel_rpc('status', timeout=0.6)
        if not (live and live.get('ok')):
            break
        panel_rpc('shutdown', timeout=0.6)
        deadline = time.time() + 2.5
        while time.time() < deadline:
            if not _port_is_listening(port):
                break
            time.sleep(0.15)
        if not _port_is_listening(port):
            break

    if os.path.isfile(PID_FILE):
        try:
            pid = int(open(PID_FILE, 'r', encoding='utf-8').read().strip())
            _kill_pid(pid)
        except Exception:
            pass

    if _port_is_listening(port):
        for zpid in _find_workspace_app_pids():
            _kill_pid(zpid)
        deadline = time.time() + 3.0
        while time.time() < deadline and _port_is_listening(port):
            time.sleep(0.15)

    try:
        if os.path.isfile(PID_FILE):
            os.remove(PID_FILE)
    except OSError:
        pass
    return True, ('Сервер остановлен.' if ru else 'Server stopped.')


def restart_server(lang='ru'):
    stop_server(lang)
    time.sleep(0.3)
    return start_server(lang)


def read_log_tail(lines_count=35):
    if not os.path.isfile(SERVER_LOG):
        return '(server.log пуст / empty)'
    try:
        with open(SERVER_LOG, 'r', encoding='utf-8', errors='replace') as fh:
            all_lines = fh.read().splitlines()
        return '\n'.join(all_lines[-lines_count:]) if all_lines else '(empty)'
    except OSError as exc:
        return str(exc)


def open_hub_in_browser(port):
    url = f'https://127.0.0.1:{port}'
    if shutil.which('termux-open-url'):
        subprocess.run(['termux-open-url', url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return url
    webbrowser.open(url)
    return url


def apply_auth_mode(mode):
    write_env_updates({'AUTH_MODE': mode})
    res = panel_rpc('set_auth', {'mode': mode})
    return bool(res and res.get('ok'))


def apply_e2ee_policy(policy):
    write_env_updates({'E2EE_REQUIRED': policy})
    res = panel_rpc('set_e2ee', {'policy': policy})
    return bool(res and res.get('ok'))


def create_invite_code():
    res = panel_rpc('gen_invite')
    if res and res.get('ok'):
        return res['invite'], res.get('invites', [])
    invites = _offline_load_db(INVITES_FILE, [])
    if not isinstance(invites, list):
        invites = []
    code = f'INV-{secrets.token_hex(12).upper()}'
    invites.append(code)
    _offline_save_db(INVITES_FILE, invites)
    return code, invites


def user_action(action, username, **extra):
    username = (username or '').strip()
    if not USER_RE.match(username) or username.lower() in RESERVED_NAMES:
        return False, 'invalid_username'

    payload = {'username': username}
    payload.update(extra)
    res = panel_rpc(action, payload)
    if res is not None:
        return bool(res.get('ok')), res.get('msg', 'ok')

    users = _offline_load_db(USERS_FILE, {})
    canon = next((k for k in users.keys() if k.lower() == username.lower()), None)
    if action == 'admin':
        target = canon or username
        if target not in users:
            users[target] = {
                'password': '',
                'banned': False,
                'ban_reason': '',
                'muted_until': 0,
                'mute_reason': '',
                'is_admin': True,
                'two_factor': False,
            }
        else:
            users[target]['is_admin'] = True
        _offline_save_db(USERS_FILE, users)
        return True, 'ok'

    if not canon or canon not in users:
        return False, 'not_found'

    if action == 'unadmin':
        users[canon]['is_admin'] = False
    elif action == 'ban':
        users[canon]['banned'] = True
        users[canon]['ban_reason'] = str(extra.get('reason') or 'Нарушение правил')[:500]
    elif action == 'unban':
        users[canon]['banned'] = False
        users[canon]['ban_reason'] = ''
    elif action == 'mute':
        dur_raw = str(extra.get('duration') or '10m').strip().lower()
        mult = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}
        m = re.match(r'^(\d+)([smhd])$', dur_raw)
        sec = int(m.group(1)) * mult[m.group(2)] if m else 600
        users[canon]['muted_until'] = time.time() + sec
        users[canon]['mute_reason'] = str(extra.get('reason') or 'Модерация')[:500]
    elif action == 'unmute':
        users[canon]['muted_until'] = 0
        users[canon]['mute_reason'] = ''
    elif action == 'toggle_user_unlimited':
        users[canon]['unlimited_quota'] = not bool(users[canon].get('unlimited_quota'))
    elif action == 'deluser':
        del users[canon]
    _offline_save_db(USERS_FILE, users)
    return True, 'ok'


def toggle_global_quota_unlimited():
    res = panel_rpc('toggle_global_unlimited')
    if res and res.get('ok'):
        val = '1' if res.get('quota_unlimited_all') else '0'
        write_env_updates({'QUOTA_UNLIMITED_ALL': val})
        return bool(res.get('quota_unlimited_all'))
    env = read_env_map()
    cur = (env.get('QUOTA_UNLIMITED_ALL') or '0').strip().lower() in ('1', 'true', 'yes', 'on')
    new_flag = not cur
    write_env_updates({'QUOTA_UNLIMITED_ALL': '1' if new_flag else '0'})
    return new_flag


def perform_panel_wipe(lang='ru'):
    stop_server(lang)
    for folder in ('uploads', 'notes_data', 'server_data', '__pycache__'):
        p = os.path.join(ROOT, folder)
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
    for fn in ('cert.pem', 'key.pem', 'server.log', '.bootstrap.log', '.bootstrap.exit', '.bootstrap.deps'):
        fp = os.path.join(ROOT, fn)
        if os.path.isfile(fp):
            try:
                os.remove(fp)
            except OSError:
                pass
    os.makedirs(DATA_DIR, exist_ok=True)
    ensure_panel_token()
    _ensure_fernet()
    return start_server(lang)


def render_dashboard(st, lang='ru', notice=''):
    import bootstrap
    ru = (lang == 'ru')
    port = st['port']
    urls = bootstrap.build_access_urls(port)

    clear_screen()
    print(c_cyan('===================================================================='))
    title = f'  ZIPZAPPER HUB — {"ПАНЕЛЬ УПРАВЛЕНИЯ" if ru else "CONTROL PANEL"} ({os_badge()})'
    print(c_bold(title))
    print(c_cyan('===================================================================='))

    if st['running']:
        srv_str = c_green(f'● {"ЗАПУЩЕН" if ru else "RUNNING"}') + f' (PID {st["pid"]} | HTTPS :{port} | TLS 1.3)'
    else:
        srv_str = c_red(f'○ {"ОСТАНОВЛЕН" if ru else "STOPPED"}') + f' (HTTPS :{port})'

    if st['redis_fallback']:
        store_str = ('Встроенное шифрованное хранилище (без Docker/Redis)' if ru else 'Built-in encrypted vault (no Docker/Redis needed)')
    else:
        if bootstrap.docker_redis_container_running():
            store_str = c_green('Docker Redis (zipzapper-redis • 127.0.0.1)')
        else:
            store_str = c_green('Redis (127.0.0.1)')

    if st['auth_mode'] == 'login':
        auth_str = c_green('ДЛЯ ВСЕХ — вход сразу по логину (без пароля)' if ru else 'OPEN HUB — username only (no password/invite)')
    else:
        auth_str = c_yellow('ЗАЩИЩЁННЫЙ — по паролю, инвайту и 2FA' if ru else 'STRICT — password + invite code + 2FA')

    pol = st['e2ee_policy']
    act_word = ('ВКЛ' if st['e2ee_active'] else 'ВЫКЛ') if ru else ('ON' if st['e2ee_active'] else 'OFF')
    if pol == 'auto':
        e2ee_str = f'{"Авто" if ru else "Auto"} -> {c_cyan(act_word)}'
    else:
        e2ee_str = c_cyan(act_word)

    admins = [u['username'] for u in st['users'] if u.get('is_admin')]
    admins_str = ', '.join(admins) if admins else (c_dim('нет (назначьте в п. [6])') if ru else c_dim('none (assign in [6])'))
    users_str = f'{len(st["users"])} | {"Админы" if ru else "Admins"}: {admins_str}'
    free_str = _fmt_bytes(st.get('disk_free_bytes') or 0)
    q_mode = (
        (c_green('Безлимит для всех') if ru else c_green('Unlimited for all'))
        if st.get('quota_unlimited_all')
        else (f'{st.get("default_quota_gb", 15):g} ГБ / польз. (админам безлимит)' if ru else f'{st.get("default_quota_gb", 15):g} GB / user (admins unlimited)')
    )

    hw = st.get('hardware') or bootstrap.detect_hardware_profile()
    tier_map_ru = {
        'minimal_safe': 'MIN SAFE',
        'mobile_low': 'LITE/MOBILE',
        'standard': 'STD',
        'high_perf': 'HIGH',
        'enthusiast': 'MAX',
        'workstation': 'WORKSTATION',
        'extreme_server': 'EXTREME',
    }
    tier_lbl = tier_map_ru.get(hw.get('tier'), 'AUTO')
    pmode = hw.get('preset_mode') or 'auto'
    mode_sfx = '' if pmode == 'auto' else ' [PIN]'
    c_mb = hw.get('chunk_size_mb_active') or hw.get('chunk_size_mb') or 32
    p_up = hw.get('parallel_uploads_active') or hw.get('parallel_uploads') or 8
    cpu_short = (hw.get('cpu_name') or 'CPU')[:28]
    hw_str = f'{cpu_short} ({hw.get("cpu_threads", "?")}T | RAM {hw.get("total_ram_gb", "?")} GB) -> {c_cyan(f"{tier_lbl}{mode_sfx}: {c_mb}MBx{p_up}")}'

    print(f'  {"Сервер        " if ru else "Server        "}: {srv_str}')
    print(f'  {"Железо и лимит" if ru else "Hardware tune "}: {hw_str}')
    print(f'  {"Сессии и кэш  " if ru else "Session store "}: {store_str}')
    print(f'  {"Режим входа   " if ru else "Auth mode     "}: {auth_str}')
    print(f'  {"Шифрование    " if ru else "Client E2EE   "}: {e2ee_str}')
    print(f'  {"Пользователи  " if ru else "Users         "}: {users_str}')
    print(f'  {"Диск и квоты  " if ru else "Disk & quotas "}: {"Свободно" if ru else "Free"} {c_cyan(free_str)} | {q_mode}')

    print(c_dim('--------------------------------------------------------------------'))
    print(c_bold('  ' + ('Ссылки для входа (браузер / телефон / приложение):' if ru else 'Access URLs (browser / phone / native app):')))
    for u in urls.get('local', []):
        print(f'    • {"Этот компьютер (Localhost)" if ru else "This device (Localhost)   "} : {c_green(u)}')
    lan_urls = urls.get('lan', [])
    if lan_urls:
        for u in lan_urls:
            print(f'    • {"Домашняя сеть (Wi-Fi/LAN) " if ru else "Home network (Wi-Fi/LAN)  "} : {c_cyan(u)}')
    else:
        print(f'    • {"Домашняя сеть (Wi-Fi/LAN) " if ru else "Home network (Wi-Fi/LAN)  "} : {c_dim("нет активного LAN-адаптера" if ru else "no LAN interface detected")}')
    for u in urls.get('tailscale', []) + urls.get('vpn', []) + urls.get('other', []):
        print(f'    • {"Tailscale / VPN           " if ru else "Tailscale / VPN           "} : {c_cyan(u)}')

    print(c_cyan('===================================================================='))
    if st['running']:
        p1 = ('Остановить сервер' if ru else 'Stop server')
    else:
        p1 = ('Запустить сервер' if ru else 'Start server')

    inv_disabled = (st['auth_mode'] == 'login')
    inv_label = (
        ('Создать инвайт-код (недоступно в режиме «Для всех»)' if ru else 'Generate invite code (disabled in Open Hub mode)')
        if inv_disabled
        else ('Создать инвайт-код (для режима по паролю)' if ru else 'Generate invite code (for password mode)')
    )

    menu_rows = [
        ('1', p1),
        ('2', 'Перезапустить сервер' if ru else 'Restart server'),
        ('3', f'{"Открыть хаб в браузере" if ru else "Open hub in browser"} (https://127.0.0.1:{port})'),
        ('4', 'Изменить режим входа (По логину «для всех» / По паролю)' if ru else 'Switch sign-in mode (Username-only / Password + Invite)'),
        ('5', 'Настроить шифрование E2EE (Авто / Вкл / Выкл)' if ru else 'Configure E2EE encryption (Auto / On / Off)'),
        ('6', 'Админки, квоты диска (15 ГБ / безлимит) и баны' if ru else 'Admins, storage quotas (15 GB / unlimited) & bans'),
        ('7', inv_label),
        ('8', 'Сеть, порт, Firewall, TLS, VirusTotal и Docker Redis' if ru else 'Network, port, Firewall, TLS, VirusTotal & Docker Redis'),
        ('9', 'Показать логи сервера (server.log)' if ru else 'View server logs (server.log)'),
        ('10', 'Полный сброс хаба (Wipe всех данных)' if ru else 'Factory reset hub (Wipe all data)'),
        ('L', 'Language / Язык: Русский <-> English'),
        ('0', 'Выход' if ru else 'Exit'),
    ]
    for key, label in menu_rows:
        pad = ' ' if len(key) == 1 else ''
        if key == '7' and inv_disabled:
            print(c_dim(f'  [{key}]{pad} {label}'))
        else:
            print(f'  [{c_bold(key)}]{pad} {label}')
    print(c_cyan('===================================================================='))
    if notice:
        print(f'  {c_yellow(">>")} {notice}')
        print(c_dim('--------------------------------------------------------------------'))


def _pick_user(users, prompt_text):
    raw = input(prompt_text).strip()
    if not raw or raw == '0':
        return None
    if raw.isdigit():
        idx = int(raw) - 1
        if 0 <= idx < len(users):
            return users[idx]['username']
    return raw


def offer_docker_redis_for_strict_mode(lang='ru'):
    import bootstrap
    ru = (lang == 'ru')
    if bootstrap.ensure_redis(quiet=True, install=False):
        if bootstrap.docker_redis_container_running():
            write_env_updates({'DISABLE_DOCKER_REDIS': '0'})
        st_cur = get_hub_state()
        if st_cur['running'] and st_cur.get('redis_fallback'):
            restart_server(lang)
        return ('Подключён Docker Redis (zipzapper-redis).' if ru else 'Attached to Docker Redis (zipzapper-redis).')

    has_docker_installed = bool(bootstrap._docker_cmd() or (bootstrap.is_windows() and bootstrap._find_docker_desktop()))
    os_arch_label, dl_url = bootstrap.get_docker_download_info()
    print()
    print(c_cyan('--------------------------------------------------------------------'))
    if has_docker_installed:
        print(c_bold('  ' + ('Docker установлен, но контейнер zipzapper-redis ещё не запущен.' if ru else 'Docker is installed, but zipzapper-redis is not running yet.')))
        print(f'  [1] {"Запустить Docker Engine + zipzapper-redis и переключить сервер" if ru else "Start Docker Engine + zipzapper-redis and switch server"}')
        print(f'  [2] {"Продолжить на встроенном шифрованном хранилище без Docker" if ru else "Continue with built-in encrypted vault (no Docker)"}')
        ans = input('  > ').strip()
        if ans == '1':
            print('  ' + ('Запуск Docker и контейнера zipzapper-redis...' if ru else 'Starting Docker and zipzapper-redis...'))
            write_env_updates({'DISABLE_DOCKER_REDIS': '0', 'AUTO_DOCKER_REDIS': '1'})
            bootstrap.ensure_docker(quiet=False, install=False, wait=True)
            if bootstrap.ensure_redis(quiet=False, install=False):
                if get_hub_state()['running']:
                    restart_server(lang)
                return ('Docker Redis (zipzapper-redis) запущен и подключён.' if ru else 'Docker Redis (zipzapper-redis) started and connected.')
            write_env_updates({'DISABLE_DOCKER_REDIS': '1', 'AUTO_DOCKER_REDIS': '0'})
            return ('Не удалось запустить Docker автоматически — используется встроенное хранилище.' if ru else 'Could not start Docker automatically — using built-in vault.')
        write_env_updates({'DISABLE_DOCKER_REDIS': '1', 'AUTO_DOCKER_REDIS': '0'})
        return ('Включён режим без Docker (встроенное шифрованное хранилище).' if ru else 'No-Docker mode enabled (built-in encrypted vault).')

    if bootstrap.is_termux():
        print(c_bold('  ' + ('На Android Termux Docker не требуется — можно установить нативный Redis.' if ru else 'Docker is not needed on Android Termux — native Redis can be used.')))
        print(f'  [1] {"Установить и запустить нативный Redis (pkg install redis)" if ru else "Install and start native Redis (pkg install redis)"}')
        print(f'  [2] {"Продолжить на встроенном шифрованном хранилище" if ru else "Continue with built-in encrypted vault"}')
        ans = input('  > ').strip()
        if ans == '1' and bootstrap._start_redis_native():
            if get_hub_state()['running']:
                restart_server(lang)
            return ('Нативный Redis запущен.' if ru else 'Native Redis started.')
        write_env_updates({'DISABLE_DOCKER_REDIS': '1', 'AUTO_DOCKER_REDIS': '0'})
        return ''

    print(c_bold('  ' + ('Для максимального серверного режима рекомендуется контейнер zipzapper-redis в Docker.' if ru else 'For full server isolation, running zipzapper-redis in Docker is recommended.')))
    print(f'  {"Определена ваша система" if ru else "Detected platform"}: {c_green(os_arch_label)}')
    print(f'  {"Прямая ссылка" if ru else "Direct download"}: {c_cyan(dl_url)}')
    print(f'  [1] {"Открыть ссылку скачивания Docker под " + os_arch_label if ru else "Open official Docker download for " + os_arch_label}')
    print(f'  [2] {"Продолжить без Docker (встроенное шифрованное хранилище Fernet + HMAC)" if ru else "Continue without Docker (built-in Fernet + HMAC encrypted vault)"}')
    ans = input('  > ').strip()
    if ans == '1':
        write_env_updates({'DISABLE_DOCKER_REDIS': '0'})
        webbrowser.open(dl_url)
        return (f'Открыта загрузка Docker ({os_arch_label}). После установки запустите Docker — хаб подхватит zipzapper-redis автоматически!' if ru else f'Opened Docker download ({os_arch_label}). Once installed, start Docker and ZipZapper will attach automatically!')
    write_env_updates({'DISABLE_DOCKER_REDIS': '1', 'AUTO_DOCKER_REDIS': '0'})
    return ('Включён режим без Docker (встроенное шифрованное хранилище).' if ru else 'No-Docker mode enabled (built-in encrypted vault).')


def submenu_auth(lang='ru'):
    ru = (lang == 'ru')
    clear_screen()
    print(c_cyan('===================================================================='))
    print(c_bold('  ' + ('ВЫБОР РЕЖИМА ВХОДА' if ru else 'SELECT SIGN-IN MODE')))
    print(c_cyan('===================================================================='))
    print(f'  [1] {"ДЛЯ ВСЕХ — вход сразу по логину (без паролей и регистраций)" if ru else "OPEN HUB — sign in by username only (no passwords or invites)"}')
    print(f'  [2] {"ЗАЩИЩЁННЫЙ — вход по паролю + одноразовые инвайты + 2FA" if ru else "STRICT — password + one-time invite codes + 2FA"}')
    print(f'  [0] {"Назад" if ru else "Back"}')
    print(c_cyan('===================================================================='))
    ch = input('  > ').strip()
    if ch == '1':
        apply_auth_mode('login')
        return ('Включён режим «Для всех» (вход по логину без пароля).' if ru else 'Switched to Open Hub mode (username only).')
    if ch == '2':
        apply_auth_mode('password')
        extra = offer_docker_redis_for_strict_mode(lang)
        base_msg = ('Включён защищённый режим (пароль + инвайт-коды в п. [7]).' if ru else 'Switched to Strict mode (password + invite codes in [7]).')
        return f'{base_msg} {extra}'.strip()
    return ''


def submenu_e2ee(lang='ru'):
    ru = (lang == 'ru')
    clear_screen()
    print(c_cyan('===================================================================='))
    print(c_bold('  ' + ('ПОЛИТИКА КЛИЕНТСКОГО ШИФРОВАНИЯ (E2EE)' if ru else 'CLIENT E2EE ENCRYPTION POLICY')))
    print(c_cyan('===================================================================='))
    print(f'  [1] {"Авто (рекомендуется: выкл в режиме по логину, вкл с паролями)" if ru else "Auto (recommended: off in username mode, on in password mode)"}')
    print(f'  [2] {"Включено всегда (клиентское AES-256-GCM + сквозное E2EE в ЛС)" if ru else "Always ON (client AES-256-GCM + end-to-end encrypted DMs)"}')
    print(f'  [3] {"Выключено (серверный Fernet + TLS 1.3; ЛС доступны со всех устройств)" if ru else "Always OFF (server Fernet + TLS 1.3; multi-device DMs)"}')
    print(f'  [0] {"Назад" if ru else "Back"}')
    print(c_cyan('===================================================================='))
    ch = input('  > ').strip()
    if ch == '1':
        apply_e2ee_policy('auto')
        return ('Шифрование E2EE переведено в режим Авто.' if ru else 'E2EE policy set to Auto.')
    if ch == '2':
        apply_e2ee_policy('on')
        return ('Клиентское шифрование E2EE включено.' if ru else 'Client E2EE enabled.')
    if ch == '3':
        apply_e2ee_policy('off')
        return ('Клиентское E2EE отключено (используется TLS 1.3 + серверный Fernet).' if ru else 'Client E2EE disabled (using TLS 1.3 + server Fernet).')
    return ''


def ip_ban_action(action, ip_str, reason=''):
    import ipaddress as _ipaddr
    s = str(ip_str or '').strip().split('%', 1)[0]
    try:
        ip_norm = str(_ipaddr.ip_address(s))
    except ValueError:
        return False, 'invalid_ip'
    payload = {'ip': ip_norm}
    if reason:
        payload['reason'] = reason
    res = panel_rpc(action, payload)
    if res is not None:
        return bool(res.get('ok')), res.get('msg', 'ok')
    bans = _offline_load_db(IP_BANS_FILE, {})
    if not isinstance(bans, dict):
        bans = {}
    if action == 'ban_ip':
        bans[ip_norm] = {'reason': (reason or 'Нарушение правил')[:500], 'banned_at': time.time(), 'linked_user': ''}
        _offline_save_db(IP_BANS_FILE, bans)
        return True, 'ok'
    if ip_norm not in bans:
        return False, 'not_found'
    bans.pop(ip_norm, None)
    _offline_save_db(IP_BANS_FILE, bans)
    return True, 'ok'


def submenu_ip_bans(lang='ru'):
    ru = (lang == 'ru')
    msg = ''
    while True:
        st = get_hub_state()
        bans = st.get('ip_bans') or []
        clear_screen()
        print(c_cyan('===================================================================='))
        print(c_bold('  ' + ('БАНЫ ПО IP-АДРЕСАМ' if ru else 'IP ADDRESS BANS')))
        print(c_cyan('===================================================================='))
        if not bans:
            print('  ' + c_dim('Забаненных IP-адресов пока нет.' if ru else 'No banned IP addresses.'))
        else:
            for idx, b in enumerate(bans, 1):
                lu = f' ({b["linked_user"]})' if b.get('linked_user') else ''
                rs = f' — {b["reason"]}' if b.get('reason') else ''
                print(f'    {idx}. {c_red(b["ip"])}{lu}{rs}')
        print(c_dim('--------------------------------------------------------------------'))
        print(f'  [1] {"Забанить IP-адрес" if ru else "Ban IP address"}')
        print(f'  [2] {"Разбанить IP (по номеру или адресу)" if ru else "Unban IP (by number or address)"}')
        print(f'  [0] {"Назад" if ru else "Back"}')
        print(c_cyan('===================================================================='))
        if msg:
            print(f'  {c_yellow(">>")} {msg}')
        ch = input('  > ').strip()
        if ch == '0' or ch == '':
            return msg
        if ch == '1':
            ip_in = input('  ' + ('IP-адрес для блокировки: ' if ru else 'IP address to ban: ')).strip()
            if ip_in:
                reason = input('  ' + ('Причина (Enter — по умолчанию): ' if ru else 'Reason (Enter for default): ')).strip()
                ok, err = ip_ban_action('ban_ip', ip_in, reason)
                msg = (f'IP {ip_in} заблокирован.' if ru else f'IP {ip_in} banned.') if ok else f'Error: {err}'
        elif ch == '2':
            raw = input('  ' + ('Номер из списка или IP: ' if ru else 'Number or IP: ')).strip()
            if raw.isdigit() and 1 <= int(raw) <= len(bans):
                raw = bans[int(raw) - 1]['ip']
            if raw:
                ok, err = ip_ban_action('unban_ip', raw)
                msg = (f'IP {raw} разблокирован.' if ru else f'IP {raw} unbanned.') if ok else f'Error: {err}'


def host_delete_notebook(nid, purge_notes=True):
    res = panel_rpc('del_notebook_host', {'id': nid, 'purge_notes': bool(purge_notes)})
    if res is not None:
        return bool(res.get('ok')), res.get('msg', 'ok')
    nbs = _offline_load_db(NOTEBOOKS_FILE, [])
    if not isinstance(nbs, list):
        return False, 'not_found'
    target = next((nb for nb in nbs if isinstance(nb, dict) and nb.get('id') == nid), None)
    if not target:
        return False, 'not_found'
    children = {}
    for nb in nbs:
        if isinstance(nb, dict):
            children.setdefault(nb.get('parent_id') or None, []).append(nb.get('id'))
    drop_ids = set()
    if purge_notes:
        st_q = [nid]
        while st_q:
            cur = st_q.pop()
            if cur in drop_ids:
                continue
            drop_ids.add(cur)
            st_q.extend(children.get(cur, []))
    else:
        drop_ids = {nid}
    new_parent = target.get('parent_id') or None
    nbs = [nb for nb in nbs if isinstance(nb, dict) and nb.get('id') not in drop_ids]
    if not purge_notes:
        for nb in nbs:
            if (nb.get('parent_id') or None) == nid:
                nb['parent_id'] = new_parent
    _offline_save_db(NOTEBOOKS_FILE, nbs)
    notes = _offline_load_db(NOTES_FILE, [])
    if isinstance(notes, list):
        if purge_notes:
            kept = [n for n in notes if isinstance(n, dict) and (n.get('notebook_id') or None) not in drop_ids]
            removed = [n for n in notes if isinstance(n, dict) and (n.get('notebook_id') or None) in drop_ids]
            _offline_save_db(NOTES_FILE, kept)
            ndir = os.path.join(ROOT, 'notes_data')
            for rn in removed:
                for nf in (rn.get('files') or []):
                    if not any(nf in (kn.get('files') or []) for kn in kept):
                        fp = os.path.join(ndir, os.path.basename(str(nf)))
                        if os.path.isfile(fp):
                            try:
                                os.remove(fp)
                            except OSError:
                                pass
        else:
            for n in notes:
                if isinstance(n, dict) and (n.get('notebook_id') or None) == nid:
                    n['notebook_id'] = new_parent
            _offline_save_db(NOTES_FILE, notes)
    return True, 'ok'


def submenu_host_notebooks(lang='ru'):
    ru = (lang == 'ru')
    msg = ''
    while True:
        st = get_hub_state()
        nbs = st.get('notebooks') or []
        clear_screen()
        print(c_cyan('===================================================================='))
        print(c_bold('  ' + ('БЛОКНОТЫ НА СЕРВЕРЕ (УПРАВЛЕНИЕ ХОСТА — БЕЗ ДОСТУПА К ТЕКСТУ)' if ru else 'HOST NOTEBOOKS (ENCRYPTED METADATA — DELETE ONLY)')))
        print(c_cyan('===================================================================='))
        if not nbs:
            print('  ' + c_dim('Блокнотов на сервере пока нет.' if ru else 'No notebooks stored on server.'))
        else:
            for idx, nb in enumerate(nbs, 1):
                p_badge = c_yellow(f'PRIVATE | WL:{nb.get("allowed_count", 0)}') if nb.get('is_private') else c_dim('PUBLIC')
                short_id = str(nb.get('id') or '')[:12]
                print(f'    {idx}. ID:{short_id}… | {"Владелец" if ru else "Owner"}: {c_bold(nb.get("owner") or "shared")} | [{p_badge}] | {"Заметок" if ru else "Notes"}: {nb.get("notes_count", 0)}')
        print(c_dim('--------------------------------------------------------------------'))
        print(f'  [1] {"Удалить блокнот и все заметки внутри (по номеру или ID)" if ru else "Delete notebook and all notes inside (by number or ID)"}')
        print(f'  [2] {"Удалить только папку блокнота (заметки поднимутся выше)" if ru else "Delete notebook folder only (move notes to parent)"}')
        print(f'  [0] {"Назад" if ru else "Back"}')
        print(c_cyan('===================================================================='))
        if msg:
            print(f'  {c_yellow(">>")} {msg}')
        ch = input('  > ').strip()
        if ch in ('0', ''):
            return msg
        if ch in ('1', '2') and nbs:
            raw = input('  ' + ('Номер из списка или ID блокнота: ' if ru else 'Number from list or notebook ID: ')).strip()
            target_id = None
            if raw.isdigit() and 1 <= int(raw) <= len(nbs):
                target_id = nbs[int(raw) - 1]['id']
            elif raw:
                target_id = next((x['id'] for x in nbs if str(x.get('id', '')).startswith(raw)), None)
            if target_id:
                purge = (ch == '1')
                ok, err = host_delete_notebook(target_id, purge_notes=purge)
                msg = ('Блокнот удалён с сервера.' if ru else 'Notebook deleted from server.') if ok else f'Error: {err}'
            else:
                msg = ('Блокнот не найден.' if ru else 'Notebook not found.')


def submenu_hw_presets(lang='ru'):
    import bootstrap
    ru = (lang == 'ru')
    env = read_env_map()
    cur = (env.get('HW_PRESET') or 'auto').strip().lower()
    clear_screen()
    print(c_cyan('===================================================================='))
    print(c_bold('  ' + ('ПРЕСЕТЫ ПРОИЗВОДИТЕЛЬНОСТИ И ЖЕЛЕЗА' if ru else 'HARDWARE PERFORMANCE PRESETS')))
    print(c_cyan('===================================================================='))
    rows = [
        ('1', 'auto', 'Авто-профайлер под железо хоста (рекомендуется)' if ru else 'Auto-detect host hardware (recommended)'),
        ('2', 'minimal_safe', 'Minimal Safe (4MB×1) — слабые чипы Helio G88 / аварийный запуск' if ru else 'Minimal Safe (4MB×1) — Helio G88 / low-RAM / crash recovery'),
        ('3', 'mobile_low', 'Lite / Mobile (8MB×2) — смартфоны и ПК до 4 ГБ ОЗУ' if ru else 'Lite / Mobile (8MB×2) — phones & <=4 GB RAM'),
        ('4', 'standard', 'Standard (32MB×6) — обычные домашние ПК (8–12 ГБ ОЗУ)' if ru else 'Standard (32MB×6) — 8–12 GB RAM PCs'),
        ('5', 'high_perf', 'High (32MB×10) — игровые ПК 16 ГБ / 8+ потоков' if ru else 'High (32MB×10) — 16 GB / 8+ threads'),
        ('6', 'enthusiast', 'Max Enthusiast (64MB×12) — R7 5800X3D / 32 ГБ ОЗУ' if ru else 'Max Enthusiast (64MB×12) — 32 GB / 12–16 threads'),
        ('7', 'workstation', 'Workstation (96MB×16) — мощные станции 48–64 ГБ / 20+ потоков' if ru else 'Workstation (96MB×16) — 48–64 GB / 20+ threads'),
        ('8', 'extreme_server', 'Extreme Server (128MB×24) — топовые ПК/серверы 96+ ГБ / 32+ потоков' if ru else 'Extreme Server (128MB×24) — 96+ GB / 32+ threads'),
    ]
    for k, code, desc in rows:
        mark = c_green(' ●') if cur == code else ''
        print(f'  [{k}] {desc}{mark}')
    print(f'  [0] {"Назад" if ru else "Back"}')
    print(c_cyan('===================================================================='))
    ch = input('  > ').strip()
    pick_map = {r[0]: r[1] for r in rows}
    if ch not in pick_map:
        return ''
    chosen = pick_map[ch]
    hw = apply_hw_preset(chosen)
    if get_hub_state()['running']:
        restart_server(lang)
    return (
        f'Пресет {chosen} применён ({hw["chunk_size_mb"]}MB×{hw["parallel_uploads"]}).'
        if ru
        else f'Preset {chosen} applied ({hw["chunk_size_mb"]}MB×{hw["parallel_uploads"]}).'
    )


def submenu_users(lang='ru'):
    ru = (lang == 'ru')
    msg = ''
    while True:
        st = get_hub_state()
        users = st['users']
        ip_bans = st.get('ip_bans') or []
        glob_unlim = bool(st.get('quota_unlimited_all'))
        def_q = st.get('default_quota_gb', 15)
        clear_screen()
        print(c_cyan('===================================================================='))
        print(c_bold('  ' + ('АДМИНКИ, КВОТЫ ХРАНИЛИЩА И БАНЫ' if ru else 'ADMINS, STORAGE QUOTAS & BANS')))
        print(c_cyan('===================================================================='))
        q_banner = (
            (c_green('БЕЗЛИМИТ ДЛЯ ВСЕХ') if ru else c_green('UNLIMITED FOR ALL'))
            if glob_unlim
            else (f'{def_q:g} ГБ на пользователя (админам — безлимит)' if ru else f'{def_q:g} GB per user (admins unlimited)')
        )
        print(f'  {"Свободно на сервере" if ru else "Server usable free"}: {c_cyan(_fmt_bytes(st.get("disk_free_bytes") or 0))}  |  {"Режим квот" if ru else "Quota policy"}: {q_banner}')
        print(c_dim('--------------------------------------------------------------------'))
        if not users:
            print('  ' + c_dim('Пользователей пока нет. Вы можете выдать админку на свой логин заранее!' if ru else 'No users yet. You can pre-grant admin to your username right now!'))
        else:
            for idx, u in enumerate(users, 1):
                badges = []
                if u['is_admin']:
                    badges.append(c_green('ADMIN'))
                if u.get('unlimited_quota') or u['is_admin'] or glob_unlim:
                    badges.append(c_cyan('UNLIM'))
                if u['banned']:
                    badges.append(c_red('BANNED'))
                if u['muted']:
                    badges.append(c_yellow(f'MUTED {u["muted_left"]}s'))
                ip_tag = f' {c_dim("(" + u["last_ip"] + ")")}' if u.get('last_ip') else ''
                used_tag = f' {c_dim("[" + _fmt_bytes(u.get("used_bytes") or 0) + "]")}' if st.get('running') else ''
                tag = (' [' + ' | '.join(badges) + ']') if badges else ''
                print(f'    {idx}. {c_bold(u["username"])}{ip_tag}{used_tag}{tag}')
        print(c_dim('--------------------------------------------------------------------'))
        print(f'  [1] {"Выдать админку (по номеру или логину)" if ru else "Grant admin (by number or username)"}')
        print(f'  [2] {"Снять админку" if ru else "Revoke admin"}')
        print(f'  [3] {"Забанить пользователя (+ привязанный IP)" if ru else "Ban user (+ linked IP)"}')
        print(f'  [4] {"Разбанить пользователя (+ привязанные IP)" if ru else "Unban user (+ linked IPs)"}')
        print(f'  [5] {"Выдать мут в общем чате" if ru else "Mute user in global chat"}')
        print(f'  [6] {"Снять мут" if ru else "Unmute user"}')
        print(f'  [7] {"Удалить аккаунт пользователя" if ru else "Delete user account"}')
        print(f'  [8] {"Выдать / снять персональный безлимит диска" if ru else "Toggle personal unlimited storage for user"}')
        print(f'  [9] {"Переключить глобальный режим: 15 ГБ <-> Безлимит для всех" if ru else "Toggle global policy: 15 GB <-> Unlimited for all"}')
        print(f'  [10] {"Управление банами по IP" if ru else "Manage IP bans"} ({len(ip_bans)})')
        print(f'  [11] {"Блокноты на сервере (удаление приватных/общих папок хостом)" if ru else "Server notebooks (host folder deletion)"} ({len(st.get("notebooks") or [])})')
        print(f'  [12] {"Задать / сбросить пароль пользователю" if ru else "Set / reset user password"}')
        print(f'  [13] {"Сбросить активные сессии пользователя (снять блокировку 2FA)" if ru else "Clear user sessions (reset offline 2FA lock)"}')
        print(f'  [0] {"Назад в главное меню" if ru else "Back to main menu"}')
        print(c_cyan('===================================================================='))
        if msg:
            print(f'  {c_yellow(">>")} {msg}')
        ch = input('  > ').strip()
        if ch == '0' or ch == '':
            return ''
        if ch == '1':
            target = _pick_user(users, '  ' + ('Номер из списка или логин (0 — отмена): ' if ru else 'Number or username (0 to cancel): '))
            if target:
                ok, err = user_action('admin', target)
                msg = (f'Права администратора выданы: {target}' if ru else f'Admin granted to: {target}') if ok else f'Error: {err}'
        elif ch == '2':
            target = _pick_user(users, '  ' + ('Номер или логин: ' if ru else 'Number or username: '))
            if target:
                ok, err = user_action('unadmin', target)
                msg = (f'Права администратора сняты: {target}' if ru else f'Admin revoked from: {target}') if ok else f'Error: {err}'
        elif ch == '3':
            target = _pick_user(users, '  ' + ('Кого забанить (номер/логин): ' if ru else 'User to ban (number/username): '))
            if target:
                reason = input('  ' + ('Причина (Enter — по умолчанию): ' if ru else 'Reason (Enter for default): ')).strip()
                ok, err = user_action('ban', target, reason=reason)
                msg = (f'Пользователь {target} заблокирован.' if ru else f'User {target} banned.') if ok else f'Error: {err}'
        elif ch == '4':
            target = _pick_user(users, '  ' + ('Кого разбанить (номер/логин): ' if ru else 'User to unban (number/username): '))
            if target:
                ok, err = user_action('unban', target)
                msg = (f'Пользователь {target} разблокирован.' if ru else f'User {target} unbanned.') if ok else f'Error: {err}'
        elif ch == '5':
            target = _pick_user(users, '  ' + ('Кому выдать мут (номер/логин): ' if ru else 'User to mute (number/username): '))
            if target:
                dur = input('  ' + ('Срок (например 10m, 1h, 1d) [10m]: ' if ru else 'Duration (e.g. 10m, 1h, 1d) [10m]: ')).strip() or '10m'
                reason = input('  ' + ('Причина (Enter — по умолчанию): ' if ru else 'Reason (Enter for default): ')).strip()
                ok, err = user_action('mute', target, duration=dur, reason=reason)
                msg = (f'Мут выдан пользователю {target} ({dur}).' if ru else f'Muted {target} ({dur}).') if ok else f'Error: {err}'
        elif ch == '6':
            target = _pick_user(users, '  ' + ('С кого снять мут (номер/логин): ' if ru else 'User to unmute (number/username): '))
            if target:
                ok, err = user_action('unmute', target)
                msg = (f'Мут снят с {target}.' if ru else f'Unmuted {target}.') if ok else f'Error: {err}'
        elif ch == '7':
            target = _pick_user(users, '  ' + ('Кого удалить безвозвратно (номер/логин): ' if ru else 'User to permanently delete: '))
            if target:
                conf = input('  ' + (f'Удалить {target} и все данные? (y/N): ' if ru else f'Delete {target} and all data? (y/N): ')).strip().lower()
                if conf == 'y':
                    ok, err = user_action('deluser', target)
                    msg = (f'Аккаунт {target} удалён.' if ru else f'User {target} deleted.') if ok else f'Error: {err}'
        elif ch == '8':
            target = _pick_user(users, '  ' + ('Кому переключить безлимит (номер/логин): ' if ru else 'User to toggle unlimited storage (number/username): '))
            if target:
                ok, err = user_action('toggle_user_unlimited', target)
                msg = (f'Персональный безлимит обновлён для {target}.' if ru else f'Unlimited storage toggled for {target}.') if ok else f'Error: {err}'
        elif ch == '9':
            now_unlim = toggle_global_quota_unlimited()
            msg = (
                ('Включён безлимит диска для всех пользователей.' if ru else 'Unlimited storage enabled for all users.')
                if now_unlim
                else ('Включена квота 15 ГБ на пользователя (админам — безлимит).' if ru else '15 GB per-user quota enabled (admins remain unlimited).')
            )
        elif ch == '10':
            msg = submenu_ip_bans(lang)
        elif ch == '11':
            msg = submenu_host_notebooks(lang)
        elif ch == '12':
            target = _pick_user(users, '  ' + ('Кому задать пароль (номер/логин): ' if ru else 'User to set password for (number/username): '))
            if target:
                pwd_in = input('  ' + ('Новый пароль (мин. 8 симв., буквы + цифра + заглавная/символ): ' if ru else 'New password (min 8 chars, letters + digit + upper/symbol): ')).strip()
                if not pwd_in:
                    msg = ('Отменено.' if ru else 'Cancelled.')
                else:
                    res = panel_rpc('set_password', {'username': target, 'password': pwd_in, 'clear_sessions': True})
                    if res is not None:
                        ok_p = bool(res.get('ok'))
                        msg = (f'Пароль обновлён и сессии сброшены для {res.get("username", target)}.' if ru else f'Password updated and sessions cleared for {res.get("username", target)}.') if ok_p else f'Error: {res.get("msg", "failed")}'
                    else:
                        u_db = _offline_load_db(USERS_FILE, {})
                        canon = next((k for k in u_db.keys() if k.lower() == target.lower()), None)
                        if not canon:
                            msg = ('Пользователь не найден.' if ru else 'User not found.')
                        elif len(pwd_in) < 8 or not re.search(r'[A-Za-z\u0400-\u04FF]', pwd_in) or not re.search(r'\d', pwd_in) or not (re.search(r'[A-Z]', pwd_in) or re.search(r'[^A-Za-z0-9\u0400-\u04FF]', pwd_in)):
                            msg = ('Пароль слишком слабый (нужны 8+ символов, буквы, цифра, заглавная или спецсимвол).' if ru else 'Password too weak.')
                        else:
                            from argon2 import PasswordHasher
                            u_db[canon]['password'] = PasswordHasher().hash(pwd_in)
                            u_db[canon]['two_factor'] = True
                            _offline_save_db(USERS_FILE, u_db)
                            msg = (f'Пароль обновлён для {canon}.' if ru else f'Password updated for {canon}.')
        elif ch == '13':
            target = _pick_user(users, '  ' + ('Кому сбросить все сессии и 2FA-ожидание (номер/логин): ' if ru else 'User to clear active sessions for (number/username): '))
            if target:
                res = panel_rpc('clear_user_sessions', {'username': target})
                if res is not None:
                    msg = (f'Все активные сессии сброшены для {res.get("username", target)}.' if ru else f'Cleared active sessions for {res.get("username", target)}.') if res.get('ok') else f'Error: {res.get("msg", "failed")}'
                else:
                    msg = ('Операция доступна при запущенном сервере.' if ru else 'Start the server first to clear live sessions.')


def submenu_network(lang='ru'):
    import bootstrap
    ru = (lang == 'ru')
    msg = ''
    while True:
        env = read_env_map()
        port = get_port()
        auto_docker = (env.get('AUTO_DOCKER_REDIS') or '0').strip().lower() in ('1', 'true', 'yes')
        disable_docker = (env.get('DISABLE_DOCKER_REDIS') or '0').strip().lower() in ('1', 'true', 'yes')
        clear_screen()
        print(c_cyan('===================================================================='))
        print(c_bold('  ' + ('СЕТЬ, ПОРТ, TLS И СЕРВИСЫ' if ru else 'NETWORK, PORT, TLS & SERVICES')))
        print(c_cyan('===================================================================='))
        print(f'  [1] {"Сменить HTTPS-порт сервера" if ru else "Change HTTPS port"} ({port})')
        print(f'  [2] {"Открыть порт в брандмауэре ОС (Firewall)" if ru else "Allow port in OS Firewall"} ({port}/TCP)')
        print(f'  [3] {"Перевыпустить TLS-сертификат под текущие IP сети" if ru else "Regenerate self-signed TLS certificate for current IPs"}')
        docker_active = bootstrap.docker_redis_container_running()
        docker_lbl = (c_green('zipzapper-redis ЗАПУЩЕН') if docker_active else (c_yellow('Без Docker') if disable_docker else ('Авто: ВКЛ' if auto_docker else 'Авто: ВЫКЛ'))) if ru else (c_green('zipzapper-redis RUNNING') if docker_active else (c_yellow('No Docker') if disable_docker else ('Auto: ON' if auto_docker else 'Auto: OFF')))
        vt_has = bool((env.get('VIRUSTOTAL_API_KEY') or '').strip())
        vt_lbl = (c_green('ЗАДАН') if vt_has else c_dim('не задан')) if ru else (c_green('SET') if vt_has else c_dim('not set'))
        print(f'  [4] {"Docker Redis (запустить / отключить без Docker / скачать)" if ru else "Docker Redis (start / disable / download)"}: [{docker_lbl}]')
        print(f'  [5] {"Проверить / обновить пакеты requirements.txt" if ru else "Verify / reinstall requirements.txt"}')
        print(f'  [6] {"Ключ VirusTotal API (для виджета проверки до 200 МБ)" if ru else "VirusTotal API key (for <=200 MB scan widget)"}: [{vt_lbl}]')
        cur_hw_p = (env.get('HW_PRESET') or 'auto').strip().lower()
        print(f'  [7] {"Пресет железа и лимитов (Auto / Minimal Safe / Workstation / Extreme)" if ru else "Hardware & limits preset (Auto / Minimal Safe / Workstation / Extreme)"}: [{c_cyan(cur_hw_p.upper())}]')
        if os.name == 'nt':
            print(f'  [8] {"Добавить папки хаба в исключения Windows Defender" if ru else "Add hub storage folders to Windows Defender exclusions"}')
        print(f'  [0] {"Назад" if ru else "Back"}')
        print(c_cyan('===================================================================='))
        if msg:
            print(f'  {c_yellow(">>")} {msg}')
        ch = input('  > ').strip()
        if ch == '0' or ch == '':
            return msg
        if ch == '1':
            raw_p = input('  ' + ('Новый порт (1024-65535): ' if ru else 'New port (1024-65535): ')).strip()
            if raw_p.isdigit() and 1024 <= int(raw_p) <= 65535:
                was_running = get_hub_state()['running']
                if was_running:
                    stop_server(lang)
                write_env_updates({'BIND_PORT': str(int(raw_p))})
                bootstrap.try_firewall(quiet=True)
                if was_running:
                    _, m2 = start_server(lang)
                    msg = m2
                else:
                    msg = (f'Порт изменён на {raw_p}.' if ru else f'Port updated to {raw_p}.')
            else:
                msg = ('Некорректный порт.' if ru else 'Invalid port.')
        elif ch == '2':
            if os.name == 'nt' and shutil.which('powershell'):
                cmd = f'Start-Process netsh -ArgumentList \'advfirewall firewall add rule name="ZipZapper HTTPS" dir=in action=allow protocol=TCP localport={port}\' -Verb RunAs'
                subprocess.run(['powershell', '-NoProfile', '-Command', cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                msg = (f'Запрошено правило Windows Firewall для TCP {port}.' if ru else f'Requested Windows Firewall rule for TCP {port}.')
            elif bootstrap.is_macos():
                fw_bin = '/usr/libexec/ApplicationFirewall/socketfilterfw'
                if os.path.isfile(fw_bin):
                    r_fw = subprocess.run([fw_bin, '--getglobalstate'], capture_output=True, text=True)
                    fw_out = (r_fw.stdout or '').strip()
                    if 'disabled' in fw_out.lower():
                        msg = (f'macOS Firewall выключен — порт TCP {port} доступен в локальной сети.' if ru else f'macOS Firewall is disabled — TCP {port} is reachable on LAN.')
                    else:
                        msg = (f'macOS Firewall включён: разрешите входящие для Python в Настройки -> Сеть -> Брандмауэр (TCP {port}).' if ru else f'macOS Firewall is active: allow Python in System Settings -> Network -> Firewall (TCP {port}).')
                else:
                    msg = (f'На macOS разрешите входящие соединения для Python в Системных настройках (TCP {port}).' if ru else f'On macOS, allow incoming connections for Python in System Settings (TCP {port}).')
            elif shutil.which('ufw') and shutil.which('sudo'):
                subprocess.run(['sudo', 'ufw', 'allow', f'{port}/tcp'])
                msg = f'ufw allow {port}/tcp'
            else:
                bootstrap.try_firewall(quiet=False)
                msg = ('Правило брандмауэра проверено.' if ru else 'Firewall rule checked.')
        elif ch == '3':
            was_running = get_hub_state()['running']
            if was_running:
                stop_server(lang)
            for fn in ('cert.pem', 'key.pem'):
                p = os.path.join(ROOT, fn)
                if os.path.isfile(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
            if was_running:
                _, m2 = start_server(lang)
                msg = ('Сертификат TLS перевыпущен. ' if ru else 'TLS certificate regenerated. ') + m2
            else:
                msg = ('Старый сертификат удалён — новый создастся при старте сервера.' if ru else 'Old cert removed — new cert will be generated on server start.')
        elif ch == '4':
            if docker_active:
                print()
                print(f'  [1] {"Выключить Docker Redis (работать без Docker на встроенном хранилище)" if ru else "Stop Docker Redis (use built-in encrypted vault without Docker)"}')
                print(f'  [2] {"Отключить автозапуск Docker" if ru else "Disable Docker auto-start"}')
                print(f'  [0] {"Отмена" if ru else "Cancel"}')
                sub_c = input('  > ').strip()
                if sub_c == '1':
                    write_env_updates({'DISABLE_DOCKER_REDIS': '1', 'AUTO_DOCKER_REDIS': '0'})
                    bootstrap.stop_redis_docker()
                    if get_hub_state()['running']:
                        restart_server(lang)
                    msg = ('Docker Redis остановлен, включён режим без Docker.' if ru else 'Docker Redis stopped; no-Docker mode enabled.')
                elif sub_c == '2':
                    write_env_updates({'AUTO_DOCKER_REDIS': '0'})
                    msg = ('Автозапуск Docker отключён.' if ru else 'Docker auto-start disabled.')
            else:
                m_dock = offer_docker_redis_for_strict_mode(lang)
                if not m_dock:
                    new_val = '0' if auto_docker else '1'
                    write_env_updates({'AUTO_DOCKER_REDIS': new_val})
                    m_dock = ('Настройка AUTO_DOCKER_REDIS обновлена.' if ru else 'AUTO_DOCKER_REDIS updated.')
                msg = m_dock
        elif ch == '5':
            stamp = bootstrap._deps_stamp_path(sys.executable)
            if os.path.isfile(stamp):
                try:
                    os.remove(stamp)
                except OSError:
                    pass
            ok = bootstrap.ensure_pip(quiet=False)
            msg = ('Зависимости проверены и обновлены.' if ru else 'Dependencies verified.') if ok else ('Ошибка pip.' if ru else 'pip failed.')
        elif ch == '6':
            vt_in = input('  ' + ('Введите VIRUSTOTAL_API_KEY (пусто — удалить ключ): ' if ru else 'Enter VIRUSTOTAL_API_KEY (empty to clear): ')).strip()
            write_env_updates({'VIRUSTOTAL_API_KEY': vt_in})
            if get_hub_state()['running']:
                restart_server(lang)
            msg = ('Ключ VirusTotal обновлён.' if ru else 'VirusTotal API key updated.')
        elif ch == '7':
            m_hw = submenu_hw_presets(lang)
            if m_hw:
                msg = m_hw
        elif ch == '8' and os.name == 'nt':
            ok_def = add_windows_defender_exclusions()
            write_env_updates({'DEFENDER_PROMPT_SHOWN': '1'})
            msg = ('Исключения Windows Defender добавлены.' if ru else 'Windows Defender exclusions added.') if ok_def else ('Не удалось добавить исключения (отменено UAC или ошибка).' if ru else 'Could not add exclusions (UAC cancelled or error).')


def submenu_logs(lang='ru'):
    ru = (lang == 'ru')
    while True:
        clear_screen()
        print(c_cyan('===================================================================='))
        print(c_bold('  ' + ('ПОСЛЕДНИЕ СТРОКИ ЛОГА (server.log)' if ru else 'RECENT SERVER LOGS (server.log)')))
        print(c_cyan('===================================================================='))
        print(read_log_tail(35))
        print(c_cyan('===================================================================='))
        ch = input('  ' + ('[Enter] Обновить  |  [C] Очистить лог  |  [0] Назад: ' if ru else '[Enter] Refresh  |  [C] Clear log  |  [0] Back: ')).strip().lower()
        if ch == '0':
            return
        if ch == 'c':
            try:
                open(SERVER_LOG, 'w', encoding='utf-8').close()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--autostart', action='store_true')
    ap.add_argument('--once', action='store_true')
    ap.add_argument('--stop', action='store_true')
    ap.add_argument('--lang', default='')
    args = ap.parse_args()

    env_init = read_env_map()
    lang = (args.lang or env_init.get('PANEL_LANG') or 'ru').strip().lower()
    if lang not in ('ru', 'en'):
        lang = 'ru'

    if args.stop:
        _, msg = stop_server(lang)
        print(msg)
        return 0

    if not provision_environment(lang):
        if getattr(sys.stdin, 'isatty', lambda: False)():
            input('\nPress Enter to exit...')
        return 1

    maybe_prompt_windows_defender(interactive=not args.once)

    notice = ''
    if args.autostart:
        ok, msg = start_server(lang)
        if not ok and not args.once:
            ok, msg = maybe_recover_server_with_minimal_safe(msg, lang)
        notice = msg
        if not ok and args.once:
            print(c_red(msg))
            return 1

    if args.once:
        render_dashboard(get_hub_state(), lang, notice)
        return 0

    while True:
        st = get_hub_state()
        render_dashboard(st, lang, notice)
        notice = ''
        ru = (lang == 'ru')
        try:
            choice = input('  ' + ('Выберите пункт [0-10]: ' if ru else 'Select option [0-10]: ')).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            stop_server(lang)
            return 0

        if choice == '1':
            if st['running']:
                _, notice = stop_server(lang)
            else:
                ok_s, notice = start_server(lang)
                if not ok_s:
                    _, notice = maybe_recover_server_with_minimal_safe(notice, lang)
        elif choice == '2':
            ok_r, notice = restart_server(lang)
            if not ok_r:
                _, notice = maybe_recover_server_with_minimal_safe(notice, lang)
        elif choice == '3':
            if not st['running']:
                ok, m = start_server(lang)
                if not ok:
                    notice = m
                    continue
                st = get_hub_state()
            url = open_hub_in_browser(st['port'])
            notice = (f'Открыто в браузере: {url}' if ru else f'Opened in browser: {url}')
        elif choice == '4':
            notice = submenu_auth(lang)
        elif choice == '5':
            notice = submenu_e2ee(lang)
        elif choice == '6':
            notice = submenu_users(lang)
        elif choice == '7':
            if st['auth_mode'] == 'login':
                notice = c_red(
                    'Ошибка: пункт [7] недоступен в режиме «Для всех» (по логину). Сначала включите защищённый режим по паролю в п. [4].'
                    if ru
                    else 'Error: option [7] is disabled in Open Hub mode. Switch to Strict Password mode in [4] first.'
                )
                continue
            code, all_inv = create_invite_code()
            clear_screen()
            print(c_cyan('===================================================================='))
            print(c_bold('  ' + ('НОВЫЙ ИНВАЙТ-КОД СОЗДАН' if ru else 'NEW INVITE CODE CREATED')))
            print(c_cyan('===================================================================='))
            print(f'\n    {c_green(c_bold(code))}\n')
            print(f'  {"Всего активных одноразовых кодов" if ru else "Total active unused codes"}: {len(all_inv)}')
            print(c_cyan('===================================================================='))
            input('  ' + ('Нажмите Enter для возврата в меню...' if ru else 'Press Enter to return...'))
            notice = f'{"Создан инвайт" if ru else "Invite created"}: {code}'
        elif choice == '8':
            notice = submenu_network(lang)
        elif choice == '9':
            submenu_logs(lang)
        elif choice == '10':
            conf = input('  ' + ('ВНИМАНИЕ! Удалить ВСЕ файлы, чаты, заметки и пользователей? (y/N): ' if ru else 'WARNING! Wipe ALL files, chats, notes, and users? (y/N): ')).strip().lower()
            if conf in ('y', 'yes', 'д', 'да'):
                _, m = perform_panel_wipe(lang)
                notice = ('Хаб полностью очищен. ' if ru else 'Hub wiped clean. ') + m
            else:
                notice = ('Сброс отменён.' if ru else 'Wipe cancelled.')
        elif choice == 'l':
            lang = 'en' if lang == 'ru' else 'ru'
            write_env_updates({'PANEL_LANG': lang})
        elif choice == '0':
            if st['running']:
                print(c_dim('--------------------------------------------------------------------'))
                print(f'  [1] {"Остановить сервер и закрыть окно (по умолчанию)" if ru else "Stop server and exit (default)"}')
                print(f'  [2] {"Оставить сервер работать в фоне и закрыть панель" if ru else "Keep server running in background and close panel"}')
                print(f'  [0] {"Отмена" if ru else "Cancel"}')
                ex = input('  > ').strip()
                if ex == '0':
                    continue
                if ex == '2':
                    return 0
                stop_server(lang)
            return 0


if __name__ == '__main__':
    sys.exit(main())
