import ast
import compileall
import io
import os
import re
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, ROOT)


def _owns_upload(meta_entry, username, e2ee_required):
    if not meta_entry or not username:
        return False
    owner = meta_entry.get('owner')
    if owner is None:
        if e2ee_required:
            return False
        return bool(meta_entry.get('legacy', True))
    return owner == username


def _owns_note(note, username, e2ee_required):
    if not note or not username:
        return False
    owner = note.get('owner')
    if owner in (None, 'shared'):
        return not e2ee_required
    return owner == username


def _normalize_pkg(name):
    return re.split(r'[<>=!~;\[]', name.strip(), maxsplit=1)[0].strip().lower().replace('_', '-')


def _has_docstrings(tree):
    nodes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    for node in nodes:
        if ast.get_docstring(node, clean=False) is not None:
            return node.lineno if hasattr(node, 'lineno') else 1
    return None


def main():
    failed = []
    if not compileall.compile_dir(ROOT, quiet=1, maxlevels=0):
        failed.append('compileall')

    req_file = os.path.join(ROOT, 'requirements.txt')
    if not os.path.isfile(req_file):
        failed.append('missing requirements.txt')
        req_pkgs = set()
    else:
        req_pkgs = {
            _normalize_pkg(ln)
            for ln in open(req_file, encoding='utf-8').read().splitlines()
            if ln.strip() and not ln.lstrip().startswith('#')
        }

    import_to_pkg = {
        'argon2': 'argon2-cffi',
        'cv2': 'opencv-python-headless',
        'flask': 'flask',
        'flask_limiter': 'flask-limiter',
        'flask_session': 'flask-session',
        'pil': 'pillow',
        'py7zr': 'py7zr',
        'rarfile': 'rarfile',
        'redis': 'redis',
        'cryptography': 'cryptography',
        'itsdangerous': 'itsdangerous',
        'werkzeug': 'werkzeug',
    }
    local_mods = {'bootstrap', 'panel', 'app', 'smoke_check'}
    stdlib_mods = getattr(sys, 'stdlib_module_names', set())

    for name in ('app.py', 'bootstrap.py', 'panel.py', 'scripts/smoke_check.py'):
        path = os.path.join(ROOT, name)
        if not compileall.compile_file(path, quiet=1):
            failed.append(name)
        raw = open(path, 'rb').read()
        if b'\r\n' in raw:
            failed.append(f'CRLF in {name}')
        src = raw.decode('utf-8')
        if name == 'app.py' and 'from OpenSSL' in src:
            failed.append('legacy pyOpenSSL import in app.py')
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                failed.append(f'comment in {name}:{tok.start[0]}')
                break
        tree = ast.parse(src, filename=name)
        doc_line = _has_docstrings(tree)
        if doc_line is not None:
            failed.append(f'docstring in {name}:{doc_line}')
        for node in ast.walk(tree):
            mod = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod = alias.name.split('.')[0].lower()
                    if mod not in stdlib_mods and mod not in local_mods:
                        pkg = import_to_pkg.get(mod, mod.replace('_', '-'))
                        if req_pkgs and pkg not in req_pkgs:
                            failed.append(f'{name} unpinned import {mod} -> {pkg}')
            elif isinstance(node, ast.ImportFrom) and node.module:
                mod = node.module.split('.')[0].lower()
                if mod not in stdlib_mods and mod not in local_mods:
                    pkg = import_to_pkg.get(mod, mod.replace('_', '-'))
                    if req_pkgs and pkg not in req_pkgs:
                        failed.append(f'{name} unpinned import {mod} -> {pkg}')

    assert _owns_upload({'owner': 'alice'}, 'alice', True)
    assert not _owns_upload({'owner': 'bob'}, 'alice', True)
    assert not _owns_upload({'legacy': True}, 'alice', True)
    assert _owns_upload({'legacy': True}, 'alice', False)
    assert _owns_note({'owner': 'alice'}, 'alice', True)
    assert not _owns_note({'owner': 'shared'}, 'alice', True)
    assert _owns_note({'owner': 'shared'}, 'alice', False)

    from bootstrap import DEFAULT_ENV, HW_PRESET_TABLE, classify_ip, is_macos, is_trusted_client_ip, stop_redis_docker

    assert callable(stop_redis_docker)
    assert is_trusted_client_ip('127.0.0.1')
    assert classify_ip('192.168.1.1') in ('lan', 'private', 'public', 'loopback')
    assert isinstance(is_macos(), bool)
    assert 'AUTH_MODE=login' in DEFAULT_ENV
    assert 'E2EE_REQUIRED=auto' in DEFAULT_ENV
    assert 'minimal_safe' in HW_PRESET_TABLE and 'extreme_server' in HW_PRESET_TABLE

    for legacy in (
        'auto.bat', 'auto.sh', 'auto-termux.sh', 'Текстовый документ.txt',
        'start-windows.bat', 'start-linux.sh', 'start-macos.command', 'start-termux.sh',
    ):
        if os.path.exists(os.path.join(ROOT, legacy)):
            failed.append(f'unwanted file present: {legacy}')

    lf_targets = [
        'scripts/install-unix.sh',
        '.gitignore', '.gitattributes', '.env.example', 'requirements.txt', 'README.md', 'README.ru.md',
        'templates/index.html', 'templates/chat.html', 'templates/login.html', 'templates/security.html',
        'mobile/README.md', 'mobile/pubspec.yaml', 'mobile/lib/main.dart',
    ]
    if os.path.isdir(os.path.join(ROOT, 'desktop-webview-app')):
        lf_targets.extend([
            'desktop-webview-app/src/ui/loading.html',
            'desktop-webview-app/src/main/main.js',
            'desktop-webview-app/src/shared/cert-store.js',
        ])
    if os.path.isdir(os.path.join(ROOT, 'android-app')):
        lf_targets.extend([
            'android-app/app/src/main/assets/loading.html',
            'android-app/app/src/main/java/com/zipzapper/app/CertManager.kt',
            'android-app/app/src/main/java/com/zipzapper/app/ZZWebViewClient.kt',
        ])
    for lf_file in lf_targets:
        fpath = os.path.join(ROOT, lf_file)
        if not os.path.exists(fpath):
            failed.append(f'missing {lf_file}')
            continue
        raw = open(fpath, 'rb').read()
        if b'\r\n' in raw:
            failed.append(f'CRLF found in {lf_file}')

    win_scripts = ['scripts/install-windows.ps1', 'scripts/sync-dist.ps1']
    if os.path.isdir(os.path.join(ROOT, 'desktop-webview-app')):
        win_scripts.append('desktop-webview-app/build-win-exe.ps1')
    for win_script in win_scripts:
        fpath = os.path.join(ROOT, win_script)
        if not os.path.exists(fpath):
            failed.append(f'missing {win_script}')
            continue
        raw = open(fpath, 'rb').read()
        if b'\n' in raw.replace(b'\r\n', b''):
            failed.append(f'bare LF found in {win_script}')

    gi_path = os.path.join(ROOT, '.gitignore')
    if os.path.isfile(gi_path):
        gi_lines = {ln.strip() for ln in open(gi_path, encoding='utf-8').read().splitlines() if ln.strip()}
        for required_gi in (
            '.env', '.venv/', 'cert.pem', 'key.pem', 'server_data/', 'uploads/', 'notes_data/',
            'server.log', '.bootstrap.*', '*.log', '*.pem', '*.key', '.DS_Store', 'Thumbs.db', '.vscode/', '.idea/'
        ):
            if required_gi not in gi_lines:
                failed.append(f'.gitignore missing {required_gi}')

    env_ex_path = os.path.join(ROOT, '.env.example')
    if os.path.isfile(env_ex_path):
        env_ex_text = open(env_ex_path, encoding='utf-8').read()
        for secret_k in ('ZIPZAPPER_DB_KEY=', 'SECRET_KEY=', 'VIRUSTOTAL_API_KEY=', 'WEBRTC_TURN_CRED='):
            for ln in env_ex_text.splitlines():
                if ln.startswith(secret_k) and ln.split('=', 1)[1].strip():
                    failed.append(f'.env.example sets secret {secret_k}')

    skip_scan_dirs = {'.git', '.venv', 'venv', 'node_modules', '__pycache__', 'build', '.gradle', 'dist', 'server_data', 'uploads', 'notes_data'}
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if d not in skip_scan_dirs]
        for fn in fns:
            if fn.endswith(('.bak', '.tmp', '.orig', '.swp')) or fn in ('.DS_Store', 'Thumbs.db'):
                failed.append(f'stray junk file: {os.path.relpath(os.path.join(dp, fn), ROOT)}')

    for tpl in ('templates/index.html', 'templates/chat.html', 'templates/login.html', 'templates/security.html'):
        text = open(os.path.join(ROOT, tpl), encoding='utf-8').read()
        for req_marker in ('amoled-mode', 'toggleTheme', 'lite-mode', 'zz-switch', 'zz-switch-thumb', 'Упрощ. режим'):
            if req_marker not in text:
                failed.append(f'{tpl} missing {req_marker}')
        if 'Слабые устр.' in text:
            failed.append(f'{tpl} keeps old label Слабые устр.')
        if '<!--' in text:
            failed.append(f'{tpl} has HTML comment')
        for forbidden_guide in ('панели [8]', 'panel [8]', '[6] → [13]', 'host panel', 'сбросьте сессии на хосте', 'у владельца хаба', 'запросите новый'):
            if forbidden_guide in text.lower():
                failed.append(f'{tpl} exposes server/admin guide: {forbidden_guide}')
        if tpl in ('templates/login.html', 'templates/security.html'):
            for pw_marker in ('pwClassCount', 'passwordUsernameOverlap', 'WEAK_PASSWORD_BASE_RE', 'WEAK_SEQUENCE_RE'):
                if pw_marker not in text:
                    failed.append(f'{tpl} missing {pw_marker}')
        if 'deriveMasterKey' in text or 'unlockMasterKey' in text:
            failed.append(f'{tpl} has legacy master key KDF')
        if tpl != 'templates/login.html' and 'sidebar-user-card' not in text:
            failed.append(f'{tpl} missing sidebar-user-card')
        if tpl.endswith('index.html'):
            for marker in ('_pxSyncOnScroll', '#upload-zone:not([data-px])', 'notes-empty', 'nb-priv-badge', 'requestCloseNoteEditor', 'zz-hover-tip', 'positionGearMenu', 'formatUnreadCap', 'secCount > 0', 'sq-devices-label', 'authenticated === false'):
                if marker not in text:
                    failed.append(f'index.html missing {marker}')
            if '.files-table th:not(:nth-child(4))' in text:
                failed.append('index.html th clipping regression')
        if tpl.endswith('chat.html'):
            for marker in (
                'decryptMessageE2E', 'phone-off', 'chat_ephemeral', 'findUnreadJumpTarget',
                'chatPaneEnter', 'triggerDesktopChatEnterAnim', 'chat-header-search:not(.active)',
                'getChatInputMaxHeight', ':not(.mobile-back-btn)', 'zz-desktop-app', 'formatTabUnreadCount',
                'csq-devices-label', 'authenticated === false',
            ):
                if marker not in text:
                    failed.append(f'chat.html missing {marker}')
            if 'chatInputHovered' in text:
                failed.append('chat.html hover collapse regression')
            if text.count('async function decryptE2ELegacy') != 1:
                failed.append('chat decryptE2ELegacy duplicate/missing')
        if tpl.endswith('login.html') and 'syncAuthPolicyLive' not in text:
            failed.append('login.html missing syncAuthPolicyLive')
        if tpl.endswith('security.html') and 'authenticated === false' not in text:
            failed.append('security.html missing authenticated check')

    app_src = open(os.path.join(ROOT, 'app.py'), encoding='utf-8').read()
    for app_marker in ('chat_ephemeral', 'HW_PRESET', 'is_reserved_username_or_lookalike', 'TWOFA_OFFLINE_GRACE_SEC', 'get_security_unread_status', 'password_strength_details', '_cert_is_usable', 'claiming_passwordless', 'DISABLE_DOCKER_REDIS', "'authenticated': err is None"):
        if app_marker not in app_src:
            failed.append(f'app.py missing {app_marker}')

    from app import password_strength_details, password_strength_level, validate_password_strength

    assert password_strength_level('Solar_99')[0] == 'medium'
    assert password_strength_level('Зима#2026')[0] == 'medium'
    assert password_strength_level('Aa1!zxcm')[0] == 'medium'
    assert password_strength_level('Vortex#Sky29')[0] == 'strong'
    assert password_strength_level('Зима#Океан2026')[0] == 'strong'
    assert password_strength_level('Abcd1234!')[0] == 'weak'
    assert password_strength_level('Password123!')[0] == 'weak'
    assert password_strength_level('Пароль123!')[0] == 'weak'
    assert password_strength_level('Aa1!Aa1!')[0] == 'weak'
    assert password_strength_details('Masya2026!', username='masya')[2] == 'username'
    assert not validate_password_strength('Masya2026!', username='masya')[0]
    assert validate_password_strength('Vortex#Sky29', username='masya')[0]

    if os.path.isdir(os.path.join(ROOT, 'desktop-webview-app')):
        desk_main = open(os.path.join(ROOT, 'desktop-webview-app/src/main/main.js'), encoding='utf-8').read()
        for desk_marker in ('requestSingleInstanceLock', 'did-fail-load', 'setPermissionCheckHandler', 'zz:return-discovery', 'KeyO', 'canGoBack', 'spkiSha256'):
            if desk_marker not in desk_main:
                failed.append(f'desktop main.js missing {desk_marker}')

        cert_store_js = open(os.path.join(ROOT, 'desktop-webview-app/src/shared/cert-store.js'), encoding='utf-8').read()
        if 'spki' not in cert_store_js:
            failed.append('desktop cert-store.js missing spki')

        desk_pkg = open(os.path.join(ROOT, 'desktop-webview-app/package.json'), encoding='utf-8').read()
        for pkg_marker in ('electron-builder', '"portable"', 'ZipZapper.exe'):
            if pkg_marker not in desk_pkg:
                failed.append(f'desktop package.json missing {pkg_marker}')

        lpath = os.path.join(ROOT, 'desktop-webview-app/src/ui/loading.html')
        ltext = open(lpath, encoding='utf-8').read()
        for lmarker in ('theme-seg-wrap', 'lang-dropdown', 'zz-switch', 'lite-mode', 'lang-flag', 'users_online', 'Упрощ. режим', ':root.lite-mode .shell', 'tutorial-card'):
            if lmarker not in ltext:
                failed.append(f'desktop-webview-app/src/ui/loading.html missing {lmarker}')
        if '<!--' in ltext or 'app.py' in ltext:
            failed.append('desktop-webview-app/src/ui/loading.html invalid comment or backend reference')

    if os.path.isdir(os.path.join(ROOT, 'android-app')):
        cert_mgr_kt = open(os.path.join(ROOT, 'android-app/app/src/main/java/com/zipzapper/app/CertManager.kt'), encoding='utf-8').read()
        if 'getStoredSpki' not in cert_mgr_kt:
            failed.append('android CertManager.kt missing getStoredSpki')

        wv_kt = open(os.path.join(ROOT, 'android-app/app/src/main/java/com/zipzapper/app/ZZWebViewClient.kt'), encoding='utf-8').read()
        if 'computeSpkiFingerprint' not in wv_kt:
            failed.append('android ZZWebViewClient.kt missing computeSpkiFingerprint')

        lpath = os.path.join(ROOT, 'android-app/app/src/main/assets/loading.html')
        ltext = open(lpath, encoding='utf-8').read()
        for lmarker in ('theme-seg-wrap', 'lang-dropdown', 'zz-switch', 'lite-mode', 'lang-flag', 'users_online', 'Упрощ. режим', ':root.lite-mode .shell', 'zzSetState', 'zzShowLastServer', 'zzSetConnectTarget', 'zzConnectFailed', 'zzSetProgress', 'zzShowServers', 'ZZBridge'):
            if lmarker not in ltext:
                failed.append(f'android-app/app/src/main/assets/loading.html missing {lmarker}')
        if '<!--' in ltext or 'app.py' in ltext:
            failed.append('android-app/app/src/main/assets/loading.html invalid comment or backend reference')

    if failed:
        print('SMOKE FAIL:', ', '.join(failed))
        sys.exit(1)
    print('SMOKE OK')


if __name__ == '__main__':
    main()
