import 'package:flutter/material.dart';
import 'api/client.dart';
import 'crypto/file_e2e.dart';
import 'services/discovery.dart';

void main() => runApp(const ZipZapperApp());

enum ZzThemeKind { dark, amoled, light }

class ZipZapperApp extends StatefulWidget {
  const ZipZapperApp({super.key});

  @override
  State<ZipZapperApp> createState() => _ZipZapperAppState();
}

class _ZipZapperAppState extends State<ZipZapperApp> {
  ZzThemeKind _theme = ZzThemeKind.dark;
  bool _liteMode = false;
  String _lang = 'en';

  void _cycleTheme() {
    setState(() {
      _theme = switch (_theme) {
        ZzThemeKind.dark => ZzThemeKind.amoled,
        ZzThemeKind.amoled => ZzThemeKind.light,
        ZzThemeKind.light => ZzThemeKind.dark,
      };
    });
  }

  void _toggleLite() => setState(() => _liteMode = !_liteMode);
  void _toggleLang() => setState(() => _lang = _lang == 'en' ? 'ru' : 'en');

  ThemeData _buildTheme() {
    if (_theme == ZzThemeKind.light) {
      return ThemeData(
        brightness: Brightness.light,
        colorSchemeSeed: const Color(0xFF2563EB),
        scaffoldBackgroundColor: const Color(0xFFF1F5F9),
        useMaterial3: true,
      );
    }
    final bg = _theme == ZzThemeKind.amoled ? Colors.black : const Color(0xFF05070A);
    final surface = _theme == ZzThemeKind.amoled ? const Color(0xFF050507) : const Color(0xFF0C1118);
    return ThemeData(
      brightness: Brightness.dark,
      colorSchemeSeed: const Color(0xFF3B82F6),
      scaffoldBackgroundColor: bg,
      cardColor: surface,
      appBarTheme: AppBarTheme(backgroundColor: bg, surfaceTintColor: Colors.transparent),
      useMaterial3: true,
    );
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ZipZapper',
      debugShowCheckedModeBanner: false,
      theme: _buildTheme(),
      home: LoginScreen(
        themeKind: _theme,
        liteMode: _liteMode,
        lang: _lang,
        onCycleTheme: _cycleTheme,
        onToggleLite: _toggleLite,
        onToggleLang: _toggleLang,
      ),
    );
  }
}

class LoginScreen extends StatefulWidget {
  const LoginScreen({
    super.key,
    required this.themeKind,
    required this.liteMode,
    required this.lang,
    required this.onCycleTheme,
    required this.onToggleLite,
    required this.onToggleLang,
  });

  final ZzThemeKind themeKind;
  final bool liteMode;
  final String lang;
  final VoidCallback onCycleTheme;
  final VoidCallback onToggleLite;
  final VoidCallback onToggleLang;

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _user = TextEditingController();
  final _pass = TextEditingController();
  final _invite = TextEditingController();
  final _url = TextEditingController(text: 'https://192.168.1.100:47821');
  bool _noRegistration = true;
  bool _registerMode = false;
  bool _busy = false;
  String? _status;

  bool get _ru => widget.lang == 'ru';

  String _themeLabel() {
    return switch (widget.themeKind) {
      ZzThemeKind.dark => _ru ? 'Тёмная' : 'Dark',
      ZzThemeKind.amoled => 'AMOLED',
      ZzThemeKind.light => _ru ? 'Светлая' : 'Light',
    };
  }

  Future<void> _refreshPolicy() async {
    try {
      final api = ZipZapperApi(_url.text.trim());
      final pol = await api.getAuthPolicy();
      if (!mounted) return;
      setState(() => _noRegistration = pol['no_registration'] == true);
    } catch (_) {}
  }

  Future<void> _discover() async {
    setState(() {
      _busy = true;
      _status = _ru ? 'Поиск хаба в локальной сети...' : 'Searching LAN...';
    });
    final hub = await HubDiscovery().discoverHub();
    if (!mounted) return;
    if (hub != null) {
      _url.text = hub;
      await _refreshPolicy();
    }
    setState(() {
      _busy = false;
      _status = hub ?? (_ru ? 'Хаб не найден автоматически' : 'Hub not found automatically');
    });
  }

  Future<void> _login() async {
    if (_busy) return;
    final uname = _user.text.trim();
    if (uname.isEmpty) return;
    setState(() {
      _busy = true;
      _status = null;
    });
    final api = ZipZapperApi(_url.text.trim());
    try {
      final fp = await api.getFingerprint();
      final pinned = await FileE2E.getPinnedFingerprint(api.host);
      if (pinned == null) {
        await FileE2E.pinFingerprint(api.host, fp);
      } else if (pinned != fp) {
        setState(() {
          _busy = false;
          _status = _ru ? 'Отпечаток сертификата сервера изменился!' : 'Certificate fingerprint mismatch!';
        });
        return;
      }
      api.trustedFingerprint = fp;
      final pol = await api.getAuthPolicy();
      final loginOnly = pol['no_registration'] == true;
      if (loginOnly != _noRegistration) {
        setState(() => _noRegistration = loginOnly);
        if (!loginOnly && _pass.text.isEmpty) {
          setState(() {
            _busy = false;
            _status = _ru ? 'Этот хаб требует пароль' : 'This hub requires a password';
          });
          return;
        }
      }
      final ok = (!loginOnly && _registerMode)
          ? (await api.register(uname, _pass.text, _invite.text.trim())).$1
          : await api.login(uname, loginOnly ? '' : _pass.text);
      if (!ok) {
        setState(() {
          _busy = false;
          _status = (!loginOnly && _registerMode)
              ? (_ru ? 'Ошибка регистрации (проверьте пароль и инвайт-код)' : 'Sign-up failed (check password and invite code)')
              : (_ru ? 'Ошибка входа' : 'Sign-in failed');
        });
        return;
      }
      final cfg = await api.getConfig();
      if (!mounted) return;
      setState(() => _busy = false);
      Navigator.push(
        context,
        MaterialPageRoute(
          builder: (_) => DriveScreen(
            api: api,
            lang: widget.lang,
            e2eeRequired: cfg['e2ee_required'] == true,
          ),
        ),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _status = e.toString();
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('ZipZapper'),
        actions: [
          TextButton(onPressed: widget.onToggleLang, child: Text(widget.lang.toUpperCase())),
          TextButton(onPressed: widget.onCycleTheme, child: Text(_themeLabel())),
          IconButton(
            onPressed: widget.onToggleLite,
            icon: Icon(Icons.bolt, color: widget.liteMode ? Colors.blueAccent : null),
            tooltip: _ru ? 'Слабые устр.' : 'Lite Mode',
          ),
        ],
      ),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _url,
                onSubmitted: (_) => _refreshPolicy(),
                decoration: InputDecoration(labelText: _ru ? 'Адрес хаба' : 'Hub URL'),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _user,
                decoration: InputDecoration(labelText: _ru ? 'Логин' : 'Username'),
              ),
              if (!_noRegistration) ...[
                const SizedBox(height: 12),
                TextField(
                  controller: _pass,
                  obscureText: true,
                  decoration: InputDecoration(labelText: _ru ? 'Пароль' : 'Password'),
                ),
                if (_registerMode) ...[
                  const SizedBox(height: 12),
                  TextField(
                    controller: _invite,
                    decoration: InputDecoration(labelText: _ru ? 'Код приглашения (INV-...)' : 'Invite Code (INV-...)'),
                  ),
                ],
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton(
                    onPressed: _busy ? null : () => setState(() => _registerMode = !_registerMode),
                    child: Text(
                      _registerMode
                          ? (_ru ? 'Уже есть аккаунт? Войти' : 'Already have an account? Sign In')
                          : (_ru ? 'Нет аккаунта? Создать по инвайту' : 'No account? Create with Invite'),
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 20),
              Wrap(
                spacing: 12,
                runSpacing: 10,
                children: [
                  FilledButton(
                    onPressed: _busy ? null : _login,
                    child: Text(
                      (!_noRegistration && _registerMode)
                          ? (_ru ? 'Создать аккаунт' : 'Sign Up')
                          : (_ru ? 'Войти в хаб' : 'Enter Hub'),
                    ),
                  ),
                  OutlinedButton(
                    onPressed: _busy ? null : _discover,
                    child: Text(_ru ? 'Найти хаб' : 'Find Hub'),
                  ),
                ],
              ),
              if (_status != null)
                Padding(
                  padding: const EdgeInsets.only(top: 16),
                  child: Text(_status!),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class DriveScreen extends StatefulWidget {
  const DriveScreen({
    super.key,
    required this.api,
    required this.lang,
    required this.e2eeRequired,
  });

  final ZipZapperApi api;
  final String lang;
  final bool e2eeRequired;

  @override
  State<DriveScreen> createState() => _DriveScreenState();
}

class _DriveScreenState extends State<DriveScreen> {
  List<dynamic> _files = [];
  bool _vaultReady = false;

  bool get _ru => widget.lang == 'ru';

  @override
  void initState() {
    super.initState();
    _initHub();
  }

  Future<void> _initHub() async {
    final keyB64 = await widget.api.getVaultKeyB64();
    if (keyB64 != null && keyB64.isNotEmpty) {
      await FileE2E.importVaultKeyB64(keyB64);
      if (mounted) setState(() => _vaultReady = true);
    }
    await _refresh();
  }

  Future<void> _refresh() async {
    final data = await widget.api.syncAll();
    if (!mounted) return;
    setState(() => _files = data['files'] as List<dynamic>? ?? []);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(_ru ? 'Облако хаба' : 'Hub Cloud'),
        actions: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Icon(
              widget.e2eeRequired ? Icons.enhanced_encryption : Icons.cloud_done,
              color: (_vaultReady || !widget.e2eeRequired) ? Colors.green : null,
            ),
          ),
          IconButton(onPressed: _refresh, icon: const Icon(Icons.refresh)),
        ],
      ),
      body: _files.isEmpty
          ? Center(child: Text(_ru ? 'Файлов пока нет' : 'No files yet'))
          : ListView.builder(
              itemCount: _files.length,
              itemBuilder: (_, i) {
                final f = _files[i] as Map<String, dynamic>;
                return ListTile(
                  leading: Icon(f['e2ee'] == true ? Icons.lock : Icons.insert_drive_file),
                  title: Text(f['name']?.toString() ?? ''),
                  subtitle: Text(f['size']?.toString() ?? ''),
                );
              },
            ),
    );
  }
}
