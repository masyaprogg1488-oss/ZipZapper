import 'package:flutter/material.dart';
import 'api/client.dart';
import 'crypto/file_e2e.dart';
import 'services/discovery.dart';

void main() => runApp(const ZipZapperApp());

class ZipZapperApp extends StatelessWidget {
  const ZipZapperApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ZipZapper',
      theme: ThemeData(colorSchemeSeed: Colors.blue, useMaterial3: true),
      home: const LoginScreen(),
    );
  }
}

class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key});

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _user = TextEditingController();
  final _pass = TextEditingController();
  final _url = TextEditingController(text: 'https://192.168.1.100:5000');
  String? _status;

  Future<void> _discover() async {
    setState(() => _status = 'Searching LAN...');
    final hub = await HubDiscovery().discoverHub();
    if (hub != null) _url.text = hub;
    setState(() => _status = hub ?? 'Hub not found via mDNS');
  }

  Future<void> _login() async {
    final api = ZipZapperApi(_url.text.trim());
    try {
      final fp = await api.getFingerprint();
      final pinned = await FileE2E.getPinnedFingerprint();
      if (pinned == null) {
        await FileE2E.pinFingerprint(fp);
      } else if (pinned != fp) {
        setState(() => _status = 'Certificate fingerprint mismatch!');
        return;
      }
      final ok = await api.login(_user.text.trim(), _pass.text);
      if (!ok) {
        setState(() => _status = 'Login failed');
        return;
      }
      if (!mounted) return;
      Navigator.push(
        context,
        MaterialPageRoute(builder: (_) => DriveScreen(api: api)),
      );
    } catch (e) {
      setState(() => _status = e.toString());
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('ZipZapper')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            TextField(controller: _url, decoration: const InputDecoration(labelText: 'Hub URL')),
            TextField(controller: _user, decoration: const InputDecoration(labelText: 'Username')),
            TextField(controller: _pass, obscureText: true, decoration: const InputDecoration(labelText: 'Password')),
            const SizedBox(height: 16),
            Row(
              children: [
                FilledButton(onPressed: _login, child: const Text('Sign in')),
                const SizedBox(width: 12),
                OutlinedButton(onPressed: _discover, child: const Text('Find hub')),
              ],
            ),
            if (_status != null) Padding(padding: const EdgeInsets.only(top: 16), child: Text(_status!)),
          ],
        ),
      ),
    );
  }
}

class DriveScreen extends StatefulWidget {
  const DriveScreen({super.key, required this.api});
  final ZipZapperApi api;

  @override
  State<DriveScreen> createState() => _DriveScreenState();
}

class _DriveScreenState extends State<DriveScreen> {
  List<dynamic> _files = [];
  String? _masterPassword;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    final data = await widget.api.syncAll();
    setState(() => _files = data['files'] as List<dynamic>? ?? []);
  }

  Future<void> _unlockVault() async {
    final ctrl = TextEditingController();
    final pw = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('E2E Vault'),
        content: TextField(controller: ctrl, obscureText: true, decoration: const InputDecoration(labelText: 'Master password')),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, ctrl.text), child: const Text('Unlock')),
        ],
      ),
    );
    if (pw != null && pw.isNotEmpty) {
      await FileE2E.unlockMasterKey(pw);
      setState(() => _masterPassword = pw);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Drive'),
        actions: [
          IconButton(onPressed: _unlockVault, icon: Icon(Icons.lock, color: _masterPassword != null ? Colors.green : null)),
          IconButton(onPressed: _refresh, icon: const Icon(Icons.refresh)),
        ],
      ),
      body: ListView.builder(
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
