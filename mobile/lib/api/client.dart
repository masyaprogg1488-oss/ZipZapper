import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

class ZipZapperApi {
  ZipZapperApi(String rawUrl)
      : baseUrl = rawUrl.trim().replaceAll(RegExp(r'/+$'), '');

  final String baseUrl;
  String? sessionCookie;
  String? csrfToken;
  String? trustedFingerprint;

  String get host => Uri.parse(baseUrl).host;

  http.Client _createClient({bool allowUnpinnedProbe = false}) {
    final io = HttpClient()
      ..connectionTimeout = const Duration(seconds: 15)
      ..badCertificateCallback = (X509Certificate cert, String certHost, int port) {
        if (certHost.toLowerCase() != host.toLowerCase()) return false;
        if (allowUnpinnedProbe) return true;
        final expected = trustedFingerprint;
        if (expected == null || expected.isEmpty) return false;
        return sha256HexSync(cert.der) == expected.toLowerCase();
      };
    return IOClient(io);
  }

  static const List<int> _sha256K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  static int _rotr(int x, int n) => ((x & 0xffffffff) >>> n) | ((x << (32 - n)) & 0xffffffff);

  static String sha256HexSync(List<int> data) {
    final bitLen = data.length * 8;
    final padLen = ((56 - (data.length + 1) % 64) + 64) % 64;
    final msg = Uint8List(data.length + 1 + padLen + 8);
    msg.setRange(0, data.length, data);
    msg[data.length] = 0x80;
    final bd = ByteData.sublistView(msg);
    bd.setUint64(msg.length - 8, bitLen, Endian.big);

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    final w = Uint32List(64);

    for (var offset = 0; offset < msg.length; offset += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = bd.getUint32(offset + i * 4, Endian.big);
      }
      for (var i = 16; i < 64; i++) {
        final s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        final s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var i = 0; i < 64; i++) {
        final s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25);
        final ch = (e & f) ^ ((~e & 0xffffffff) & g);
        final temp1 = (h + s1 + ch + _sha256K[i] + w[i]) & 0xffffffff;
        final s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22);
        final maj = (a & b) ^ (a & c) ^ (b & c);
        final temp2 = (s0 + maj) & 0xffffffff;
        h = g; g = f; f = e; e = (d + temp1) & 0xffffffff;
        d = c; c = b; b = a; a = (temp1 + temp2) & 0xffffffff;
      }
      h0 = (h0 + a) & 0xffffffff; h1 = (h1 + b) & 0xffffffff;
      h2 = (h2 + c) & 0xffffffff; h3 = (h3 + d) & 0xffffffff;
      h4 = (h4 + e) & 0xffffffff; h5 = (h5 + f) & 0xffffffff;
      h6 = (h6 + g) & 0xffffffff; h7 = (h7 + h) & 0xffffffff;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7]
        .map((v) => v.toRadixString(16).padLeft(8, '0'))
        .join();
  }

  void _captureCookiesAndCsrf(http.BaseResponse r, [String? bodyText]) {
    final rawSetCookie = r.headers['set-cookie'];
    if (rawSetCookie != null && rawSetCookie.isNotEmpty) {
      final parts = rawSetCookie.split(RegExp(r',(?=[^;]+=[^;]+)'));
      final kv = <String>[];
      for (final p in parts) {
        final first = p.split(';').first.trim();
        if (first.contains('=')) kv.add(first);
      }
      if (kv.isNotEmpty) {
        sessionCookie = kv.join('; ');
      }
    }
    if (bodyText != null) {
      final m = RegExp(r'CSRF_TOKEN\s*=\s*"([^"]+)"').firstMatch(bodyText);
      if (m != null && m.group(1)!.isNotEmpty) {
        csrfToken = m.group(1);
      }
    }
  }

  Map<String, String> _headers({bool jsonBody = false, bool mutating = false}) => {
        if (sessionCookie != null) 'Cookie': sessionCookie!,
        if (jsonBody) 'Content-Type': 'application/json',
        if (mutating && csrfToken != null) 'X-CSRF-Token': csrfToken!,
      };

  Future<void> bootstrapCsrf() async {
    final c = _createClient();
    try {
      final r = await c.get(Uri.parse('$baseUrl/'), headers: _headers());
      _captureCookiesAndCsrf(r, r.body);
    } finally {
      c.close();
    }
  }

  Future<Map<String, dynamic>> getAuthPolicy() async {
    final c = _createClient(allowUnpinnedProbe: trustedFingerprint == null);
    try {
      final r = await c.get(Uri.parse('$baseUrl/api/auth/policy'), headers: _headers());
      _captureCookiesAndCsrf(r);
      return jsonDecode(r.body) as Map<String, dynamic>;
    } finally {
      c.close();
    }
  }

  Future<Map<String, dynamic>> getConfig() async {
    final c = _createClient();
    try {
      final r = await c.get(Uri.parse('$baseUrl/api/config'), headers: _headers());
      _captureCookiesAndCsrf(r);
      return jsonDecode(r.body) as Map<String, dynamic>;
    } finally {
      c.close();
    }
  }

  Future<String> getFingerprint() async {
    final c = _createClient(allowUnpinnedProbe: true);
    try {
      final r = await c.get(Uri.parse('$baseUrl/api/server/fingerprint'));
      final j = jsonDecode(r.body) as Map<String, dynamic>;
      return j['fingerprint'] as String;
    } finally {
      c.close();
    }
  }

  Future<String?> getVaultKeyB64() async {
    final c = _createClient();
    try {
      final r = await c.get(Uri.parse('$baseUrl/api/crypto/vault_key'), headers: _headers());
      if (r.statusCode != 200) return null;
      final j = jsonDecode(r.body) as Map<String, dynamic>;
      return j['key_b64'] as String?;
    } finally {
      c.close();
    }
  }

  Future<bool> login(String user, [String pass = '']) async {
    if (csrfToken == null) {
      await bootstrapCsrf();
    }
    final c = _createClient();
    try {
      final r = await c.post(
        Uri.parse('$baseUrl/login'),
        headers: _headers(jsonBody: true, mutating: true),
        body: jsonEncode({'username': user, 'password': pass}),
      );
      _captureCookiesAndCsrf(r);
      if (r.statusCode != 200) return false;
      await bootstrapCsrf();
      return true;
    } finally {
      c.close();
    }
  }

  Future<(bool, String?)> register(String user, String pass, String invite) async {
    if (csrfToken == null) {
      await bootstrapCsrf();
    }
    final c = _createClient();
    try {
      final r = await c.post(
        Uri.parse('$baseUrl/register'),
        headers: _headers(jsonBody: true, mutating: true),
        body: jsonEncode({'username': user, 'password': pass, 'invite': invite}),
      );
      _captureCookiesAndCsrf(r);
      if (r.statusCode == 200) {
        await bootstrapCsrf();
        return (true, null);
      }
      try {
        final j = jsonDecode(r.body) as Map<String, dynamic>;
        return (false, j['msg']?.toString());
      } catch (_) {
        return (false, null);
      }
    } finally {
      c.close();
    }
  }

  Future<Map<String, dynamic>> syncAll() async {
    final c = _createClient();
    try {
      final r = await c.get(
        Uri.parse('$baseUrl/sync_all?bootstrap=1'),
        headers: _headers(),
      );
      _captureCookiesAndCsrf(r);
      return jsonDecode(r.body) as Map<String, dynamic>;
    } finally {
      c.close();
    }
  }

  Future<void> uploadChunk({
    required List<int> bytes,
    required String fileName,
    required int chunkIndex,
    required int totalChunks,
    required String uploadId,
    bool encrypted = false,
    int? fileSize,
    String? e2eeMeta,
  }) async {
    final c = _createClient();
    try {
      final req = http.MultipartRequest('POST', Uri.parse('$baseUrl/upload'));
      req.headers.addAll(_headers(mutating: true));
      req.fields['fileName'] = fileName;
      req.fields['chunkIndex'] = chunkIndex.toString();
      req.fields['totalChunks'] = totalChunks.toString();
      req.fields['uploadId'] = uploadId;
      if (encrypted) req.fields['encrypted'] = '1';
      if (fileSize != null) req.fields['fileSize'] = fileSize.toString();
      if (e2eeMeta != null) req.fields['e2ee_meta'] = e2eeMeta;
      req.files.add(http.MultipartFile.fromBytes('file', bytes, filename: fileName));
      final streamed = await c.send(req);
      if (streamed.statusCode < 200 || streamed.statusCode >= 300) {
        throw Exception('upload failed: ${streamed.statusCode}');
      }
    } finally {
      c.close();
    }
  }
}
