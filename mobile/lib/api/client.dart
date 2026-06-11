import 'dart:convert';
import 'package:http/http.dart' as http;

class ZipZapperApi {
  ZipZapperApi(this.baseUrl, {this.sessionCookie});

  final String baseUrl;
  String? sessionCookie;

  Map<String, String> get _headers => {
        if (sessionCookie != null) 'Cookie': sessionCookie!,
        'Content-Type': 'application/json',
      };

  Future<Map<String, dynamic>> getConfig() async {
    final r = await http.get(Uri.parse('$baseUrl/api/config'));
    return jsonDecode(r.body) as Map<String, dynamic>;
  }

  Future<String> getFingerprint() async {
    final r = await http.get(Uri.parse('$baseUrl/api/server/fingerprint'));
    final j = jsonDecode(r.body) as Map<String, dynamic>;
    return j['fingerprint'] as String;
  }

  Future<bool> login(String user, String pass) async {
    final r = await http.post(
      Uri.parse('$baseUrl/login'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'username': user, 'password': pass}),
    );
    if (r.statusCode != 200) return false;
    final cookies = r.headers['set-cookie'];
    if (cookies != null) {
      sessionCookie = cookies.split(';').first;
    }
    return true;
  }

  Future<Map<String, dynamic>> syncAll() async {
    final r = await http.get(
      Uri.parse('$baseUrl/sync_all'),
      headers: _headers,
    );
    return jsonDecode(r.body) as Map<String, dynamic>;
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
    final req = http.MultipartRequest('POST', Uri.parse('$baseUrl/upload'));
    if (sessionCookie != null) req.headers['Cookie'] = sessionCookie!;
    req.fields['fileName'] = fileName;
    req.fields['chunkIndex'] = chunkIndex.toString();
    req.fields['totalChunks'] = totalChunks.toString();
    req.fields['uploadId'] = uploadId;
    if (encrypted) req.fields['encrypted'] = '1';
    if (fileSize != null) req.fields['fileSize'] = fileSize.toString();
    if (e2eeMeta != null) req.fields['e2ee_meta'] = e2eeMeta;
    req.files.add(http.MultipartFile.fromBytes('file', bytes));
    final streamed = await req.send();
    if (streamed.statusCode < 200 || streamed.statusCode >= 300) {
      throw Exception('upload failed: ${streamed.statusCode}');
    }
  }
}
