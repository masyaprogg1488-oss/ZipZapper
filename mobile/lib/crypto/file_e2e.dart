import 'dart:convert';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class FileE2E {
  static const _storage = FlutterSecureStorage();
  static const _saltKey = 'zipzapper_master_salt';
  static const _saltKeyLegacy = 'localdrive_master_salt';
  static const _fpKey = 'zipzapper_cert_fp';
  static const _fpKeyLegacy = 'localdrive_cert_fp';

  static Future<SecretKey> deriveMasterKey(String password, List<int> salt) async {
    final algo = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: 600000,
      bits: 256,
    );
    return algo.deriveKeyFromPassword(
      password: password,
      nonce: salt,
      desiredKeyLength: 32,
    );
  }

  static Future<List<int>> getOrCreateSalt() async {
    var existing = await _storage.read(key: _saltKey);
    if (existing == null) existing = await _storage.read(key: _saltKeyLegacy);
    if (existing != null) return base64Decode(existing);
    final salt = List<int>.generate(16, (_) => 0);
    for (var i = 0; i < 16; i++) {
      salt[i] = DateTime.now().microsecondsSinceEpoch.hashCode & 0xff;
    }
    await _storage.write(key: _saltKey, value: base64Encode(salt));
    return salt;
  }

  static Future<SecretKey> unlockMasterKey(String password) async {
    final salt = await getOrCreateSalt();
    return deriveMasterKey(password, salt);
  }

  static Future<String?> getPinnedFingerprint() async {
    var fp = await _storage.read(key: _fpKey);
    fp ??= await _storage.read(key: _fpKeyLegacy);
    return fp;
  }

  static Future<void> pinFingerprint(String fp) =>
      _storage.write(key: _fpKey, value: fp);

  static Future<SecretKey> generateFileKey() async {
    final algo = AesGcm.with256bits();
    return algo.newSecretKey();
  }

  static Future<Uint8List> encryptChunk(
    SecretKey fileKey,
    int chunkIndex,
    Uint8List plaintext,
  ) async {
    final algo = AesGcm.with256bits();
    final iv = algo.newNonce();
    final aad = utf8.encode(chunkIndex.toString());
    final box = await algo.encrypt(
      plaintext,
      secretKey: fileKey,
      nonce: iv,
      aad: aad,
    );
    final out = Uint8List(iv.length + box.cipherText.length + box.mac.bytes.length);
    out.setRange(0, iv.length, iv);
    out.setRange(iv.length, iv.length + box.cipherText.length, box.cipherText);
    out.setRange(
      iv.length + box.cipherText.length,
      out.length,
      box.mac.bytes,
    );
    return out;
  }

  static Future<Map<String, dynamic>> buildE2eeMeta(
    SecretKey masterKey,
    String fileName,
    SecretKey fileKey,
    int chunkSize,
  ) async {
    final algo = AesGcm.with256bits();
    final nameIv = algo.newNonce();
    final nameBox = await algo.encrypt(
      utf8.encode(fileName),
      secretKey: masterKey,
      nonce: nameIv,
    );
    final encName = '${base64Encode(nameIv)}:${base64Encode(nameBox.concatenation())}';

    final wrapIv = algo.newNonce();
    final rawFileKey = await fileKey.extractBytes();
    final wrapBox = await algo.encrypt(
      rawFileKey,
      secretKey: masterKey,
      nonce: wrapIv,
    );
    return {
      'v': 1,
      'chunk_size': chunkSize,
      'enc_name': encName,
      'wrapped_key': {
        'iv': base64Encode(wrapIv),
        'wrapped': base64Encode(wrapBox.concatenation()),
      },
    };
  }
}
