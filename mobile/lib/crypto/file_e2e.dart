import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class FileE2E {
  static const _storage = FlutterSecureStorage();
  static const _fpPrefix = 'zipzapper_cert_fp::';
  static const _fpKeyLegacy = 'zipzapper_cert_fp';

  static Uint8List secureRandomBytes(int length) {
    final rng = Random.secure();
    return Uint8List.fromList(List<int>.generate(length, (_) => rng.nextInt(256)));
  }

  static Future<SecretKey> importVaultKeyB64(String keyB64) async {
    return SecretKey(base64Decode(keyB64));
  }

  static Future<String?> getPinnedFingerprint(String host) async {
    var fp = await _storage.read(key: '$_fpPrefix$host');
    fp ??= await _storage.read(key: _fpKeyLegacy);
    return fp;
  }

  static Future<void> pinFingerprint(String host, String fp) =>
      _storage.write(key: '$_fpPrefix$host', value: fp);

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
    final iv = secureRandomBytes(12);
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
    int plainSize,
  ) async {
    final algo = AesGcm.with256bits();
    final nameIv = secureRandomBytes(12);
    final nameBox = await algo.encrypt(
      utf8.encode(fileName),
      secretKey: masterKey,
      nonce: nameIv,
    );
    final encName = '${base64Encode(nameIv)}:${base64Encode(nameBox.concatenation())}';

    final wrapIv = secureRandomBytes(12);
    final rawFileKey = await fileKey.extractBytes();
    final wrapBox = await algo.encrypt(
      rawFileKey,
      secretKey: masterKey,
      nonce: wrapIv,
    );
    final totalChunks = plainSize <= 0 ? 1 : ((plainSize + chunkSize - 1) ~/ chunkSize);
    return {
      'v': 1,
      'chunk_size': chunkSize,
      'slot_size': chunkSize + 28,
      'total_chunks': totalChunks,
      'plain_size': plainSize,
      'enc_name': encName,
      'wrapped_key': {
        'iv': base64Encode(wrapIv),
        'wrapped': base64Encode(wrapBox.concatenation()),
      },
    };
  }
}
