// lib/core/crypto/key_store_software.dart — СТЕНД.
//
// RSA-2048, ключ генерируется в Dart и хранится в SharedPreferences
// БЕЗ ЗАЩИТЫ. Подпись — RSASSA-PKCS1-v1_5 с SHA-256, ровно та же схема,
// которую проверяет брокер (session.VerifyAndConsume).
//
// НЕ ИСПОЛЬЗОВАТЬ В ПРОДЕ. Выбирается только при LAB_MODE=true.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:pointycastle/export.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'key_store.dart';

class SoftwareKeyStore implements KeyStore {
  static const String _prefix = 'lab_key_';

  @override
  String get algorithm => 'RSA-2048 (software, LAB)';

  Future<SharedPreferences> get _prefs => SharedPreferences.getInstance();

  @override
  Future<bool> hasKey(String alias) async {
    final p = await _prefs;
    return p.containsKey('$_prefix$alias');
  }

  @override
  Future<DeviceKey> createOrGetKey(String alias) async {
    final p = await _prefs;
    final stored = p.getString('$_prefix$alias');
    if (stored != null) {
      final pair = _decodePair(stored);
      return DeviceKey(alias: alias, spki: _encodeSpki(pair.publicKey as RSAPublicKey));
    }

    final pair = _generate();
    await p.setString('$_prefix$alias', _encodePair(pair));
    return DeviceKey(alias: alias, spki: _encodeSpki(pair.publicKey as RSAPublicKey));
  }

  @override
  Future<Uint8List> sign(String alias, Uint8List payload) async {
    final p = await _prefs;
    final stored = p.getString('$_prefix$alias');
    if (stored == null) {
      throw KeyStoreException('ключ $alias не найден');
    }
    final pair = _decodePair(stored);

    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(pair.privateKey as RSAPrivateKey));

    return signer.generateSignature(payload).bytes;
  }

  @override
  Future<void> deleteKey(String alias) async {
    final p = await _prefs;
    await p.remove('$_prefix$alias');
  }

  // -------------------------------------------------------------------------

  AsymmetricKeyPair<PublicKey, PrivateKey> _generate() {
    final secure = SecureRandom('Fortuna');
    final seed = Uint8List.fromList(
      List<int>.generate(32, (_) => Random.secure().nextInt(256)),
    );
    secure.seed(KeyParameter(seed));

    final gen = RSAKeyGenerator()
      ..init(ParametersWithRandom(
        RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64),
        secure,
      ));
    return gen.generateKeyPair();
  }

  String _encodePair(AsymmetricKeyPair<PublicKey, PrivateKey> pair) {
    final pub = pair.publicKey as RSAPublicKey;
    final priv = pair.privateKey as RSAPrivateKey;
    return jsonEncode(<String, String>{
      'n': pub.modulus!.toString(),
      'e': pub.exponent!.toString(),
      'd': priv.privateExponent!.toString(),
      'p': priv.p!.toString(),
      'q': priv.q!.toString(),
    });
  }

  AsymmetricKeyPair<PublicKey, PrivateKey> _decodePair(String raw) {
    final m = jsonDecode(raw) as Map<String, dynamic>;
    final n = BigInt.parse(m['n'] as String);
    final e = BigInt.parse(m['e'] as String);
    final d = BigInt.parse(m['d'] as String);
    final p = BigInt.parse(m['p'] as String);
    final q = BigInt.parse(m['q'] as String);
    return AsymmetricKeyPair<PublicKey, PrivateKey>(
      RSAPublicKey(n, e),
      RSAPrivateKey(n, d, p, q),
    );
  }

  /// SubjectPublicKeyInfo ::= SEQUENCE {
  ///   algorithm AlgorithmIdentifier,   -- rsaEncryption, NULL
  ///   subjectPublicKey BIT STRING      -- RSAPublicKey
  /// }
  Uint8List _encodeSpki(RSAPublicKey key) {
    final rsaKey = ASN1Sequence()
      ..add(ASN1Integer(key.modulus!))
      ..add(ASN1Integer(key.exponent!));

    final algorithm = ASN1Sequence()
      ..add(ASN1ObjectIdentifier.fromComponentString('1.2.840.113549.1.1.1'))
      ..add(ASN1Null());

    final spki = ASN1Sequence()
      ..add(algorithm)
      ..add(ASN1BitString(rsaKey.encodedBytes));

    return spki.encodedBytes;
  }
}
