// lib/core/crypto/key_store_native.dart — ПРОД.
//
// Работает через MethodChannel с нативными плагинами:
//   iOS     — Secure Enclave, kSecAccessControlBiometryCurrentSet
//   Android — Android Keystore, setUserAuthenticationRequired(true) +
//             BiometricPrompt.CryptoObject
//
// Ключ: EC P-256, подпись ECDSA-SHA256 в ASN.1 DER. EC выбран вместо RSA,
// потому что Secure Enclave не умеет RSA. Брокер принимает оба варианта.
library;

import 'dart:typed_data';

import 'package:flutter/services.dart';

import 'key_store.dart';

class SecureEnclaveKeyStore implements KeyStore {
  static const MethodChannel _channel =
      MethodChannel('kz.eubank.ecp/keystore');

  @override
  String get algorithm => 'ECDSA-P256';

  @override
  Future<DeviceKey> createOrGetKey(String alias) async {
    try {
      final Uint8List? spki = await _channel.invokeMethod<Uint8List>(
        'createOrGetKey',
        <String, dynamic>{'alias': alias},
      );
      if (spki == null || spki.isEmpty) {
        throw KeyStoreException('нативный слой не вернул публичный ключ');
      }
      return DeviceKey(alias: alias, spki: spki);
    } on PlatformException catch (e) {
      throw KeyStoreException('не удалось создать ключ в аппаратном хранилище', e.message);
    }
  }

  @override
  Future<bool> hasKey(String alias) async {
    try {
      return await _channel.invokeMethod<bool>(
            'hasKey',
            <String, dynamic>{'alias': alias},
          ) ??
          false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<Uint8List> sign(String alias, Uint8List payload) async {
    try {
      final Uint8List? sig = await _channel.invokeMethod<Uint8List>(
        'sign',
        <String, dynamic>{'alias': alias, 'payload': payload},
      );
      if (sig == null || sig.isEmpty) {
        throw KeyStoreException('пустая подпись от аппаратного хранилища');
      }
      return sig;
    } on PlatformException catch (e) {
      // Коды ошибок описаны в нативных плагинах.
      switch (e.code) {
        case 'BIOMETRY_FAILED':
          throw KeyStoreException('биометрия не распознана');
        case 'BIOMETRY_LOCKOUT':
          throw KeyStoreException('биометрия временно заблокирована системой');
        case 'USER_CANCELED':
          throw KeyStoreException('подтверждение отменено');
        case 'KEY_INVALIDATED':
          throw KeyStoreException(
              'набор биометрии на устройстве изменился — требуется повторная привязка');
        default:
          throw KeyStoreException('ошибка подписи', e.message);
      }
    }
  }

  @override
  Future<void> deleteKey(String alias) async {
    try {
      await _channel.invokeMethod<void>('deleteKey', <String, dynamic>{'alias': alias});
    } on PlatformException catch (e) {
      throw KeyStoreException('не удалось удалить ключ', e.message);
    }
  }
}
