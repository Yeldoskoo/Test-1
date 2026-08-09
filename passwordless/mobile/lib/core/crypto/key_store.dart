// lib/core/crypto/key_store.dart — абстракция ключевого хранилища.
//
// Две реализации:
//   SecureEnclaveKeyStore — прод: Secure Enclave (iOS) / Android Keystore.
//     Приватный ключ неизвлекаем, подпись возможна только после биометрии.
//   SoftwareKeyStore      — стенд: ключ генерируется и хранится в приложении.
//
// Выбор делается в KeyStore.create() по AppConfig.labMode.
library;

import 'dart:typed_data';

import '../../config/app_config.dart';
import 'key_store_native.dart';
import 'key_store_software.dart';

/// Публичный ключ в формате X.509 SubjectPublicKeyInfo (DER).
class DeviceKey {
  const DeviceKey({required this.alias, required this.spki});

  final String alias;
  final Uint8List spki;
}

abstract class KeyStore {
  /// Создаёт ключевую пару под указанным alias. Если пара уже есть — вернёт её.
  Future<DeviceKey> createOrGetKey(String alias);

  /// Существует ли ключ.
  Future<bool> hasKey(String alias);

  /// Подписывает SHA-256(payload) приватным ключом.
  /// В прод-реализации вызов сам поднимает биометрический запрос.
  Future<Uint8List> sign(String alias, Uint8List payload);

  /// Удаляет ключ (при отвязке учётной записи).
  Future<void> deleteKey(String alias);

  /// Читаемое имя алгоритма — для журнала и диагностики.
  String get algorithm;

  static KeyStore create() =>
      AppConfig.labMode ? SoftwareKeyStore() : SecureEnclaveKeyStore();
}

class KeyStoreException implements Exception {
  KeyStoreException(this.message, [this.cause]);
  final String message;
  final Object? cause;

  @override
  String toString() =>
      cause == null ? 'KeyStoreException: $message' : 'KeyStoreException: $message ($cause)';
}
