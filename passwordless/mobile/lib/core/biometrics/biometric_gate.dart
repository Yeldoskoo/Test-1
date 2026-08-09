// lib/core/biometrics/biometric_gate.dart
//
// Прод: local_auth с biometricOnly (ввод PIN устройства запрещён).
// Стенд: диалог с кнопкой «Подтвердить».
//
// В проде это ВТОРОЙ рубеж: основная защита — привязка биометрии к самому
// ключу внутри Secure Enclave / Keystore (см. key_store_native.dart).
// Проверка здесь нужна, чтобы показать пользователю имя ПК до подписи.
library;

import 'package:flutter/material.dart';
import 'package:local_auth/local_auth.dart';

import '../../config/app_config.dart';

enum BiometricResult { success, failed, canceled, unavailable }

abstract class BiometricGate {
  Future<BiometricResult> authenticate({
    required BuildContext context,
    required String reason,
  });

  Future<bool> isAvailable();

  static BiometricGate create() =>
      AppConfig.labMode ? LabBiometricGate() : RealBiometricGate();
}

// ---------------------------------------------------------------------------
// ПРОД
// ---------------------------------------------------------------------------

class RealBiometricGate implements BiometricGate {
  final LocalAuthentication _auth = LocalAuthentication();

  @override
  Future<bool> isAvailable() async {
    try {
      if (!await _auth.isDeviceSupported()) return false;
      final available = await _auth.getAvailableBiometrics();
      return available.isNotEmpty;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<BiometricResult> authenticate({
    required BuildContext context,
    required String reason,
  }) async {
    try {
      final ok = await _auth.authenticate(
        localizedReason: reason,
        options: const AuthenticationOptions(
          biometricOnly: true, // PIN/пароль устройства запрещены
          stickyAuth: true,
          useErrorDialogs: true,
        ),
      );
      return ok ? BiometricResult.success : BiometricResult.failed;
    } catch (e) {
      final msg = e.toString();
      if (msg.contains('NotAvailable') || msg.contains('NotEnrolled')) {
        return BiometricResult.unavailable;
      }
      if (msg.contains('UserCanceled') || msg.contains('SystemCancel')) {
        return BiometricResult.canceled;
      }
      return BiometricResult.failed;
    }
  }
}

// ---------------------------------------------------------------------------
// СТЕНД
// ---------------------------------------------------------------------------

class LabBiometricGate implements BiometricGate {
  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<BiometricResult> authenticate({
    required BuildContext context,
    required String reason,
  }) async {
    final result = await showDialog<BiometricResult>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        icon: const Icon(Icons.fingerprint, size: 40),
        title: const Text('Подтверждение (режим стенда)'),
        content: Text(reason),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(BiometricResult.canceled),
            child: const Text('Отмена'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(BiometricResult.success),
            child: const Text('Подтвердить'),
          ),
        ],
      ),
    );
    return result ?? BiometricResult.canceled;
  }
}
