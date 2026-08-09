// lib/core/flow/auth_flow.dart — сценарий подтверждения входа.
//
// Порядок шагов одинаков в проде и на стенде, различаются только реализации
// KeyStore и BiometricGate.
//
//   1. sessionInfo   -> ПК получает SESSION_SCANNED, приложение получает челлендж
//   2. биометрия     -> показываем имя ПК, требуем подтверждение
//   3. sign          -> подпись SHA-256(challenge) ключом устройства
//   4. assert        -> брокер проверяет подпись, выпускает сертификат,
//                       отдаёт ПК AUTH_APPROVED
library;

import 'dart:typed_data';

import 'package:flutter/widgets.dart';

import '../../config/app_config.dart';
import '../api/broker_client.dart';
import '../biometrics/biometric_gate.dart';
import '../crypto/key_store.dart';
import '../storage/profile_store.dart';

enum FlowStage { idle, fetching, awaitingBiometry, signing, submitting, approved, denied, failed }

class FlowState {
  const FlowState({
    required this.stage,
    this.pcName,
    this.message,
    this.attemptsLeft = AppConfig.maxBiometryAttempts,
  });

  final FlowStage stage;
  final String? pcName;
  final String? message;
  final int attemptsLeft;

  FlowState copyWith({
    FlowStage? stage,
    String? pcName,
    String? message,
    int? attemptsLeft,
  }) =>
      FlowState(
        stage: stage ?? this.stage,
        pcName: pcName ?? this.pcName,
        message: message,
        attemptsLeft: attemptsLeft ?? this.attemptsLeft,
      );
}

class AuthFlowController extends ChangeNotifier {
  AuthFlowController({
    required this.profile,
    KeyStore? keyStore,
    BiometricGate? biometrics,
  })  : _keyStore = keyStore ?? KeyStore.create(),
        _biometrics = biometrics ?? BiometricGate.create();

  final Profile profile;
  final KeyStore _keyStore;
  final BiometricGate _biometrics;

  FlowState _state = const FlowState(stage: FlowStage.idle);
  FlowState get state => _state;

  String? _sessionId;
  Uint8List? _challenge;

  void _set(FlowState s) {
    _state = s;
    notifyListeners();
  }

  /// Полный сценарий. sessionId берётся из QR (прод) или вводится вручную (стенд).
  Future<void> run(BuildContext context, String sessionId) async {
    _sessionId = sessionId.trim();
    if (_sessionId!.isEmpty) {
      _set(const FlowState(stage: FlowStage.failed, message: 'Пустой идентификатор сессии'));
      return;
    }

    final client = await BrokerClient.instance();

    // Шаг 1 — сообщаем брокеру о скане, получаем челлендж.
    _set(const FlowState(stage: FlowStage.fetching));
    late SessionInfo info;
    try {
      info = await client.sessionInfo(_sessionId!);
    } on BrokerException catch (e) {
      _set(FlowState(stage: FlowStage.failed, message: e.message));
      return;
    }

    _challenge = info.challenge;
    _set(FlowState(stage: FlowStage.awaitingBiometry, pcName: info.pcName));

    // Шаг 2 — биометрия, до трёх попыток.
    int attempts = AppConfig.maxBiometryAttempts;
    bool confirmed = false;

    while (attempts > 0 && !confirmed) {
      if (!context.mounted) return;

      final result = await _biometrics.authenticate(
        context: context,
        reason: 'Подтвердите вход на компьютере ${info.pcName}',
      );

      switch (result) {
        case BiometricResult.success:
          confirmed = true;
        case BiometricResult.canceled:
          await _denyQuietly(client, 'user canceled');
          _set(const FlowState(stage: FlowStage.denied, message: 'Вход отменён'));
          return;
        case BiometricResult.unavailable:
          await _denyQuietly(client, 'biometry unavailable');
          _set(const FlowState(
            stage: FlowStage.failed,
            message: 'Биометрия недоступна на этом устройстве',
          ));
          return;
        case BiometricResult.failed:
          attempts--;
          _set(FlowState(
            stage: FlowStage.awaitingBiometry,
            pcName: info.pcName,
            attemptsLeft: attempts,
            message: attempts > 0 ? 'Не распознано. Осталось попыток: $attempts' : null,
          ));
      }
    }

    if (!confirmed) {
      await _denyQuietly(client, 'biometry failed');
      _set(const FlowState(
        stage: FlowStage.denied,
        message: 'Превышено число попыток. Сессия аннулирована.',
      ));
      return;
    }

    // Шаг 3 — подпись челленджа.
    _set(FlowState(stage: FlowStage.signing, pcName: info.pcName));
    late Uint8List signature;
    try {
      signature = await _keyStore.sign(profile.keyAlias, _challenge!);
    } on KeyStoreException catch (e) {
      await _denyQuietly(client, 'signing failed');
      _set(FlowState(stage: FlowStage.failed, message: e.message));
      return;
    }

    // Шаг 4 — отправка подписи.
    _set(FlowState(stage: FlowStage.submitting, pcName: info.pcName));
    try {
      await client.assertSignature(
        sessionId: _sessionId!,
        deviceId: profile.deviceId,
        signature: signature,
      );
    } on BrokerException catch (e) {
      _set(FlowState(stage: FlowStage.failed, message: e.message));
      return;
    } finally {
      _wipeChallenge();
    }

    _set(FlowState(
      stage: FlowStage.approved,
      pcName: info.pcName,
      message: 'Вход подтверждён',
    ));
  }

  Future<void> cancel() async {
    if (_sessionId == null) return;
    final client = await BrokerClient.instance();
    await _denyQuietly(client, 'user canceled');
    _wipeChallenge();
    _set(const FlowState(stage: FlowStage.denied, message: 'Вход отменён'));
  }

  Future<void> _denyQuietly(BrokerClient client, String reason) async {
    if (_sessionId == null) return;
    try {
      await client.deny(sessionId: _sessionId!, reason: reason);
    } catch (_) {
      // Сессия всё равно истечёт по таймауту на брокере.
    }
  }

  void _wipeChallenge() {
    final c = _challenge;
    if (c != null) {
      for (var i = 0; i < c.length; i++) {
        c[i] = 0;
      }
    }
    _challenge = null;
  }

  @override
  void dispose() {
    _wipeChallenge();
    super.dispose();
  }
}
