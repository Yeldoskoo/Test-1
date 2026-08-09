// lib/core/api/broker_client.dart — REST-клиент брокера.
//
// Прод: TLS с пиннингом на корпоративный корневой CA (assets/ca/corp-root-ca.pem).
// Стенд: самоподписанный сертификат принимается без проверки — только при
// AppConfig.labMode, иначе поведение не меняется.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart' show rootBundle;
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

import '../../config/app_config.dart';

class BrokerException implements Exception {
  BrokerException(this.message, {this.statusCode});
  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

class EnrollResult {
  const EnrollResult({
    required this.deviceId,
    required this.samAccountName,
    required this.displayName,
    required this.domain,
  });

  final String deviceId;
  final String samAccountName;
  final String displayName;
  final String domain;
}

class SessionInfo {
  const SessionInfo({
    required this.sessionId,
    required this.pcName,
    required this.challenge,
    required this.expiresIn,
  });

  final String sessionId;
  final String pcName;
  final Uint8List challenge;
  final int expiresIn;
}

class BrokerClient {
  BrokerClient._(this._client);

  final http.Client _client;

  static BrokerClient? _instance;

  static Future<BrokerClient> instance() async {
    if (_instance != null) return _instance!;

    final ctx = SecurityContext(withTrustedRoots: !AppConfig.labMode);

    if (!AppConfig.labMode) {
      // Пиннинг: доверяем только корпоративному корню.
      final pem = await rootBundle.load(AppConfig.caAssetPath);
      ctx.setTrustedCertificatesBytes(pem.buffer.asUint8List());
    }

    final io = HttpClient(context: ctx)
      ..connectionTimeout = AppConfig.httpTimeout;

    if (AppConfig.labMode) {
      // Только стенд: сертификат брокера самоподписанный.
      io.badCertificateCallback = (X509Certificate cert, String host, int port) => true;
    }

    _instance = BrokerClient._(IOClient(io));
    return _instance!;
  }

  Uri _uri(String path) => AppConfig.baseUri.replace(path: path);

  Map<String, String> get _headers => const <String, String>{
        'Content-Type': 'application/json; charset=utf-8',
        'Accept': 'application/json',
      };

  Future<Map<String, dynamic>> _decode(http.Response r) async {
    Map<String, dynamic> body = <String, dynamic>{};
    if (r.body.isNotEmpty) {
      try {
        body = jsonDecode(r.body) as Map<String, dynamic>;
      } catch (_) {
        throw BrokerException('Некорректный ответ сервера', statusCode: r.statusCode);
      }
    }
    if (r.statusCode >= 200 && r.statusCode < 300) return body;

    throw BrokerException(
      _humanError(r.statusCode, body['error'] as String?),
      statusCode: r.statusCode,
    );
  }

  String _humanError(int code, String? serverError) {
    switch (code) {
      case 401:
        return 'Неверный логин, пароль или OTP-код';
      case 404:
        return 'Сессия истекла или не найдена. Обновите QR-код на компьютере.';
      case 409:
        return 'Сессия в неподходящем состоянии. Начните вход заново.';
      case 429:
        return 'Превышено число попыток. Сессия аннулирована.';
      case 503:
        return 'Контроллер домена или сервер OTP недоступен';
      default:
        return serverError == null
            ? 'Ошибка сервера ($code)'
            : 'Ошибка сервера ($code): $serverError';
    }
  }

  Future<T> _guard<T>(Future<T> Function() action) async {
    try {
      return await action();
    } on SocketException {
      throw BrokerException('Сервер аутентификации недоступен. Проверьте сеть.');
    } on HandshakeException {
      throw BrokerException(
          'Не удалось установить защищённое соединение: сертификат сервера не доверенный');
    } on HttpException catch (e) {
      throw BrokerException('Сетевая ошибка: ${e.message}');
    }
  }

  // -------------------------------------------------------------------------

  /// Привязка устройства: логин + пароль + OTP + публичный ключ.
  Future<EnrollResult> enroll({
    required String username,
    required String password,
    required String otp,
    required Uint8List publicKeySpki,
  }) {
    return _guard(() async {
      final r = await _client
          .post(
            _uri('/api/v1/enroll/register'),
            headers: _headers,
            body: jsonEncode(<String, String>{
              'username': username,
              'password': password,
              'otp': otp,
              'publicKey': base64Encode(publicKeySpki),
            }),
          )
          .timeout(AppConfig.httpTimeout);

      final body = await _decode(r);
      return EnrollResult(
        deviceId: body['deviceId'] as String,
        samAccountName: body['samAccountName'] as String,
        displayName: (body['displayName'] as String?) ?? body['samAccountName'] as String,
        domain: (body['domain'] as String?) ?? AppConfig.domainHint,
      );
    });
  }

  /// Считан QR: сообщаем брокеру и получаем челлендж.
  /// Побочный эффект — ПК получает SESSION_SCANNED и меняет экран.
  Future<SessionInfo> sessionInfo(String sessionId) {
    return _guard(() async {
      final r = await _client
          .get(_uri('/api/v1/session/$sessionId/info'), headers: _headers)
          .timeout(AppConfig.httpTimeout);

      final body = await _decode(r);
      return SessionInfo(
        sessionId: body['sessionId'] as String,
        pcName: body['pcName'] as String,
        challenge: base64Decode(body['challenge'] as String),
        expiresIn: (body['expiresIn'] as num?)?.toInt() ?? 30,
      );
    });
  }

  /// Отправка подписи челленджа.
  Future<void> assertSignature({
    required String sessionId,
    required String deviceId,
    required Uint8List signature,
  }) {
    return _guard(() async {
      final r = await _client
          .post(
            _uri('/api/v1/session/$sessionId/assert'),
            headers: _headers,
            body: jsonEncode(<String, String>{
              'deviceId': deviceId,
              'signature': base64Encode(signature),
            }),
          )
          .timeout(AppConfig.httpTimeout);
      await _decode(r);
    });
  }

  /// Отказ пользователя или провал биометрии.
  Future<void> deny({required String sessionId, required String reason}) {
    return _guard(() async {
      final r = await _client
          .post(
            _uri('/api/v1/session/$sessionId/deny'),
            headers: _headers,
            body: jsonEncode(<String, String>{'reason': reason}),
          )
          .timeout(AppConfig.httpTimeout);
      await _decode(r);
    });
  }

  Future<bool> health() async {
    try {
      final r = await _client
          .get(_uri('/healthz'), headers: _headers)
          .timeout(const Duration(seconds: 5));
      return r.statusCode == 200;
    } catch (_) {
      return false;
    }
  }
}
