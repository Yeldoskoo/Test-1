// lib/config/app_config.dart
//
// ЕДИНСТВЕННОЕ МЕСТО, ГДЕ МЕНЯЮТСЯ АДРЕСА И РЕЖИМ РАБОТЫ.
//
// Переключение прод/стенд — флаг сборки, а не правка кода:
//
//   flutter run -d windows --dart-define=LAB_MODE=true \
//       --dart-define=BROKER_HOST=10.10.10.30
//
//   flutter build apk --release          # LAB_MODE по умолчанию false -> прод
//
// В лабораторном режиме:
//   * ключ RSA генерируется в Dart и лежит в SharedPreferences без защиты
//   * биометрия заменена кнопкой подтверждения
//   * QR вводится вручную
//   * самоподписанный сертификат брокера принимается без проверки
// Прод-реализации всех четырёх пунктов остаются в коде и включаются
// автоматически при LAB_MODE=false.
library;

class AppConfig {
  const AppConfig._();

  /// Лабораторный режим.
  static const bool labMode =
      bool.fromEnvironment('LAB_MODE', defaultValue: false);

  /// ==== ПОМЕНЯТЬ ЗДЕСЬ ====
  /// IP или DNS-имя Go-брокера.
  /// Стенд: IP линуксовой ВМ, например 10.10.10.30
  /// Прод:  auth.corp.eubank.kz
  static const String brokerHost =
      String.fromEnvironment('BROKER_HOST', defaultValue: '10.10.10.30');

  /// Порт мобильного канала = порт канала ПК + 1 (8443 -> 8444).
  static const int brokerPort =
      int.fromEnvironment('BROKER_PORT', defaultValue: 8444);

  /// NetBIOS-имя домена, показывается в интерфейсе.
  static const String domainHint =
      String.fromEnvironment('AD_DOMAIN', defaultValue: 'CORP');

  static Uri get baseUri => Uri(scheme: 'https', host: brokerHost, port: brokerPort);

  /// PEM корпоративного корневого CA для пиннинга (прод).
  /// Кладётся в assets/ca/corp-root-ca.pem, см. SETUP.md §5.
  static const String caAssetPath = 'assets/ca/corp-root-ca.pem';

  /// Сколько секунд даётся на подпись челленджа после скана.
  static const Duration signatureWait = Duration(seconds: 30);

  static const Duration httpTimeout = Duration(seconds: 12);

  /// Максимум неудачных попыток биометрии до аннулирования сессии.
  static const int maxBiometryAttempts = 3;
}
