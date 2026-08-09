// lib/main.dart
import 'package:flutter/material.dart';

import 'config/app_config.dart';
import 'core/biometrics/biometric_gate.dart';
import 'features/home/home_page.dart';
import 'ui/theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const EcpApp());
}

class EcpApp extends StatelessWidget {
  const EcpApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Eurasian Bank ID',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      home: const AppGuard(),
    );
  }
}

/// Экран-замок при запуске приложения.
/// Прод: биометрия обязательна. Стенд: кнопка подтверждения.
class AppGuard extends StatefulWidget {
  const AppGuard({super.key});

  @override
  State<AppGuard> createState() => _AppGuardState();
}

class _AppGuardState extends State<AppGuard> {
  final BiometricGate _gate = BiometricGate.create();
  bool _unlocked = false;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _unlock());
  }

  Future<void> _unlock() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });

    final result = await _gate.authenticate(
      context: context,
      reason: 'Разблокируйте приложение Eurasian Bank ID',
    );

    if (!mounted) return;
    setState(() {
      _busy = false;
      _unlocked = result == BiometricResult.success;
      _error = switch (result) {
        BiometricResult.success => null,
        BiometricResult.canceled => 'Разблокировка отменена',
        BiometricResult.unavailable => 'Биометрия не настроена на устройстве',
        BiometricResult.failed => 'Не удалось распознать',
      };
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_unlocked) return const HomePage();

    final scheme = Theme.of(context).colorScheme;

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 32),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Icon(Icons.shield_outlined, size: 72, color: scheme.primary),
                const SizedBox(height: 24),
                Text(
                  'Eurasian Bank ID',
                  style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 8),
                Text(
                  'Беспарольный вход в корпоративную сеть',
                  textAlign: TextAlign.center,
                  style: TextStyle(color: scheme.onSurfaceVariant),
                ),
                if (AppConfig.labMode) ...<Widget>[
                  const SizedBox(height: 16),
                  const _LabBadge(),
                ],
                const SizedBox(height: 40),
                if (_busy)
                  const CircularProgressIndicator()
                else
                  FilledButton.icon(
                    onPressed: _unlock,
                    icon: const Icon(Icons.fingerprint),
                    label: const Text('Разблокировать'),
                  ),
                if (_error != null) ...<Widget>[
                  const SizedBox(height: 16),
                  Text(
                    _error!,
                    textAlign: TextAlign.center,
                    style: TextStyle(color: scheme.error),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _LabBadge extends StatelessWidget {
  const _LabBadge();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(
        color: Colors.orange.withValues(alpha: 0.15),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: Colors.orange),
      ),
      child: Text(
        'РЕЖИМ СТЕНДА · ${AppConfig.brokerHost}:${AppConfig.brokerPort}',
        style: const TextStyle(
          color: Colors.orange,
          fontSize: 11,
          fontWeight: FontWeight.w700,
        ),
      ),
    );
  }
}
