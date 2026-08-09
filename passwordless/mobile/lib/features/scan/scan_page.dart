// lib/features/scan/scan_page.dart
//
// Прод: камера, mobile_scanner, разбор JSON-полезной нагрузки QR.
// Стенд (и любая платформа без камеры): ручной ввод sessionId.
//
// Возвращает sessionId через Navigator.pop.
library;

import 'dart:convert';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../../config/app_config.dart';

/// Полезная нагрузка QR-кода, которую рисует Credential Provider:
/// {"sessionId":"<uuid>","pcName":"WIN11-WORKSTATION-01"}
class QrPayload {
  const QrPayload({required this.sessionId, required this.pcName});

  final String sessionId;
  final String pcName;

  static QrPayload? tryParse(String raw) {
    try {
      final m = jsonDecode(raw) as Map<String, dynamic>;
      final id = m['sessionId'] as String?;
      if (id == null || id.isEmpty) return null;
      return QrPayload(sessionId: id, pcName: (m['pcName'] as String?) ?? '');
    } catch (_) {
      return null;
    }
  }
}

bool get _cameraSupported {
  if (kIsWeb) return false;
  try {
    return Platform.isAndroid || Platform.isIOS;
  } catch (_) {
    return false;
  }
}

class ScanPage extends StatelessWidget {
  const ScanPage({super.key});

  @override
  Widget build(BuildContext context) {
    // На стенде и на платформах без камеры — ручной ввод.
    if (AppConfig.labMode || !_cameraSupported) {
      return const _ManualEntryPage();
    }
    return const _CameraScanPage();
  }
}

// ---------------------------------------------------------------------------
// ПРОД: камера
// ---------------------------------------------------------------------------

class _CameraScanPage extends StatefulWidget {
  const _CameraScanPage();

  @override
  State<_CameraScanPage> createState() => _CameraScanPageState();
}

class _CameraScanPageState extends State<_CameraScanPage> {
  final MobileScannerController _controller = MobileScannerController(
    detectionSpeed: DetectionSpeed.noDuplicates,
    formats: const <BarcodeFormat>[BarcodeFormat.qrCode],
  );

  bool _handled = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _onDetect(BarcodeCapture capture) {
    if (_handled) return;

    for (final Barcode b in capture.barcodes) {
      final raw = b.rawValue;
      if (raw == null) continue;

      final payload = QrPayload.tryParse(raw);
      if (payload == null) continue;

      _handled = true;
      Navigator.of(context).pop(payload.sessionId);
      return;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Сканирование QR-кода'),
        actions: <Widget>[
          IconButton(
            onPressed: () => _controller.toggleTorch(),
            icon: const Icon(Icons.flashlight_on_outlined),
          ),
          IconButton(
            tooltip: 'Ввести код вручную',
            onPressed: () async {
              final id = await Navigator.of(context).push<String>(
                MaterialPageRoute<String>(builder: (_) => const _ManualEntryPage()),
              );
              if (id != null && context.mounted) Navigator.of(context).pop(id);
            },
            icon: const Icon(Icons.keyboard_alt_outlined),
          ),
        ],
      ),
      body: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          MobileScanner(controller: _controller, onDetect: _onDetect),
          IgnorePointer(
            child: Container(
              width: 260,
              height: 260,
              decoration: BoxDecoration(
                border: Border.all(color: Colors.white, width: 3),
                borderRadius: BorderRadius.circular(20),
              ),
            ),
          ),
          Positioned(
            bottom: 48,
            left: 24,
            right: 24,
            child: Text(
              'Наведите камеру на QR-код на экране входа компьютера',
              textAlign: TextAlign.center,
              style: const TextStyle(color: Colors.white, fontSize: 15),
            ),
          ),
        ],
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// СТЕНД: ручной ввод
// ---------------------------------------------------------------------------

class _ManualEntryPage extends StatefulWidget {
  const _ManualEntryPage();

  @override
  State<_ManualEntryPage> createState() => _ManualEntryPageState();
}

class _ManualEntryPageState extends State<_ManualEntryPage> {
  final TextEditingController _input = TextEditingController();
  String? _error;

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  void _submit() {
    final raw = _input.text.trim();
    if (raw.isEmpty) {
      setState(() => _error = 'Введите идентификатор сессии');
      return;
    }

    // Принимаем и полный JSON из QR, и просто sessionId.
    final payload = QrPayload.tryParse(raw);
    final id = payload?.sessionId ?? raw;

    if (id.length < 8) {
      setState(() => _error = 'Идентификатор выглядит некорректно');
      return;
    }
    Navigator.of(context).pop(id);
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return Scaffold(
      appBar: AppBar(title: const Text('Идентификатор сессии')),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(20, 8, 20, 32),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                'Введите sessionId, показанный под QR-кодом на экране входа. '
                'Можно вставить и весь JSON из QR-кода целиком.',
                style: TextStyle(color: scheme.onSurfaceVariant),
              ),
              const SizedBox(height: 24),
              TextField(
                controller: _input,
                autofocus: true,
                maxLines: 3,
                minLines: 1,
                decoration: const InputDecoration(
                  labelText: 'sessionId',
                  hintText: '550e8400-e29b-41d4-a716-446655440000',
                  prefixIcon: Icon(Icons.tag),
                ),
                onSubmitted: (_) => _submit(),
              ),
              if (_error != null) ...<Widget>[
                const SizedBox(height: 12),
                Text(_error!, style: TextStyle(color: scheme.error)),
              ],
              const SizedBox(height: 28),
              FilledButton(onPressed: _submit, child: const Text('Продолжить')),
            ],
          ),
        ),
      ),
    );
  }
}
