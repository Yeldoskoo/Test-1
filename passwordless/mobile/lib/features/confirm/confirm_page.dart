// lib/features/confirm/confirm_page.dart — подтверждение входа на ПК.
import 'package:flutter/material.dart';

import '../../core/flow/auth_flow.dart';
import '../../core/storage/profile_store.dart';

class ConfirmPage extends StatefulWidget {
  const ConfirmPage({super.key, required this.profile, required this.sessionId});

  final Profile profile;
  final String sessionId;

  @override
  State<ConfirmPage> createState() => _ConfirmPageState();
}

class _ConfirmPageState extends State<ConfirmPage> {
  late final AuthFlowController _flow;

  @override
  void initState() {
    super.initState();
    _flow = AuthFlowController(profile: widget.profile);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _flow.run(context, widget.sessionId);
    });
  }

  @override
  void dispose() {
    _flow.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) async {
        if (didPop) return;
        final s = _flow.state.stage;
        if (s == FlowStage.approved || s == FlowStage.denied || s == FlowStage.failed) {
          if (mounted) Navigator.of(context).pop();
          return;
        }
        await _flow.cancel();
        if (mounted) Navigator.of(context).pop();
      },
      child: Scaffold(
        appBar: AppBar(title: const Text('Подтверждение входа')),
        body: SafeArea(
          child: AnimatedBuilder(
            animation: _flow,
            builder: (context, _) {
              final st = _flow.state;

              return Padding(
                padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 16),
                child: Column(
                  children: <Widget>[
                    const Spacer(),
                    _StageIcon(stage: st.stage),
                    const SizedBox(height: 28),
                    Text(
                      _title(st.stage),
                      textAlign: TextAlign.center,
                      style: Theme.of(context)
                          .textTheme
                          .titleLarge
                          ?.copyWith(fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 12),
                    if (st.pcName != null && st.pcName!.isNotEmpty)
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
                        decoration: BoxDecoration(
                          color: scheme.surfaceContainerHighest,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            const Icon(Icons.desktop_windows_outlined, size: 20),
                            const SizedBox(width: 10),
                            Text(
                              st.pcName!,
                              style: const TextStyle(fontWeight: FontWeight.w600),
                            ),
                          ],
                        ),
                      ),
                    const SizedBox(height: 16),
                    Text(
                      widget.profile.qualifiedName,
                      style: TextStyle(color: scheme.onSurfaceVariant),
                    ),
                    if (st.message != null) ...<Widget>[
                      const SizedBox(height: 20),
                      Text(
                        st.message!,
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          color: st.stage == FlowStage.failed || st.stage == FlowStage.denied
                              ? scheme.error
                              : scheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                    const Spacer(),
                    if (_isTerminal(st.stage))
                      FilledButton(
                        onPressed: () => Navigator.of(context).pop(),
                        child: const Text('Готово'),
                      )
                    else
                      OutlinedButton(
                        onPressed: () async {
                          await _flow.cancel();
                          if (context.mounted) Navigator.of(context).pop();
                        },
                        child: const Text('Отменить вход'),
                      ),
                    const SizedBox(height: 8),
                  ],
                ),
              );
            },
          ),
        ),
      ),
    );
  }

  static bool _isTerminal(FlowStage s) =>
      s == FlowStage.approved || s == FlowStage.denied || s == FlowStage.failed;

  static String _title(FlowStage s) => switch (s) {
        FlowStage.idle => 'Подготовка…',
        FlowStage.fetching => 'Связь с сервером…',
        FlowStage.awaitingBiometry => 'Подтвердите вход',
        FlowStage.signing => 'Подпись запроса…',
        FlowStage.submitting => 'Отправка на сервер…',
        FlowStage.approved => 'Вход подтверждён',
        FlowStage.denied => 'Вход отклонён',
        FlowStage.failed => 'Не удалось выполнить вход',
      };
}

class _StageIcon extends StatelessWidget {
  const _StageIcon({required this.stage});

  final FlowStage stage;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    switch (stage) {
      case FlowStage.approved:
        return Icon(Icons.check_circle_outline, size: 84, color: scheme.primary);
      case FlowStage.denied:
      case FlowStage.failed:
        return Icon(Icons.cancel_outlined, size: 84, color: scheme.error);
      case FlowStage.awaitingBiometry:
        return Icon(Icons.fingerprint, size: 84, color: scheme.primary);
      default:
        return const SizedBox(
          height: 84,
          width: 84,
          child: Center(
            child: SizedBox(
              height: 48,
              width: 48,
              child: CircularProgressIndicator(strokeWidth: 3),
            ),
          ),
        );
    }
  }
}
