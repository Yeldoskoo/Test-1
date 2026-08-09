// lib/features/home/home_page.dart — список привязанных учётных записей.
import 'package:flutter/material.dart';

import '../../config/app_config.dart';
import '../../core/api/broker_client.dart';
import '../../core/crypto/key_store.dart';
import '../../core/storage/profile_store.dart';
import '../confirm/confirm_page.dart';
import '../enroll/enroll_page.dart';
import '../scan/scan_page.dart';

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  final ProfileStore _store = ProfileStore();
  final KeyStore _keys = KeyStore.create();

  List<Profile> _profiles = const <Profile>[];
  bool _loading = true;
  bool? _serverUp;

  @override
  void initState() {
    super.initState();
    _reload();
    _ping();
  }

  Future<void> _reload() async {
    final list = await _store.load();
    if (!mounted) return;
    setState(() {
      _profiles = list;
      _loading = false;
    });
  }

  Future<void> _ping() async {
    final client = await BrokerClient.instance();
    final ok = await client.health();
    if (!mounted) return;
    setState(() => _serverUp = ok);
  }

  Future<void> _addAccount() async {
    final added = await Navigator.of(context).push<bool>(
      MaterialPageRoute<bool>(builder: (_) => const EnrollPage()),
    );
    if (added == true) await _reload();
  }

  Future<void> _startLogin(Profile p) async {
    final sessionId = await Navigator.of(context).push<String>(
      MaterialPageRoute<String>(builder: (_) => const ScanPage()),
    );
    if (sessionId == null || !mounted) return;

    await Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (_) => ConfirmPage(profile: p, sessionId: sessionId),
      ),
    );
  }

  Future<void> _removeAccount(Profile p) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Отвязать учётную запись?'),
        content: Text(
          'Ключ ${p.qualifiedName} будет удалён с устройства. '
          'Для повторного входа потребуется новая привязка с паролем и OTP.',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Отмена'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            style: FilledButton.styleFrom(backgroundColor: Theme.of(ctx).colorScheme.error),
            child: const Text('Отвязать'),
          ),
        ],
      ),
    );
    if (ok != true) return;

    try {
      await _keys.deleteKey(p.keyAlias);
    } catch (_) {
      // Ключ мог быть уже удалён системой — профиль всё равно убираем.
    }
    await _store.remove(p.deviceId);
    await _reload();
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Учётные записи'),
        actions: <Widget>[
          IconButton(
            tooltip: 'Проверить сервер',
            onPressed: _ping,
            icon: Icon(
              _serverUp == null
                  ? Icons.cloud_queue
                  : _serverUp!
                      ? Icons.cloud_done_outlined
                      : Icons.cloud_off_outlined,
              color: _serverUp == false ? scheme.error : null,
            ),
          ),
        ],
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _profiles.isEmpty
              ? _EmptyState(onAdd: _addAccount)
              : RefreshIndicator(
                  onRefresh: _reload,
                  child: ListView.separated(
                    padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
                    itemCount: _profiles.length,
                    separatorBuilder: (_, __) => const SizedBox(height: 10),
                    itemBuilder: (_, i) => _ProfileTile(
                      profile: _profiles[i],
                      onTap: () => _startLogin(_profiles[i]),
                      onDelete: () => _removeAccount(_profiles[i]),
                    ),
                  ),
                ),
      floatingActionButton: _profiles.isEmpty
          ? null
          : FloatingActionButton.extended(
              onPressed: _addAccount,
              icon: const Icon(Icons.add),
              label: const Text('Добавить'),
            ),
      bottomNavigationBar: AppConfig.labMode
          ? Container(
              color: Colors.orange.withValues(alpha: 0.12),
              padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 16),
              child: Text(
                'Режим стенда · брокер ${AppConfig.brokerHost}:${AppConfig.brokerPort}',
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 12, color: Colors.orange),
              ),
            )
          : null,
    );
  }
}

class _ProfileTile extends StatelessWidget {
  const _ProfileTile({
    required this.profile,
    required this.onTap,
    required this.onDelete,
  });

  final Profile profile;
  final VoidCallback onTap;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return Card(
      color: scheme.surfaceContainerHighest,
      child: InkWell(
        borderRadius: BorderRadius.circular(16),
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            children: <Widget>[
              CircleAvatar(
                radius: 24,
                backgroundColor: scheme.primary.withValues(alpha: 0.12),
                child: Text(
                  profile.samAccountName.characters.first.toUpperCase(),
                  style: TextStyle(
                    color: scheme.primary,
                    fontWeight: FontWeight.w700,
                    fontSize: 18,
                  ),
                ),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      profile.displayName,
                      style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                      overflow: TextOverflow.ellipsis,
                    ),
                    const SizedBox(height: 2),
                    Text(
                      profile.qualifiedName,
                      style: TextStyle(fontSize: 13, color: scheme.onSurfaceVariant),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                ),
              ),
              IconButton(
                tooltip: 'Отвязать',
                onPressed: onDelete,
                icon: Icon(Icons.link_off, color: scheme.onSurfaceVariant),
              ),
              const Icon(Icons.qr_code_scanner),
            ],
          ),
        ),
      ),
    );
  }
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({required this.onAdd});

  final VoidCallback onAdd;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return Center(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Icon(Icons.key_outlined, size: 64, color: scheme.primary),
            const SizedBox(height: 20),
            Text(
              'Нет привязанных учётных записей',
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            Text(
              'Выпустите ключ аутентификации, чтобы входить '
              'в корпоративные компьютеры без пароля.',
              textAlign: TextAlign.center,
              style: TextStyle(color: scheme.onSurfaceVariant),
            ),
            const SizedBox(height: 32),
            FilledButton.icon(
              onPressed: onAdd,
              icon: const Icon(Icons.add_moderator_outlined),
              label: const Text('Выпустить ключ аутентификации'),
            ),
          ],
        ),
      ),
    );
  }
}
