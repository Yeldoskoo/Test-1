// lib/features/enroll/enroll_page.dart — привязка учётной записи.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../config/app_config.dart';
import '../../core/api/broker_client.dart';
import '../../core/crypto/key_store.dart';
import '../../core/storage/profile_store.dart';

class EnrollPage extends StatefulWidget {
  const EnrollPage({super.key});

  @override
  State<EnrollPage> createState() => _EnrollPageState();
}

class _EnrollPageState extends State<EnrollPage> {
  final _formKey = GlobalKey<FormState>();
  final _login = TextEditingController();
  final _password = TextEditingController();
  final _otp = TextEditingController();

  final KeyStore _keys = KeyStore.create();
  final ProfileStore _store = ProfileStore();

  bool _busy = false;
  bool _obscure = true;
  String? _error;

  @override
  void dispose() {
    // Пароль не должен остаться в памяти виджета дольше экрана.
    _password.text = '';
    _password.dispose();
    _login.dispose();
    _otp.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (!(_formKey.currentState?.validate() ?? false)) return;

    setState(() {
      _busy = true;
      _error = null;
    });

    final login = _login.text.trim();
    final alias = ProfileStore.aliasFor(AppConfig.domainHint, login);

    try {
      // 1. Ключевая пара в аппаратном хранилище (прод) или в памяти (стенд).
      final key = await _keys.createOrGetKey(alias);

      // 2. Атомарная проверка пароля и OTP на брокере.
      final client = await BrokerClient.instance();
      final result = await client.enroll(
        username: login,
        password: _password.text,
        otp: _otp.text.trim(),
        publicKeySpki: key.spki,
      );

      // 3. Профиль сохраняется локально; пароль не сохраняется никогда.
      await _store.upsert(Profile(
        deviceId: result.deviceId,
        samAccountName: result.samAccountName,
        displayName: result.displayName,
        domain: result.domain,
        keyAlias: alias,
        createdAt: DateTime.now(),
      ));

      _password.text = '';

      if (!mounted) return;
      Navigator.of(context).pop(true);
    } on BrokerException catch (e) {
      // Ключ мог быть создан до неудачной проверки — убираем, чтобы не копить мусор.
      try {
        await _keys.deleteKey(alias);
      } catch (_) {}
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = e.message;
        _password.text = '';
        _otp.text = '';
      });
    } on KeyStoreException catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return Scaffold(
      appBar: AppBar(title: const Text('Привязка учётной записи')),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(20, 8, 20, 32),
          child: Form(
            key: _formKey,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(
                  'Введите доменные данные и одноразовый код. '
                  'После проверки на устройстве будет выпущен ключ — '
                  'пароль больше не потребуется.',
                  style: TextStyle(color: scheme.onSurfaceVariant),
                ),
                const SizedBox(height: 24),
                TextFormField(
                  controller: _login,
                  enabled: !_busy,
                  autocorrect: false,
                  textInputAction: TextInputAction.next,
                  decoration: const InputDecoration(
                    labelText: 'Логин Active Directory',
                    hintText: 'i.ivanov',
                    prefixIcon: Icon(Icons.person_outline),
                  ),
                  validator: (v) =>
                      (v == null || v.trim().isEmpty) ? 'Укажите логин' : null,
                ),
                const SizedBox(height: 14),
                TextFormField(
                  controller: _password,
                  enabled: !_busy,
                  obscureText: _obscure,
                  textInputAction: TextInputAction.next,
                  decoration: InputDecoration(
                    labelText: 'Пароль',
                    prefixIcon: const Icon(Icons.lock_outline),
                    suffixIcon: IconButton(
                      icon: Icon(_obscure ? Icons.visibility_off : Icons.visibility),
                      onPressed: () => setState(() => _obscure = !_obscure),
                    ),
                  ),
                  validator: (v) => (v == null || v.isEmpty) ? 'Укажите пароль' : null,
                ),
                const SizedBox(height: 14),
                TextFormField(
                  controller: _otp,
                  enabled: !_busy,
                  keyboardType: TextInputType.number,
                  maxLength: 6,
                  inputFormatters: <TextInputFormatter>[
                    FilteringTextInputFormatter.digitsOnly,
                  ],
                  decoration: const InputDecoration(
                    labelText: 'Одноразовый код (OTP)',
                    hintText: '000000',
                    counterText: '',
                    prefixIcon: Icon(Icons.pin_outlined),
                  ),
                  validator: (v) =>
                      (v == null || v.trim().length != 6) ? 'Код состоит из 6 цифр' : null,
                  onFieldSubmitted: (_) => _submit(),
                ),
                if (AppConfig.labMode) ...<Widget>[
                  const SizedBox(height: 8),
                  Text(
                    'Режим стенда: подойдёт любой код из 6 цифр, пароль не проверяется.',
                    style: TextStyle(fontSize: 12, color: Colors.orange.shade700),
                  ),
                ],
                if (_error != null) ...<Widget>[
                  const SizedBox(height: 20),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: scheme.errorContainer,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Row(
                      children: <Widget>[
                        Icon(Icons.error_outline, color: scheme.onErrorContainer),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Text(
                            _error!,
                            style: TextStyle(color: scheme.onErrorContainer),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
                const SizedBox(height: 28),
                FilledButton(
                  onPressed: _busy ? null : _submit,
                  child: _busy
                      ? const SizedBox(
                          height: 22,
                          width: 22,
                          child: CircularProgressIndicator(strokeWidth: 2.4),
                        )
                      : const Text('Выпустить ключ'),
                ),
                if (_busy) ...<Widget>[
                  const SizedBox(height: 12),
                  Text(
                    'Генерация ключа может занять несколько секунд…',
                    textAlign: TextAlign.center,
                    style: TextStyle(fontSize: 12, color: scheme.onSurfaceVariant),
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
