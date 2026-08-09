// lib/core/storage/profile_store.dart — список привязанных учётных записей.
//
// Пароль пользователя здесь НЕ хранится никогда. Только идентификаторы,
// нужные для отображения списка и выбора ключа при подписи.
library;

import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

class Profile {
  const Profile({
    required this.deviceId,
    required this.samAccountName,
    required this.displayName,
    required this.domain,
    required this.keyAlias,
    required this.createdAt,
  });

  final String deviceId;
  final String samAccountName;
  final String displayName;
  final String domain;
  final String keyAlias;
  final DateTime createdAt;

  String get qualifiedName => '$domain\\$samAccountName';

  Map<String, dynamic> toJson() => <String, dynamic>{
        'deviceId': deviceId,
        'samAccountName': samAccountName,
        'displayName': displayName,
        'domain': domain,
        'keyAlias': keyAlias,
        'createdAt': createdAt.toIso8601String(),
      };

  static Profile fromJson(Map<String, dynamic> j) => Profile(
        deviceId: j['deviceId'] as String,
        samAccountName: j['samAccountName'] as String,
        displayName: (j['displayName'] as String?) ?? j['samAccountName'] as String,
        domain: (j['domain'] as String?) ?? '',
        keyAlias: j['keyAlias'] as String,
        createdAt: DateTime.tryParse((j['createdAt'] as String?) ?? '') ?? DateTime.now(),
      );
}

class ProfileStore {
  static const String _key = 'profiles_v1';

  Future<List<Profile>> load() async {
    final p = await SharedPreferences.getInstance();
    final raw = p.getStringList(_key) ?? const <String>[];
    return raw
        .map((s) {
          try {
            return Profile.fromJson(jsonDecode(s) as Map<String, dynamic>);
          } catch (_) {
            return null;
          }
        })
        .whereType<Profile>()
        .toList();
  }

  Future<void> _save(List<Profile> list) async {
    final p = await SharedPreferences.getInstance();
    await p.setStringList(_key, list.map((e) => jsonEncode(e.toJson())).toList());
  }

  /// Добавляет профиль; при повторной привязке того же логина заменяет запись.
  Future<void> upsert(Profile profile) async {
    final list = await load();
    list.removeWhere((e) =>
        e.samAccountName.toLowerCase() == profile.samAccountName.toLowerCase() &&
        e.domain.toLowerCase() == profile.domain.toLowerCase());
    list.add(profile);
    await _save(list);
  }

  Future<void> remove(String deviceId) async {
    final list = await load();
    list.removeWhere((e) => e.deviceId == deviceId);
    await _save(list);
  }

  /// Alias ключа строится из домена и логина — стабилен между запусками.
  static String aliasFor(String domain, String sam) =>
      'ecp_${domain.toLowerCase()}_${sam.toLowerCase()}';
}
