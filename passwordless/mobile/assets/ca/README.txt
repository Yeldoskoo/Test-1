Сюда кладётся corp-root-ca.pem — корпоративный корневой CA для пиннинга TLS.

  cp /etc/ecp/pki/corp-root-ca.crt mobile/assets/ca/corp-root-ca.pem

Затем раскомментировать в pubspec.yaml:

  flutter:
    assets:
      - assets/ca/

Нужен только для прод-сборки (LAB_MODE=false). В режиме стенда файл не читается.
