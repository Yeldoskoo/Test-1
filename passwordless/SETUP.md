# Беспарольный вход Windows 11 — Eurasian Bank

Один документ на весь проект. Читать сверху вниз.

```
passwordless/
├── SETUP.md          ← вы здесь, других инструкций нет
├── dll/              C++ Credential Provider для Windows 11
├── broker/           Go-брокер (Linux)
└── mobile/           Flutter-приложение (iOS / Android / desktop-стенд)
```

---

# ЧАСТЬ 0. Как это работает

```
Ctrl+Alt+Del → баннер банка → OK
        ↓
[Windows 11: наша DLL]  генерирует RSA-2048 в RAM, идёт по mTLS WSS к брокеру,
                        рисует QR {"sessionId","pcName"}
        ↓ телефон сканирует
[Брокер]  выдаёт челлендж (64 байта), шлёт ПК SESSION_SCANNED
        ↓
[Телефон]  Face ID → подпись челленджа ключом из Secure Enclave
        ↓
[Брокер]  проверяет подпись, выпускает сертификат на 2 минуты,
          шлёт ПК PFX + пароль, зашифрованный публичным ключом ПК
        ↓
[Windows] импортирует PFX → KERB_CERTIFICATE_LOGON → Kerberos PKINIT → вход
```

## Три места, где реализация отличается от исходного ТЗ

**1. `LsaLogonUser` не вызывается из DLL.** Credential Provider обязан вернуть
сериализованный блоб из `GetSerialization`; сам вызов делает `winlogon.exe`.
Прямой вызов создаёт logon-сессию, не привязанную к `WinSta0\Winlogon`, — рабочий
стол не разблокируется.

**2. Сырую подпись телефона нельзя передать в LSA.** `KERB_CERTIFICATE_LOGON`
принимает ссылку на ключевой контейнер, а не готовую подпись — PKINIT-подпись
формирует Kerberos SSP внутри KSP. Поэтому брокер после проверки подписи выпускает
короткоживущий сертификат и отдаёт PFX. Альтернатива — свой KSP, проксирующий
`NCryptSignHash` на телефон, — это отдельный компонент, не реализован.

**3. Публичный ключ телефона не пишется в `altSecurityIdentities`.** Атрибут
задаёт правила сопоставления **сертификатов**, а не сырых ключей. Сертификат
выпускает брокер своей ключевой парой, отпечаток ключа телефона там ничему не
соответствовал бы. Ключ телефона лежит в BoltDB брокера, а связь
«сертификат ⇄ учётка» даёт расширение `szOID_NTDS_CA_SECURITY_EXT` с `objectSid` —
сильное сопоставление, требуемое после KB5014754.

**4. Возврат LogonUI на экран Ctrl+Alt+Del.** API для этого из Credential Provider
нет. Наш код сбрасывает сессию и затирает ключи; физический возврат к заставке
делает политика ОС (`InactivityTimeoutSecs`, см. §4.6).

---

# ЧАСТЬ 1. Что менять под себя

Все машинно-зависимые значения собраны здесь. Больше нигде править ничего не надо.

| Что | Где | Пример |
|---|---|---|
| IP/DNS брокера для ПК | реестр Windows, `ServerHost` | `10.10.10.30` |
| Порт брокера для ПК | реестр Windows, `ServerPort` | `8443` |
| Отпечаток машинного сертификата | реестр Windows, `ClientCertThumbprint` | `A1B2C3…` |
| IP/DNS брокера для телефона | `--dart-define=BROKER_HOST=…` | `10.10.10.30` |
| Порт для телефона | `--dart-define=BROKER_PORT=…` | `8444` (= порт ПК + 1) |
| Адрес LDAPS, домен, пути к сертификатам | `/etc/ecp/ecp-broker.env` | см. §3.4 |
| CLSID провайдера и фильтра | `dll/src/Guids.h`, `dll/src/Dll.cpp`, `dll/Register.reg` | генерируется один раз, см. §2.2 |

Топология стенда, которую предполагает документ:

| Роль | ОС | Имя | IP |
|---|---|---|---|
| Контроллер домена | **Windows Server 2022** | `DC01` | 10.10.10.10 |
| Рабочая станция | Windows 11 | `WS01` | 10.10.10.20 |
| Брокер | Ubuntu 22.04 | `GO01` / `auth.corp.local` | 10.10.10.30 |

AD DS на Windows 11 не поднимается — для контроллера домена нужен Windows Server.
**Но для тестового прогона (Часть 6) домен не нужен вообще.**

---

# ЧАСТЬ 2. C++ Credential Provider

## 2.1. Куда что положить

```
dll/
├── CMakeLists.txt
├── EnterpriseCredentialProvider.def
├── Register.reg
├── Unregister.reg          ← аварийное удаление
└── src/
    ├── Common.h  Util.h/.cpp  Logger.h/.cpp  Config.h/.cpp
    ├── CngManager.h/.cpp     RSA-2048, импорт/удаление PFX
    ├── QrEncoder.h/.cpp      свой энкодер QR (ISO/IEC 18004, версии 1–10)
    ├── NetworkManager.h/.cpp WinHTTP WebSocket + mTLS
    ├── LsaAuth.h/.cpp        сборка KERB_CERTIFICATE_LOGON
    ├── Policy.h/.cpp         локальные SID, время блокировки (событие 4800)
    ├── Guids.h/.cpp
    ├── Credential.h/.cpp     плитка входа
    ├── CredentialSession.cpp состояние сессии, таймеры, обработка WSS
    ├── Provider.h/.cpp       ICredentialProvider
    ├── Filter.h/.cpp         политика грейс-периода
    └── Dll.cpp               экспорты COM, IClassFactory, регистрация
```

## 2.2. Сгенерировать свои CLSID

Один раз на всю организацию, **не на каждый ПК**. Дальше на все машины едет
один и тот же бинарь.

```powershell
[guid]::NewGuid().ToString().ToUpper()   # для провайдера
[guid]::NewGuid().ToString().ToUpper()   # для фильтра
```

Вписать в три файла:
* `src/Guids.h` — два `DEFINE_GUID`
* `src/Dll.cpp` — `kProviderClsidText`, `kFilterClsidText`
* `Register.reg` — все вхождения

## 2.3. Сборка

```powershell
cd dll
cmake -S . -B build\x64 -G "Visual Studio 17 2022" -A x64
cmake --build build\x64 --config Release
# результат: build\x64\Release\EnterpriseCredentialProvider.dll
```

ARM64 при необходимости: `-A ARM64`.

---

# ЧАСТЬ 3. Go-брокер

## 3.1. Структура

```
broker/
├── go.mod
├── cmd/ecp-broker/main.go
└── internal/
    ├── config/     переменные окружения
    ├── session/    состояние сессий в RAM, проверка подписи
    ├── api/        server.go (TLS/маршруты), pcws.go (WSS), handlers.go (REST)
    ├── ca/         выпуск короткоживущих сертификатов, PKCS#12
    ├── adldap/     adldap.go (прод, LDAPS) + lab.go (заглушка стенда)
    ├── otp/        privacyIDEA (прод) + заглушка
    └── store/      BoltDB: привязки устройств
```

## 3.2. Сборка

```bash
cd broker
go mod tidy
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ecp-broker ./cmd/ecp-broker
sudo install -m 0755 ecp-broker /usr/local/bin/
```

## 3.3. Порты

| Порт | Кто ходит | TLS |
|---|---|---|
| 8443 | ПК: `/ws/pc`, `/api/v1/fallback/verify` | **mTLS**, машинный сертификат обязателен |
| 8444 | телефон: `/api/v1/enroll/*`, `/api/v1/session/*` | обычный TLS |

Порт телефона = порт ПК + 1, выводится из `LISTEN_ADDR` автоматически.
Каналы разделены намеренно: у телефонов нет корпоративных машинных сертификатов.

```bash
sudo ufw allow from 10.10.10.0/24 to any port 8443 proto tcp
sudo ufw allow from 10.10.10.0/24 to any port 8444 proto tcp
```

## 3.4. Переменные окружения

```bash
sudo mkdir -p /etc/ecp /var/lib/ecp
sudo tee /etc/ecp/ecp-broker.env >/dev/null <<'EOF'
LISTEN_ADDR=:8443

TLS_CERT=/etc/ecp/pki/auth-server.crt
TLS_KEY=/etc/ecp/pki/auth-server.key
CLIENT_CA=/etc/ecp/pki/corp-root-ca.crt

ISSUING_CA_CERT=/etc/ecp/pki/corp-issuing-ca.crt
ISSUING_CA_KEY=/etc/ecp/pki/corp-issuing-ca.key
USER_CERT_TTL=2m

# ==== ПОМЕНЯТЬ: адрес вашего контроллера домена ====
LDAP_URL=ldaps://dc01.corp.local:636
LDAP_BASE_DN=DC=corp,DC=local
LDAP_CA_FILE=/etc/ecp/pki/corp-root-ca.crt
AD_DOMAIN=CORP
AD_DNS_DOMAIN=corp.local

STORE_PATH=/var/lib/ecp/devices.db
SESSION_TTL=90s
SIGNATURE_WAIT=30s
MAX_BIOMETRY_FAIL=3

# ==== OTP ====
# Прод:
#   OTP_MODE=privacyidea
#   PI_URL=https://pi.corp.local
#   PI_REALM=corp
#   PI_CA_FILE=/etc/ecp/pki/corp-root-ca.crt
# Стенд (privacyIDEA нет): принимается любой код из 6 цифр
OTP_MODE=stub
EOF
sudo chmod 600 /etc/ecp/ecp-broker.env
```

Три переключателя режима — прод-код при этом остаётся в бинаре нетронутым:

| Переменная | Эффект |
|---|---|
| `OTP_MODE=stub` | OTP не проверяется, принимается любой 6-значный код |
| `LAB_SKIP_AD=1` | LDAPS не используется, пароль не проверяется, SID синтезируется |
| `LAB_NO_MTLS=1` | от ПК не требуется машинный сертификат |

## 3.5. systemd

```bash
sudo useradd -r -s /usr/sbin/nologin ecp
sudo chown -R ecp:ecp /etc/ecp/pki /var/lib/ecp

sudo tee /etc/systemd/system/ecp-broker.service >/dev/null <<'EOF'
[Unit]
Description=ECP Auth Broker
After=network-online.target

[Service]
Type=simple
User=ecp
EnvironmentFile=/etc/ecp/ecp-broker.env
ExecStart=/usr/local/bin/ecp-broker
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=/etc/ecp
ReadWritePaths=/var/lib/ecp

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ecp-broker
journalctl -u ecp-broker -f
```

---

# ЧАСТЬ 4. Сертификаты — полностью

## 4.1. Схема доверия

```
Corp Root CA                      ← офлайн, ключ никогда не на сервисах
├── auth-server.crt               → TLS брокера            (Server Auth)
├── ws01.crt                      → машинный сертификат ПК (Client Auth, mTLS)
├── dc01.crt                      → сертификат KDC         (Kerberos Authentication)
└── Corp Auth Issuing CA          → лежит у Go, выпускает 2-минутные
                                     пользовательские сертификаты для PKINIT
```

Go подписывает не рутом, а промежуточным issuing-CA. Рут остаётся офлайн.

## 4.2. Генерация (на GO01)

```bash
sudo mkdir -p /etc/ecp/pki && cd /etc/ecp/pki
```

**Корневой CA**

```bash
openssl genrsa -aes256 -out corp-root-ca.key 4096
openssl req -x509 -new -sha256 -days 3650 -key corp-root-ca.key \
  -out corp-root-ca.crt \
  -subj "/C=KZ/O=Eurasian Bank/CN=Eurasian Bank Corp Root CA"
```

**Сертификат брокера** — впишите свои DNS и IP:

```bash
cat > server.ext <<'EOF'
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:auth.corp.local, DNS:go01.corp.local, IP:10.10.10.30
EOF

openssl genrsa -out auth-server.key 2048
openssl req -new -key auth-server.key -out auth-server.csr \
  -subj "/C=KZ/O=Eurasian Bank/CN=auth.corp.local"
openssl x509 -req -in auth-server.csr -CA corp-root-ca.crt -CAkey corp-root-ca.key \
  -CAcreateserial -out auth-server.crt -days 825 -sha256 -extfile server.ext
```

**Машинный сертификат ПК** (mTLS):

```bash
cat > ws01.ext <<'EOF'
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:ws01.corp.local
EOF

openssl genrsa -out ws01.key 2048
openssl req -new -key ws01.key -out ws01.csr -subj "/CN=ws01.corp.local"
openssl x509 -req -in ws01.csr -CA corp-root-ca.crt -CAkey corp-root-ca.key \
  -CAcreateserial -out ws01.crt -days 825 -sha256 -extfile ws01.ext

openssl pkcs12 -export -out ws01.pfx -inkey ws01.key -in ws01.crt \
  -certfile corp-root-ca.crt -passout pass:ChangeMe123
```

**Issuing CA для брокера:**

```bash
cat > issuing.ext <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

openssl genrsa -out corp-issuing-ca.key 4096
openssl req -new -key corp-issuing-ca.key -out corp-issuing-ca.csr \
  -subj "/C=KZ/O=Eurasian Bank/CN=Eurasian Bank Auth Issuing CA"
openssl x509 -req -in corp-issuing-ca.csr -CA corp-root-ca.crt -CAkey corp-root-ca.key \
  -CAcreateserial -out corp-issuing-ca.crt -days 1825 -sha256 -extfile issuing.ext

sudo chmod 600 *.key
```

> Ключ issuing CA брокер читает незашифрованным (`-aes256` для него не ставим).
> В проде его место — HSM или отдельный подписывающий сервис.

## 4.3. Раздача

```bash
python3 -m http.server 8000 --directory /etc/ecp/pki   # закрыть сразу после
```

```powershell
# WS01 и DC01
mkdir C:\pki
Invoke-WebRequest http://10.10.10.30:8000/corp-root-ca.crt    -OutFile C:\pki\corp-root-ca.crt
Invoke-WebRequest http://10.10.10.30:8000/corp-issuing-ca.crt -OutFile C:\pki\corp-issuing-ca.crt
Invoke-WebRequest http://10.10.10.30:8000/ws01.pfx            -OutFile C:\pki\ws01.pfx   # только WS01
```

## 4.4. Установка на DC01

```powershell
Import-Certificate -FilePath C:\pki\corp-root-ca.crt    -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath C:\pki\corp-issuing-ca.crt -CertStoreLocation Cert:\LocalMachine\CA

# Без NTAuth KDC отвергнет PKINIT
certutil -dspublish -f C:\pki\corp-root-ca.crt    RootCA
certutil -dspublish -f C:\pki\corp-issuing-ca.crt NTAuthCA
certutil -pulse

certutil -viewstore "ldap:///CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local?cACertificate"
```

Тестовый пользователь — **UPN обязателен**, по нему маппится сертификат:

```powershell
New-ADUser -Name "Ivan Ivanov" -SamAccountName "i.ivanov" `
  -UserPrincipalName "i.ivanov@corp.local" `
  -AccountPassword (Read-Host -AsSecureString) -Enabled $true
```

Контроллеру домена нужен собственный сертификат **Kerberos Authentication**.
Проще всего поставить AD CS на DC01 — он выпустит его сам:

```powershell
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
Install-AdcsCertificationAuthority -CAType EnterpriseRootCa `
  -CACommonName "Eurasian Bank Root CA" -KeyLength 4096 -HashAlgorithmName SHA256
```

Если идёте этим путём, CSR брокерского issuing-CA подписывается через AD CS:

```powershell
certreq -submit -attrib "CertificateTemplate:SubCA" corp-issuing-ca.csr corp-issuing-ca.crt
```

Выпустить DC-сертификат вручную через openssl можно, но набор расширений там
капризный, и на стенде это обычно не окупается.

## 4.5. Установка на WS01

```powershell
Import-Certificate -FilePath C:\pki\corp-root-ca.crt    -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath C:\pki\corp-issuing-ca.crt -CertStoreLocation Cert:\LocalMachine\CA

Import-PfxCertificate -FilePath C:\pki\ws01.pfx `
  -CertStoreLocation Cert:\LocalMachine\My `
  -Password (ConvertTo-SecureString "ChangeMe123" -AsPlainText -Force)

$tp = (Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=ws01.corp.local").Thumbprint
$tp   # понадобится ниже
```

## 4.6. Установка DLL и настройка

```powershell
Copy-Item .\EnterpriseCredentialProvider.dll C:\Windows\System32\ -Force
reg import .\Register.reg

$K = "HKLM\SOFTWARE\EurasianBank\EnterpriseCredentialProvider"
reg add $K /v ServerHost           /t REG_SZ    /d "auth.corp.local" /f   # ← ваш адрес
reg add $K /v ServerPort           /t REG_DWORD /d 8443 /f
reg add $K /v ClientCertThumbprint /t REG_SZ    /d "$tp" /f

# Если DNS нет — прописать hosts
Add-Content C:\Windows\System32\drivers\etc\hosts "10.10.10.30`tauth.corp.local"

# Аудит: без него грейс-период работает fail-closed (пароль запрещён всегда)
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable

# Возврат к заставке по простою (см. §0, пункт 4)
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
    /v InactivityTimeoutSecs /t REG_DWORD /d 300 /f

# Меню загрузки — чтобы не ловить Safe Mode вслепую
bcdedit /set {bootmgr} displaybootmenu yes
bcdedit /set {bootmgr} timeout 5

shutdown /r /t 0
```

## 4.7. Откат

Обычные включение / выключение / перезагрузка проходят штатно: DLL грузится
в LogonUI на каждый показ экрана входа и не хранит состояние между сессиями.

Три независимые страховки на случай проблем:

**а) Kill-switch, без перерегистрации:**

```powershell
reg add "HKLM\SOFTWARE\EurasianBank\EnterpriseCredentialProvider" /v Enabled /t REG_DWORD /d 0 /f
```

**б) Локальный админ проходит всегда.** Фильтр не применяется на `CPUS_LOGON`,
а `BypassLocalAccounts=1` не создаёт QR-плитку для локальных SID. `.\Administrator`
войдёт паролем даже при мёртвом брокере.

**в) Safe Mode → `reg import Unregister.reg` → перезагрузка.**

Перед раскаткой заведите на WS01 второго локального админа и проверьте, что он
входит при остановленном `ecp-broker`.

---

# ЧАСТЬ 5. Flutter-приложение

## 5.1. Структура

```
mobile/
├── pubspec.yaml
├── assets/ca/                     сюда corp-root-ca.pem для прод-пиннинга
├── lib/
│   ├── main.dart                  замок приложения
│   ├── config/app_config.dart     ← ЕДИНСТВЕННОЕ место с адресами
│   ├── core/
│   │   ├── crypto/                key_store.dart + native (прод) / software (стенд)
│   │   ├── biometrics/            local_auth (прод) / диалог (стенд)
│   │   ├── api/broker_client.dart REST + пиннинг TLS
│   │   ├── storage/               профили, пароль не хранится
│   │   └── flow/auth_flow.dart    сценарий подтверждения
│   └── features/                  home / enroll / scan / confirm
├── android/app/src/main/kotlin/kz/eubank/ecp/
│   ├── KeystorePlugin.kt          Android Keystore + BiometricPrompt.CryptoObject
│   └── MainActivity.kt            FlutterFragmentActivity + FLAG_SECURE
└── ios/Runner/
    ├── KeystorePlugin.swift       Secure Enclave, .biometryCurrentSet
    └── AppDelegate.swift          blur-оверлей при уходе в фон
```

## 5.2. Прод-сборка

```bash
cd mobile
flutter pub get

cp /etc/ecp/pki/corp-root-ca.crt assets/ca/corp-root-ca.pem
# раскомментировать блок assets: в pubspec.yaml

flutter build apk --release \
  --dart-define=BROKER_HOST=auth.corp.eubank.kz \
  --dart-define=BROKER_PORT=8444 \
  --dart-define=AD_DOMAIN=CORP

flutter build ipa --release --dart-define=BROKER_HOST=auth.corp.eubank.kz
```

`LAB_MODE` по умолчанию `false` — прод-путь включается сам.

**Android:** `minSdkVersion 23` в `android/app/build.gradle`, зависимость
`androidx.biometric:biometric:1.1.0`.
**iOS:** в `Info.plist` — `NSFaceIDUsageDescription`, в `Runner.entitlements` —
Keychain Sharing.

## 5.3. Что именно различается между прод и стендом

| | Прод | Стенд (`LAB_MODE=true`) |
|---|---|---|
| Ключ | Secure Enclave / Keystore, EC P-256, неизвлекаемый | RSA-2048 в Dart, SharedPreferences, без защиты |
| Биометрия | `local_auth`, `biometricOnly: true` | диалог с кнопкой «Подтвердить» |
| QR | камера, `mobile_scanner` | ручной ввод sessionId |
| TLS | пиннинг на `corp-root-ca.pem` | самоподписанный принимается |
| AD и OTP | LDAPS + privacyIDEA | заглушки на брокере |

Криптография одинакова в обоих режимах: SHA-256 челленджа, подпись проверяется
брокером, пароль PFX шифруется RSA-OAEP-SHA256 на публичном ключе ПК.
Прод-код не удаляется — переключение только флагами.

---

# ЧАСТЬ 6. Тестовый прогон без Active Directory

Проверяет весь путь, кроме самого PKINIT. Нужны только Linux-машина (или WSL)
и Windows с Flutter.

## 6.1. Минимальный PKI

Только два сертификата: TLS брокера и issuing CA.

```bash
mkdir -p ~/ecp-lab && cd ~/ecp-lab

openssl genrsa -out corp-root-ca.key 4096
openssl req -x509 -new -sha256 -days 3650 -key corp-root-ca.key -out corp-root-ca.crt \
  -subj "/CN=ECP Lab Root CA"

# ==== ПОМЕНЯТЬ IP на адрес машины с брокером ====
cat > server.ext <<'EOF'
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1, IP:10.10.10.30, DNS:localhost
EOF

openssl genrsa -out auth-server.key 2048
openssl req -new -key auth-server.key -out auth-server.csr -subj "/CN=ecp-lab"
openssl x509 -req -in auth-server.csr -CA corp-root-ca.crt -CAkey corp-root-ca.key \
  -CAcreateserial -out auth-server.crt -days 365 -sha256 -extfile server.ext

cat > issuing.ext <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

openssl genrsa -out corp-issuing-ca.key 4096
openssl req -new -key corp-issuing-ca.key -out corp-issuing-ca.csr -subj "/CN=ECP Lab Issuing CA"
openssl x509 -req -in corp-issuing-ca.csr -CA corp-root-ca.crt -CAkey corp-root-ca.key \
  -CAcreateserial -out corp-issuing-ca.crt -days 365 -sha256 -extfile issuing.ext
```

## 6.2. Запуск брокера

```bash
cd broker && go mod tidy && go build -o ecp-broker ./cmd/ecp-broker

export LISTEN_ADDR=:8443
export TLS_CERT=~/ecp-lab/auth-server.crt
export TLS_KEY=~/ecp-lab/auth-server.key
export ISSUING_CA_CERT=~/ecp-lab/corp-issuing-ca.crt
export ISSUING_CA_KEY=~/ecp-lab/corp-issuing-ca.key
export AD_DOMAIN=LAB
export AD_DNS_DOMAIN=lab.local
export STORE_PATH=/tmp/ecp-devices.db

export LAB_SKIP_AD=1     # AD не нужен
export LAB_NO_MTLS=1     # сертификат ПК не нужен
export OTP_MODE=stub     # любой 6-значный код

./ecp-broker
```

Проверка:

```bash
curl -k https://127.0.0.1:8444/healthz
# {"status":"ok","otpMode":"stub"}
```

## 6.3. Запуск приложения

Из трёх ваших устройств берём **Windows (desktop)**. Причина: там работает
`badCertificateCallback`, и самоподписанный сертификат принимается кодом.
В Chrome/Edge браузер проверяет сертификат сам, Dart на это повлиять не может —
пришлось бы вручную открывать `https://…:8444/healthz` и жать «Всё равно перейти».

```powershell
cd mobile
flutter pub get

# ==== ПОМЕНЯТЬ IP на адрес машины с брокером ====
flutter run -d windows `
  --dart-define=LAB_MODE=true `
  --dart-define=BROKER_HOST=10.10.10.30 `
  --dart-define=BROKER_PORT=8444 `
  --dart-define=AD_DOMAIN=LAB
```

Если брокер на той же машине или в WSL — `BROKER_HOST=127.0.0.1`.

## 6.4. Сценарий

1. Приложение открылось → «Разблокировать» → диалог стенда → «Подтвердить».
2. «Выпустить ключ аутентификации» → логин `i.ivanov`, любой пароль, OTP `123456`.
   → Генерируется RSA-2048 (несколько секунд), профиль появляется в списке.
3. Нужен `sessionId`. Без Windows-части возьмите любой UUID и создайте сессию
   вручную — брокеру нужен `PC_HELLO`, иначе сессии не существует. Скрипт-эмулятор ПК:

```bash
cat > /tmp/fakepc.py <<'PY'
import asyncio, base64, json, ssl, uuid, websockets
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
spki = key.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

async def main():
    sid = str(uuid.uuid4())
    async with websockets.connect("wss://127.0.0.1:8443/ws/pc", ssl=ctx) as ws:
        await ws.send(json.dumps({
            "type": "PC_HELLO", "sessionId": sid, "pcName": "LAB-PC-01",
            "pcPubKey": base64.b64encode(spki).decode()}))
        print("\n=== sessionId для приложения ===\n" + sid + "\n")
        async for raw in ws:
            msg = json.loads(raw)
            print("<<", msg.get("event"))
            if msg.get("event") == "AUTH_APPROVED":
                pwd = key.decrypt(
                    base64.b64decode(msg["pfxPasswordEnc"]),
                    padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
                print("пользователь:", msg["samAccountName"])
                print("PFX получен, байт:", len(base64.b64decode(msg["pfx"])))
                print("пароль PFX расшифрован:", pwd.decode())
                break

asyncio.run(main())
PY

pip install websockets cryptography
python3 /tmp/fakepc.py
```

4. Скопировать `sessionId` из вывода → в приложении нажать на профиль →
   вставить в поле → «Продолжить».
5. Скрипт печатает `<< SESSION_SCANNED`. В приложении — диалог подтверждения →
   «Подтвердить».
6. Скрипт печатает `<< AUTH_APPROVED`, имя пользователя, размер PFX и
   расшифрованный пароль.

Если дошли до шага 6 — работает вся цепочка: привязка, челлендж, подпись,
проверка подписи, выпуск сертификата, шифрование пароля RSA-OAEP, доставка на ПК.
Не проверен только последний участок — `LsaLogonUser` и PKINIT на живом KDC.

---

# ЧАСТЬ 7. Протокол

## WSS, ПК → брокер (порт 8443)

```json
{
  "type": "PC_HELLO",
  "sessionId": "550e8400-e29b-41d4-a716-446655440000",
  "pcName": "WIN11-WORKSTATION-01",
  "pcPubKey": "<base64 X.509 SubjectPublicKeyInfo, RSA-2048>"
}
```

## WSS, брокер → ПК

| event | Когда | Поля |
|---|---|---|
| `SESSION_READY` | сессия зарегистрирована, рисовать QR | `sessionId` |
| `SESSION_SCANNED` | телефон считал QR | `sessionId` |
| `AUTH_APPROVED` | подпись верна, сертификат выпущен | `sessionId`, `domain`, `samAccountName`, `pfx`, `pfxPasswordEnc` |
| `AUTH_DENIED` | отказ / провал биометрии | `sessionId`, `reason` |
| `SESSION_EXPIRED` | истёк TTL | `sessionId` |
| `ERROR` | ошибка обработки | `message` |

`pfxPasswordEnc` = base64( RSA-OAEP-SHA256( `pcPubKey`, пароль PFX в UTF-8 ) ).

## QR

```json
{"sessionId":"550e8400-e29b-41d4-a716-446655440000","pcName":"WIN11-WORKSTATION-01"}
```

~84 байта → версия 5, коррекция M. URL брокера в QR намеренно отсутствует:
он зашит в приложении.

## REST для телефона (порт 8444)

| Метод | Путь | Тело → ответ |
|---|---|---|
| POST | `/api/v1/enroll/register` | `{username,password,otp,publicKey}` → `{deviceId,samAccountName,displayName,domain}` |
| GET | `/api/v1/session/{id}/info` | → `{sessionId,pcName,challenge,expiresIn}`, побочно шлёт ПК `SESSION_SCANNED` |
| POST | `/api/v1/session/{id}/assert` | `{deviceId,signature}` → `{status:"approved"}` |
| POST | `/api/v1/session/{id}/deny` | `{reason}` → `{status:"denied"}` |

`signature` — base64 подписи SHA-256(challenge): RSA PKCS#1 v1.5 либо ECDSA
в ASN.1 DER.

## REST для ПК (порт 8443, mTLS)

`POST /api/v1/fallback/verify` — `{domain,username,password,otp}`,
HTTP 200 при успехе обеих проверок.

---

# ЧАСТЬ 8. Журнал событий Windows

Журнал `Application`, источник `EnterpriseQRAuth`.

| ID | Событие |
|---|---|
| 1001 | Создана сессия / показан QR |
| 1002 | Успешный вход, материал уничтожен |
| 1003 | Ручная регенерация QR |
| 1004 | QR отсканирован |
| 1005 | Сессия сброшена (TTL / простой) |
| 1006 | Использован альтернативный вход |
| 1007 | Local Admin Bypass |
| 1008 | Применён грейс-период |
| 4001–4007 | Ошибки: mTLS, LSA/PKINIT, CNG, сеть, протокол, сертификат, конфигурация |

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='EnterpriseQRAuth'} -MaxEvents 50 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -AutoSize
```

Дымовой тест: 1001 есть и 4001 нет → mTLS живой. QR нарисовался → `SESSION_READY`
дошёл. Статус сменился после скана → канал двусторонний. Ошибка 4002 с
`STATUS_PKINIT_FAILURE` → смотреть на DC01 журнал
`Kerberos-Key-Distribution-Center`, события 21 и 39: почти всегда это NTAuth
либо отсутствие UPN.

---

# ЧАСТЬ 9. Очистка памяти

| Материал | Когда уничтожается | Чем |
|---|---|---|
| `PC_PrivKey` | `ReportResult` / `StopSession` | `BCryptDestroyKey` |
| Пароль PFX | сразу после `PFXImportCertStore` | `SecureZeroMemory` |
| Блоб сериализации | после передачи в LogonUI | `SecureZeroMemory` |
| Пароль/OTP fallback | `SetDeselected`, `ReportResult` | `SecureZeroMemory` |
| Короткоживущий сертификат и ключ | `ReportResult` | `CertDeleteCertificateFromStore` + `NCryptDeleteKey` |
| Челлендж на телефоне | после отправки подписи | обнуление буфера |
| Челлендж на брокере | `Approve` / `Deny` / TTL | обнуление, только RAM |

---

# ЧАСТЬ 10. Что не проверено

* **C++** не компилировался — MSVC в среде разработки не было. Первая сборка
  почти наверняка потребует мелких правок под вашу версию SDK.
* **Go** не собирался — не было сети для `go mod tidy`. Версии в `go.mod`
  могут разойтись с актуальными, `go mod tidy` их поправит.
* **Flutter** не запускался.
* **ASN.1 SID-расширения** (`szOID_NTDS_CA_SECURITY_EXT`) написано по
  спецификации, на живом KDC не проверялось. Это первый подозреваемый, если
  `AUTH_APPROVED` приходит, а вход падает.
* **Связка `KERB_CERTIFICATE_LOGON` + контейнер в машинном Software KSP** —
  участок, который стоит проверить раньше всего, через диагностическую
  `LsaAuth::ValidateCertificateLogon`, ещё до подключения телефона.
* QR-энкодер проверен отдельно: алгоритм портирован на Python и прогнан через
  декодер OpenCV на всех длинах 1–213, version-info биты и счётчики модулей
  сверены с таблицами ISO.
