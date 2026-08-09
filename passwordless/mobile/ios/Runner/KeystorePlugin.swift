import Flutter
import Foundation
import LocalAuthentication
import Security

/// Ключи EC P-256 в Secure Enclave.
///
/// kSecAccessControlBiometryCurrentSet: ключ становится непригодным, если
/// пользователь изменит набор биометрии (добавит лицо/палец). Это привязка
/// биометрии к самому ключу, а не проверка на уровне интерфейса.
public class KeystorePlugin: NSObject, FlutterPlugin {

    private static let channelName = "kz.eubank.ecp/keystore"
    private static let tagPrefix = "kz.eubank.ecp."

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: channelName,
                                           binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(KeystorePlugin(), channel: channel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let alias = args["alias"] as? String, !alias.isEmpty else {
            result(FlutterError(code: "BAD_ARGS", message: "alias обязателен", details: nil))
            return
        }

        switch call.method {
        case "createOrGetKey":
            createOrGetKey(alias: alias, result: result)
        case "hasKey":
            result(loadPrivateKey(alias: alias, context: nil) != nil)
        case "deleteKey":
            deleteKey(alias: alias)
            result(nil)
        case "sign":
            guard let data = args["payload"] as? FlutterStandardTypedData, !data.data.isEmpty else {
                result(FlutterError(code: "BAD_ARGS", message: "payload пуст", details: nil))
                return
            }
            sign(alias: alias, payload: data.data, result: result)
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    // MARK: -

    private func tag(_ alias: String) -> Data {
        (KeystorePlugin.tagPrefix + alias).data(using: .utf8)!
    }

    private func loadPrivateKey(alias: String, context: LAContext?) -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag(alias),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        if let ctx = context {
            query[kSecUseAuthenticationContext as String] = ctx
        }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let key = item else { return nil }
        return (key as! SecKey)
    }

    private func deleteKey(alias: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag(alias),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func createOrGetKey(alias: String, result: @escaping FlutterResult) {
        if let existing = loadPrivateKey(alias: alias, context: nil) {
            returnPublicKey(from: existing, result: result)
            return
        }

        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &acError
        ) else {
            let msg = (acError?.takeRetainedValue() as Error?)?.localizedDescription
            result(FlutterError(code: "ACCESS_CONTROL_FAILED", message: msg, details: nil))
            return
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag(alias),
                kSecAttrAccessControl as String: access
            ]
        ]

        var genError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &genError) else {
            let msg = (genError?.takeRetainedValue() as Error?)?.localizedDescription
            result(FlutterError(code: "KEYGEN_FAILED", message: msg, details: nil))
            return
        }

        returnPublicKey(from: privateKey, result: result)
    }

    /// Возвращает X.509 SubjectPublicKeyInfo. SecKeyCopyExternalRepresentation
    /// отдаёт сырую точку кривой (0x04 || X || Y), поэтому DER-обёртку
    /// собираем вручную.
    private func returnPublicKey(from privateKey: SecKey, result: @escaping FlutterResult) {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            result(FlutterError(code: "PUBKEY_FAILED", message: "нет публичного ключа", details: nil))
            return
        }

        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let msg = (error?.takeRetainedValue() as Error?)?.localizedDescription
            result(FlutterError(code: "PUBKEY_EXPORT_FAILED", message: msg, details: nil))
            return
        }

        result(FlutterStandardTypedData(bytes: KeystorePlugin.wrapP256Spki(raw)))
    }

    /// SubjectPublicKeyInfo для id-ecPublicKey / prime256v1.
    /// Префикс постоянный для P-256, дальше идёт BIT STRING с точкой кривой.
    private static func wrapP256Spki(_ rawPoint: Data) -> Data {
        let header: [UInt8] = [
            0x30, 0x59,                                     // SEQUENCE (89 байт)
            0x30, 0x13,                                     //   SEQUENCE (19)
            0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, // OID ecPublicKey
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, // OID prime256v1
            0x03, 0x42, 0x00                                //   BIT STRING (66), 0 unused
        ]
        var out = Data(header)
        out.append(rawPoint)
        return out
    }

    private func sign(alias: String, payload: Data, result: @escaping FlutterResult) {
        let context = LAContext()
        context.localizedReason = "Подтвердите вход на компьютере"
        // Ввод код-пароля устройства запрещён: только биометрия.
        context.localizedFallbackTitle = ""

        guard let privateKey = loadPrivateKey(alias: alias, context: context) else {
            result(FlutterError(code: "NO_KEY", message: "Ключ \(alias) не найден", details: nil))
            return
        }

        let algorithm: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256
        guard SecKeyIsAlgorithmSupported(privateKey, .sign, algorithm) else {
            result(FlutterError(code: "ALG_UNSUPPORTED", message: "ECDSA SHA-256 недоступен",
                                details: nil))
            return
        }

        DispatchQueue.global(qos: .userInitiated).async {
            var error: Unmanaged<CFError>?
            let signature = SecKeyCreateSignature(privateKey, algorithm,
                                                  payload as CFData, &error) as Data?

            DispatchQueue.main.async {
                if let sig = signature {
                    result(FlutterStandardTypedData(bytes: sig)) // ASN.1 DER
                    return
                }

                let nsError = error?.takeRetainedValue() as Error? as NSError?
                let code: String
                switch nsError?.code {
                case errSecUserCanceled, Int(errSecAuthFailed):
                    code = "USER_CANCELED"
                case errSecInvalidKeyRef:
                    code = "KEY_INVALIDATED"
                default:
                    code = "BIOMETRY_FAILED"
                }
                result(FlutterError(code: code, message: nsError?.localizedDescription, details: nil))
            }
        }
    }
}
