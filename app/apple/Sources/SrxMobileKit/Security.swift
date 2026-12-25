import Foundation
import LocalAuthentication
import Security

/// Errors thrown by Apple Keychain, Secure Enclave, and biometric guards.
public enum SrxSecurityError: Error, LocalizedError, Sendable {
    case keychainStatus(OSStatus)
    case biometricUnavailable
    case biometricRejected
    case secureEnclaveUnsupported
    case signingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .keychainStatus(let status):
            return "Keychain operation failed with status \(status)"
        case .biometricUnavailable:
            return "Device biometrics are unavailable"
        case .biometricRejected:
            return "Biometric verification did not succeed"
        case .secureEnclaveUnsupported:
            return "Secure Enclave hardware keys are unavailable on this host"
        case .signingFailed(let message):
            return "Hardware signing failed: \(message)"
        }
    }
}

/// Hardware-backed Apple Keychain, Secure Enclave P-256, and `LAContext` guard.
public final class SrxKeychainStore: Sendable {
    private let service: String
    private let enclaveKeyTag: Data

    public init(service: String = "dev.sharbh.app", keyTag: String = "dev.sharbh.app.device.p256") {
        self.service = service
        self.enclaveKeyTag = Data(keyTag.utf8)
    }

    /// Stores a gateway token strictly in Keychain (`WhenUnlockedThisDeviceOnly`).
    public func storeToken(account: String, token: String) throws {
        guard !account.isEmpty else {
            throw SrxSecurityError.keychainStatus(errSecParam)
        }
        var encoded = Data(token.utf8)
        defer {
            if !encoded.isEmpty {
                encoded.resetBytes(in: 0..<encoded.count)
            }
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let updateAttrs: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw SrxSecurityError.keychainStatus(updateStatus)
        }
        var attributes = query
        attributes[kSecValueData as String] = encoded
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(attributes as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw SrxSecurityError.keychainStatus(addStatus)
        }
    }

    /// Reads a gateway token from Keychain, or returns `nil` when missing.
    public func readToken(account: String) throws -> String? {
        guard !account.isEmpty else {
            throw SrxSecurityError.keychainStatus(errSecParam)
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, var data = result as? Data else {
            throw SrxSecurityError.keychainStatus(status)
        }
        defer {
            if !data.isEmpty {
                data.resetBytes(in: 0..<data.count)
            }
        }
        return String(data: data, encoding: .utf8)
    }

    /// Removes a stored gateway token from Keychain.
    public func deleteToken(account: String) throws {
        guard !account.isEmpty else {
            throw SrxSecurityError.keychainStatus(errSecParam)
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SrxSecurityError.keychainStatus(status)
        }
    }

    /// Signs a challenge digest with a Secure Enclave P-256 hardware key.
    public func signWithSecureEnclave(_ challenge: Data) throws -> Data {
        let key = try fetchOrCreateEnclaveKey()
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            challenge as CFData,
            &error
        ) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw SrxSecurityError.signingFailed(reason)
        }
        return sig
    }

    /// Exports the uncompressed 65-byte SEC1 P-256 public key as lowercase hex.
    public func publicKeyHex() throws -> String {
        let key = try fetchOrCreateEnclaveKey()
        guard let pubKey = SecKeyCopyPublicKey(key) else {
            throw SrxSecurityError.signingFailed("failed to extract public key")
        }
        var error: Unmanaged<CFError>?
        guard let external = SecKeyCopyExternalRepresentation(pubKey, &error) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw SrxSecurityError.signingFailed(reason)
        }
        return external.map { String(format: "%02x", $0) }.joined()
    }

    /// Prompts for Face ID / Touch ID before authorizing `Non-Reversible` actions.
    public func authenticateBiometric(reason: String) async throws {
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            throw SrxSecurityError.biometricUnavailable
        }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            if !ok {
                throw SrxSecurityError.biometricRejected
            }
        } catch let secErr as SrxSecurityError {
            throw secErr
        } catch {
            throw SrxSecurityError.biometricRejected
        }
    }

    private func fetchOrCreateEnclaveKey() throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: enclaveKeyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var existing: AnyObject?
        if SecItemCopyMatching(query as CFDictionary, &existing) == errSecSuccess,
           let key = existing,
           CFGetTypeID(key) == SecKeyGetTypeID()
        {
            return key as! SecKey
        }

        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            nil
        ) else {
            throw SrxSecurityError.secureEnclaveUnsupported
        }

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: enclaveKeyTag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        var cfError: Unmanaged<CFError>?
        guard let created = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError) else {
            _ = cfError?.takeRetainedValue()
            throw SrxSecurityError.secureEnclaveUnsupported
        }
        return created
    }
}
