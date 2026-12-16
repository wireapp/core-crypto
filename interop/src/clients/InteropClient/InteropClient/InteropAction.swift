import Foundation

enum InteropResponse: Codable {
    case success(value: String)
    case failure(message: String)
}

enum InteropAction {
    case initMLS(clientId: Data, deviceId: UInt64, cipherSuite: UInt16)
    case addCredential(cipherSuite: UInt16)
    case getKeyPackage(cipherSuite: UInt16)
    case addClient(conversationId: Data, cipherSuite: UInt16, keyPackage: Data)
    case processWelcome(welcomePath: URL)
    case encryptMessage(conversationId: Data, message: Data)
    case encryptTargetedMessage(
        conversationId: Data, recipient: Data, transient: Bool, message: Data)
    case encryptTransientMessage(conversationId: Data, message: Data)
    case decryptMessage(conversationId: Data, message: Data)
    case initProteus
    case getPrekey(id: UInt16)
    case sessionFromPrekey(sessionId: String, prekey: Data)
    case sessionFromMessage(sessionId: String, message: Data)
    case encryptProteusMessage(sessionId: String, message: Data)
    case decryptProteusMessage(sessionId: String, message: Data)
    case getFingerprint
}

extension InteropAction {
    // swiftlint:disable:next cyclomatic_complexity function_body_length
    init?(url: URL) {
        switch url.host() {
        case "init-mls":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let clientId = components?.queryItems?.first(where: { item in
                item.name == "client"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }
            let cipherSuite = components?.queryItems?.first(where: { item in
                item.name == "cipherSuite"
            })?.value.flatMap { value in
                UInt16(value)
            }
            let deviceId = components?.queryItems?.first(where: { item in
                item.name == "deviceId"
            })?.value.flatMap { value in
                UInt64(value, radix: 16)
            }

            if let clientId, let deviceId, let cipherSuite {
                self = .initMLS(clientId: clientId, deviceId: deviceId, cipherSuite: cipherSuite)
            } else {
                return nil
            }

        case "add-credential":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let cipherSuite = components?.queryItems?.first(where: { item in
                item.name == "cipherSuite"
            })?.value.flatMap { UInt16($0) }

            if let cipherSuite {
                self = .addCredential(cipherSuite: cipherSuite)
            } else {
                return nil
            }

        case "get-key-package":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let cipherSuite = components?.queryItems?.first(where: { item in
                item.name == "cipherSuite"
            })?.value.flatMap { UInt16($0) }

            if let cipherSuite {
                self = .getKeyPackage(cipherSuite: cipherSuite)
            } else {
                return nil
            }

        case "add-client":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let converationId = components?.queryItems?.first(where: { item in
                item.name == "cid"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }
            let cipherSuite = components?.queryItems?.first(where: { item in
                item.name == "cipherSuite"
            })?.value.flatMap { value in
                UInt16(value)
            }
            let keyPackage = components?.queryItems?.first(where: { item in
                item.name == "kp"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let converationId, let cipherSuite, let keyPackage {
                self = .addClient(
                    conversationId: converationId, cipherSuite: cipherSuite, keyPackage: keyPackage)
            } else {
                return nil
            }

        case "process-welcome":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let welcomePath = components?.queryItems?.first(where: { item in
                item.name == "welcome_path"
            })?.value.flatMap { value in
                URL(fileURLWithPath: value)
            }

            if let welcomePath {
                self = .processWelcome(welcomePath: welcomePath)
            } else {
                return nil
            }

        case "encrypt-message":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let converationId = components?.queryItems?.first(where: { item in
                item.name == "cid"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }
            let message = components?.queryItems?.first(where: { item in
                item.name == "message"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let converationId, let message {
                self = .encryptMessage(conversationId: converationId, message: message)
            } else {
                return nil
            }

        case "decrypt-message":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let converationId = components?.queryItems?.first(where: { item in
                item.name == "cid"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }
            let message = components?.queryItems?.first(where: { item in
                item.name == "message"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let converationId, let message {
                self = .decryptMessage(conversationId: converationId, message: message)
            } else {
                return nil
            }

        case "encrypt-targeted-message":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let conversationId = components?.queryItems?.first(where: { $0.name == "cid" })?.value
                .flatMap { value in
                    Data(base64Encoded: value)
                }
            let recipient = components?.queryItems?.first(where: { $0.name == "recipient" })?.value
                .flatMap { value in
                    Data(base64Encoded: value)
                }
            let policy = components?.queryItems?.first(where: { $0.name == "policy" })?.value
            let message = components?.queryItems?.first(where: { $0.name == "message" })?.value
                .flatMap { value in
                    Data(base64Encoded: value)
                }

            if let conversationId, let recipient, let policy, let message {
                self = .encryptTargetedMessage(
                    conversationId: conversationId,
                    recipient: recipient,
                    transient: policy == "transient",
                    message: message
                )
            } else {
                return nil
            }

        case "encrypt-transient-message":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let conversationId = components?.queryItems?.first(where: { $0.name == "cid" })?.value
                .flatMap { value in
                    Data(base64Encoded: value)
                }
            let message = components?.queryItems?.first(where: { $0.name == "message" })?.value
                .flatMap { value in
                    Data(base64Encoded: value)
                }

            if let conversationId, let message {
                self = .encryptTransientMessage(conversationId: conversationId, message: message)
            } else {
                return nil
            }

        case "init-proteus":
            self = .initProteus

        case "get-prekey":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let id = components?.queryItems?.first(where: { item in
                item.name == "id"
            })?.value.flatMap { value in
                UInt16(value)
            }

            if let id {
                self = .getPrekey(id: id)
            } else {
                return nil
            }

        case "session-from-prekey":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let sessionId = components?.queryItems?.first(where: { item in
                item.name == "session_id"
            })?.value
            let prekey = components?.queryItems?.first(where: { item in
                item.name == "prekey"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let sessionId, let prekey {
                self = .sessionFromPrekey(sessionId: sessionId, prekey: prekey)
            } else {
                return nil
            }

        case "session-from-message":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let sessionId = components?.queryItems?.first(where: { item in
                item.name == "session_id"
            })?.value
            let message = components?.queryItems?.first(where: { item in
                item.name == "message"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let sessionId, let message {
                self = .sessionFromMessage(sessionId: sessionId, message: message)
            } else {
                return nil
            }

        case "decrypt-proteus":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let sessionId = components?.queryItems?.first(where: { item in
                item.name == "session_id"
            })?.value
            let message = components?.queryItems?.first(where: { item in
                item.name == "message"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let sessionId, let message {
                self = .decryptProteusMessage(sessionId: sessionId, message: message)
            } else {
                return nil
            }

        case "encrypt-proteus":
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let sessionId = components?.queryItems?.first(where: { item in
                item.name == "session_id"
            })?.value
            let message = components?.queryItems?.first(where: { item in
                item.name == "message"
            })?.value.flatMap { value in
                Data(base64Encoded: value)
            }

            if let sessionId, let message {
                self = .encryptProteusMessage(sessionId: sessionId, message: message)
            } else {
                return nil
            }

        case "get-fingerprint":
            self = .getFingerprint

        default: return nil
        }
    }
}
