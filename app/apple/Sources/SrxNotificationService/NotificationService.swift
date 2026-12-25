import Foundation
import SrxMobileKit

/// Zero-secret sealed push payload helper sized for the `<= 12 MiB` iOS NSE budget.
public enum SrxPushNotificationProcessor {
    /// Maximum accepted sealed push box size matching `crates/srx-mobile` (`2,600` bytes).
    public static let maxPushBoxBytes = 2_600

    /// Validates bounded push payload size and probes the Rust C-ABI via `sendFrame` without disk writes.
    public static func prepareWakeSummary(sealedPayload: Data) -> String {
        guard !sealedPayload.isEmpty, sealedPayload.count <= maxPushBoxBytes else {
            return "Sharbh update available"
        }
        let bridge = SrxMobileBridge()
        defer { bridge.close() }
        try? bridge.setLifecycle(.backgroundGrace)
        // Postcard encoding for MobileRequest::Ping (variant index 0).
        guard (try? bridge.sendFrame(Data([0]))) != nil else {
            return "Sharbh update available"
        }
        return "Protected Sharbh action awaiting review"
    }

    /// Invokes `MobileRequest::DecryptPushBox` over the frozen C-ABI with caller-supplied keys.
    public static func decryptPushSummary(
        sealedPayload: Data,
        recipientSecretKey: Data,
        expectedSenderNodeId: Data,
        expectedDeviceId: Data,
        nowNs: Int64
    ) -> String {
        guard !sealedPayload.isEmpty,
              sealedPayload.count <= maxPushBoxBytes,
              recipientSecretKey.count == 32,
              expectedSenderNodeId.count == 32,
              expectedDeviceId.count == 16
        else {
            return "Sharbh update available"
        }
        var frame = Data([5]) // MobileRequest::DecryptPushBox variant index
        defer {
            if !frame.isEmpty {
                frame.resetBytes(in: 0..<frame.count)
            }
        }
        appendVarint(UInt64(sealedPayload.count), to: &frame)
        frame.append(sealedPayload)
        frame.append(recipientSecretKey)
        frame.append(expectedSenderNodeId)
        frame.append(expectedDeviceId)
        let zigzag = UInt64(bitPattern: (nowNs << 1) ^ (nowNs >> 63))
        appendVarint(zigzag, to: &frame)

        let bridge = SrxMobileBridge()
        defer { bridge.close() }
        guard let resp = try? bridge.sendFrame(frame), resp.count >= 3, resp[resp.startIndex] == 5 else {
            return "Protected Sharbh action awaiting review"
        }
        // Skip variant byte (1) + kind byte (1), decode length-prefixed UTF-8 safe_preview after bytes varint.
        var cursor = 2
        guard readVarint(from: resp, cursor: &cursor) != nil,
              let previewLen = readVarint(from: resp, cursor: &cursor),
              let previewCount = Int(exactly: previewLen),
              previewCount >= 0,
              previewCount <= resp.count - cursor
        else {
            return "Protected Sharbh action awaiting review"
        }
        let start = resp.startIndex + cursor
        let slice = resp[start..<(start + previewCount)]
        let text = String(decoding: slice, as: UTF8.self)
        return text.isEmpty ? "Protected Sharbh action awaiting review" : text
    }

    private static func appendVarint(_ value: UInt64, to data: inout Data) {
        var n = value
        while n >= 0x80 {
            data.append(UInt8((n & 0x7F) | 0x80))
            n >>= 7
        }
        data.append(UInt8(n))
    }

    private static func readVarint(from data: Data, cursor: inout Int) -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while cursor < data.count && shift < 64 {
            let byte = data[data.startIndex + cursor]
            cursor += 1
            if shift == 63 && (byte & 0x7F) > 1 {
                return nil
            }
            result |= UInt64(byte & 0x7F) << shift
            if (byte & 0x80) == 0 {
                return result
            }
            shift += 7
        }
        return nil
    }
}

#if canImport(UserNotifications) && os(iOS)
import UserNotifications

/// Lightweight iOS Notification Service Extension (`<= 12 MiB` RSS, zero persisted secrets).
public final class NotificationService: UNNotificationServiceExtension {
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var bestAttemptContent: UNMutableNotificationContent?

    public override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        self.contentHandler = contentHandler
        let copy = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        self.bestAttemptContent = copy

        if let encoded = request.content.userInfo["srx_box_b64"] as? String,
           var box = Data(base64Encoded: encoded)
        {
            copy.body = SrxPushNotificationProcessor.prepareWakeSummary(sealedPayload: box)
            box.resetBytes(in: 0..<box.count)
        } else {
            copy.body = "Sharbh update available"
        }
        contentHandler(copy)
    }

    public override func serviceExtensionTimeWillExpire() {
        if let contentHandler, let bestAttemptContent {
            contentHandler(bestAttemptContent)
        }
    }
}
#endif
