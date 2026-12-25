import Foundation

/// Canonical `F0`–`F5` pure-visual adaptive fidelity profiles for Apple companion surfaces.
public enum SrxMorphProfile: String, CaseIterable, Identifiable, Comparable, Sendable {
    case f0 = "plain"
    case f1 = "solid"
    case f2 = "flat"
    case f3 = "balanced"
    case f4 = "layered"
    case f5 = "optical"

    public var id: String { rawValue }

    public var rank: Int {
        switch self {
        case .f0: return 0
        case .f1: return 1
        case .f2: return 2
        case .f3: return 3
        case .f4: return 4
        case .f5: return 5
        }
    }

    public var shortLabel: String {
        switch self {
        case .f0: return "F0"
        case .f1: return "F1"
        case .f2: return "F2"
        case .f3: return "F3"
        case .f4: return "F4"
        case .f5: return "F5"
        }
    }

    public var displayName: String {
        switch self {
        case .f0: return "F0 Plain"
        case .f1: return "F1 Solid"
        case .f2: return "F2 Flat"
        case .f3: return "F3 Balanced"
        case .f4: return "F4 Layered"
        case .f5: return "F5 Optical"
        }
    }

    public static func fromWireByte(_ byte: UInt8) -> Self? {
        switch byte {
        case 0: return .f0
        case 1: return .f1
        case 2: return .f2
        case 3: return .f3
        case 4: return .f4
        case 5: return .f5
        default: return nil
        }
    }

    public static func fromWireName(_ raw: String) -> Self? {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "plain", "f0", "terminal": return .f0
        case "solid", "f1", "embedded": return .f1
        case "flat", "f2": return .f2
        case "balanced", "f3": return .f3
        case "layered", "f4", "full": return .f4
        case "optical", "f5": return .f5
        default: return nil
        }
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// Stepped Morph Level Slider selection (`Auto`, `F0`–`F5`).
public enum SrxMorphSliderMode: Equatable, Hashable, Identifiable, Sendable {
    case auto
    case fixed(SrxMorphProfile)

    public static let fixedSteps: [SrxMorphProfile] = SrxMorphProfile.allCases

    public static let allSteps: [SrxMorphSliderMode] = [
        .auto,
        .fixed(.f0),
        .fixed(.f1),
        .fixed(.f2),
        .fixed(.f3),
        .fixed(.f4),
        .fixed(.f5),
    ]

    public var id: String {
        switch self {
        case .auto: return "auto"
        case .fixed(let profile): return profile.rawValue
        }
    }

    public var wireKey: String { id }

    public static func fromWireKey(_ raw: String?) -> Self {
        guard let raw else { return .auto }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.isEmpty || trimmed == "auto" {
            return .auto
        }
        if let profile = SrxMorphProfile.fromWireName(trimmed) {
            return .fixed(profile)
        }
        return .auto
    }

    public var label: String {
        switch self {
        case .auto: return "Auto"
        case .fixed(let profile): return profile.displayName
        }
    }

    public var shortLabel: String {
        switch self {
        case .auto: return "Auto"
        case .fixed(let profile): return profile.shortLabel
        }
    }

    public var levelPct: Int {
        switch self {
        case .auto: return 100
        case .fixed(.f0): return 0
        case .fixed(.f1): return 20
        case .fixed(.f2): return 40
        case .fixed(.f3): return 60
        case .fixed(.f4): return 80
        case .fixed(.f5): return 100
        }
    }
}

/// Host thermal state mapped from `ProcessInfo.ThermalState`.
public enum SrxMorphThermalLevel: Int, Comparable, Sendable {
    case nominal = 0
    case fair = 1
    case serious = 2
    case critical = 3

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public static func fromProcessInfo(_ state: ProcessInfo.ThermalState) -> Self {
        switch state {
        case .nominal: return .nominal
        case .fair: return .fair
        case .serious: return .serious
        case .critical: return .critical
        @unknown default: return .fair
        }
    }
}

/// Snapshot of Apple display refresh, power, thermal, accessibility, and kiosk posture.
public struct SrxMorphTelemetry: Equatable, Sendable {
    public var refreshHz: Int
    public var lowPowerMode: Bool
    public var thermal: SrxMorphThermalLevel
    public var reduceMotion: Bool
    public var tvKiosk: Bool

    public init(
        refreshHz: Int = 60,
        lowPowerMode: Bool = false,
        thermal: SrxMorphThermalLevel = .nominal,
        reduceMotion: Bool = false,
        tvKiosk: Bool = false
    ) {
        self.refreshHz = refreshHz > 0 ? refreshHz : 60
        self.lowPowerMode = lowPowerMode
        self.thermal = thermal
        self.reduceMotion = reduceMotion
        self.tvKiosk = tvKiosk
    }

    public static func currentHost(
        refreshHz: Int = 60,
        reduceMotion: Bool = false,
        tvKiosk: Bool = false
    ) -> Self {
        let info = ProcessInfo.processInfo
        return Self(
            refreshHz: refreshHz,
            lowPowerMode: info.isLowPowerModeEnabled,
            thermal: SrxMorphThermalLevel.fromProcessInfo(info.thermalState),
            reduceMotion: reduceMotion,
            tvKiosk: tvKiosk
        )
    }
}

/// Resolved rendering intent produced by `SrxMorphPolicy`.
public struct SrxMorphEffectIntent: Equatable, Sendable {
    public let profile: SrxMorphProfile
    public let targetRefreshHz: Int
    public let glassBlurEnabled: Bool
    public let specularGlowEnabled: Bool
    public let animationsEnabled: Bool
    public let zone0OpaqueLocked: Bool
    public let cardCornerRadius: Double
    public let cardShadowRadius: Double
    public let controlCornerRadius: Double
    public let innerCornerRadius: Double
    public let badgeCornerRadius: Double

    public init(
        profile: SrxMorphProfile,
        targetRefreshHz: Int,
        glassBlurEnabled: Bool,
        specularGlowEnabled: Bool,
        animationsEnabled: Bool,
        zone0OpaqueLocked: Bool,
        cardCornerRadius: Double,
        cardShadowRadius: Double,
        controlCornerRadius: Double = 10,
        innerCornerRadius: Double = 7,
        badgeCornerRadius: Double = 6
    ) {
        self.profile = profile
        self.targetRefreshHz = targetRefreshHz
        self.glassBlurEnabled = glassBlurEnabled
        self.specularGlowEnabled = specularGlowEnabled
        self.animationsEnabled = animationsEnabled
        self.zone0OpaqueLocked = zone0OpaqueLocked
        self.cardCornerRadius = cardCornerRadius
        self.cardShadowRadius = cardShadowRadius
        self.controlCornerRadius = controlCornerRadius
        self.innerCornerRadius = innerCornerRadius
        self.badgeCornerRadius = badgeCornerRadius
    }
}

/// Pure-data adaptive fidelity evaluator with uncapped VRR above `120 Hz`.
public enum SrxMorphPolicy {
    public static func evaluate(
        mode: SrxMorphSliderMode,
        telemetry: SrxMorphTelemetry
    ) -> SrxMorphEffectIntent {
        let hz = telemetry.refreshHz > 0 ? telemetry.refreshHz : 60
        if telemetry.tvKiosk {
            let kioskHz = telemetry.thermal == .critical ? min(hz, 30) : min(hz, 60)
            return SrxMorphEffectIntent(
                profile: .f2,
                targetRefreshHz: kioskHz,
                glassBlurEnabled: false,
                specularGlowEnabled: false,
                animationsEnabled: false,
                zone0OpaqueLocked: true,
                cardCornerRadius: 8,
                cardShadowRadius: 0,
                controlCornerRadius: 8,
                innerCornerRadius: 5,
                badgeCornerRadius: 4
            )
        }

        let ceiling: SrxMorphProfile
        let maxRefreshHz: Int
        if telemetry.thermal == .critical {
            ceiling = .f2
            maxRefreshHz = min(hz, 30)
        } else if telemetry.lowPowerMode || telemetry.thermal >= .serious {
            ceiling = .f2
            maxRefreshHz = min(hz, 60)
        } else if telemetry.thermal == .fair {
            ceiling = .f3
            maxRefreshHz = hz
        } else {
            ceiling = .f5
            maxRefreshHz = hz
        }

        let requested: SrxMorphProfile
        switch mode {
        case .auto:
            requested = hz >= 120 ? .f4 : .f3
        case .fixed(let chosen):
            requested = chosen
        }

        let profile = min(requested, ceiling)
        let glass = profile >= .f4 && !telemetry.lowPowerMode && !telemetry.reduceMotion
        let glow = profile >= .f5 && !telemetry.lowPowerMode && !telemetry.reduceMotion
        let anim = profile >= .f2 && !telemetry.reduceMotion

        let cornerRadius: Double
        let controlRadius: Double
        let innerRadius: Double
        let badgeRadius: Double
        switch profile {
        case .f0:
            cornerRadius = 0; controlRadius = 0; innerRadius = 0; badgeRadius = 0
        case .f1:
            cornerRadius = 3; controlRadius = 3; innerRadius = 0; badgeRadius = 2
        case .f2:
            cornerRadius = 8; controlRadius = 8; innerRadius = 5; badgeRadius = 4
        case .f3:
            cornerRadius = 12; controlRadius = 10; innerRadius = 7; badgeRadius = 6
        case .f4:
            cornerRadius = 14; controlRadius = 10; innerRadius = 7; badgeRadius = 6
        case .f5:
            cornerRadius = 14; controlRadius = 10; innerRadius = 7; badgeRadius = 6
        }

        let shadowRadius: Double
        if profile >= .f5 && !telemetry.reduceMotion {
            shadowRadius = 18
        } else if profile >= .f4 && !telemetry.reduceMotion {
            shadowRadius = 12
        } else if profile >= .f3 {
            shadowRadius = 6
        } else {
            shadowRadius = 0
        }

        return SrxMorphEffectIntent(
            profile: profile,
            targetRefreshHz: maxRefreshHz,
            glassBlurEnabled: glass,
            specularGlowEnabled: glow,
            animationsEnabled: anim,
            zone0OpaqueLocked: true,
            cardCornerRadius: cornerRadius,
            cardShadowRadius: shadowRadius,
            controlCornerRadius: controlRadius,
            innerCornerRadius: innerRadius,
            badgeCornerRadius: badgeRadius
        )
    }
}
