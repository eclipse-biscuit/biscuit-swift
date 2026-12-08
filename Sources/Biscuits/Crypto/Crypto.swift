@preconcurrency import Crypto

/*
 * Copyright (c) 2025 Contributors to the Eclipse Foundation.
 * SPDX-License-Identifier: Apache-2.0
 */
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension Biscuit {
    /// A private key that can be used to sign a biscuit
    public protocol PrivateKey {
        /// The public key type associated with this private key type
        associatedtype PublicKey: Biscuit.PublicKey
        /// Produce a cryptographic signature
        /// - Parameters:
        ///   - input: the data to be signed
        func signature(for input: Data) throws -> Data
        /// The public key associated with this private key
        var publicKey: PublicKey { get }
    }

    /// A public key that can be used to validate a signature on a biscuit
    public protocol PublicKey: TrustedScopeConvertible {
        /// Validate a cryptographic signature
        /// - Parameters:
        ///   - signature: the signature to be validated
        ///   - input: the data signed with that signature
        func isValidSignature(_ signature: Data, for input: Data) -> Bool
        /// Which algorithm this key uses
        var algorithm: SigningAlgorithm { get }
        /// This key represented as Data
        var dataRepresentation: Data { get }
    }
}

extension Curve25519.Signing.PrivateKey: Biscuit.PrivateKey {}

extension P256.Signing.PrivateKey: Biscuit.PrivateKey {
    public func signature(for input: Data) throws -> Data {
        try self.signature(for: input).derRepresentation
    }
}

extension P384.Signing.PrivateKey: Biscuit.PrivateKey {
    public func signature(for input: Data) throws -> Data {
        try self.signature(for: input).derRepresentation
    }
}

#if os(Darwin)
extension SecureEnclave.P256.Signing.PrivateKey: Biscuit.PrivateKey {
    public func signature(for input: Data) throws -> Data {
        try self.signature(for: input).derRepresentation
    }
}
#endif

extension Curve25519.Signing.PublicKey: Biscuit.PublicKey {
    public var algorithm: Biscuit.SigningAlgorithm { .ed25519 }
    public var dataRepresentation: Data { self.rawRepresentation }
}

extension P256.Signing.PublicKey: Biscuit.PublicKey {
    public func isValidSignature(_ signature: Data, for input: Data) -> Bool {
        guard let signature = try? P256.Signing.ECDSASignature(derRepresentation: signature)
        else {
            return false
        }
        return self.isValidSignature(signature, for: input)
    }

    public var algorithm: Biscuit.SigningAlgorithm { .secp256r1 }
    public var dataRepresentation: Data { self.compressedRepresentation }
}

extension P384.Signing.PublicKey: Biscuit.PublicKey {
    public func isValidSignature(_ signature: Data, for input: Data) -> Bool {
        guard let signature = try? P384.Signing.ECDSASignature(derRepresentation: signature)
        else {
            return false
        }
        return self.isValidSignature(signature, for: input)
    }

    public var algorithm: Biscuit.SigningAlgorithm { .secp384r1 }
    public var dataRepresentation: Data { self.compressedRepresentation }
}

extension P256.Signing.ECDSASignature {
    /// The order n of the P-256 group, big-endian
    private static let order: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]

    /// Both valid forms of this signature, (r, s) and (r, n - s), DER-encoded.
    var malleableForms: [Data] {
        guard let flipped = try? Self(rawRepresentation: negatingS(in: self.rawRepresentation, order: Self.order))
        else {
            return [self.derRepresentation]
        }
        return [self.derRepresentation, flipped.derRepresentation]
    }
}

extension P384.Signing.ECDSASignature {
    /// The order n of the P-384 group, big-endian
    private static let order: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
        0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
    ]

    /// Both valid forms of this signature, (r, s) and (r, n - s), DER-encoded.
    var malleableForms: [Data] {
        guard let flipped = try? Self(rawRepresentation: negatingS(in: self.rawRepresentation, order: Self.order))
        else {
            return [self.derRepresentation]
        }
        return [self.derRepresentation, flipped.derRepresentation]
    }
}

/// Given a raw (r || s) ECDSA signature, returns (r || n - s), where n is the big-endian group order.
private func negatingS(in rawRepresentation: Data, order: [UInt8]) -> [UInt8] {
    var raw = [UInt8](rawRepresentation)
    let size = order.count
    precondition(raw.count == 2 * size)
    let s = Array(raw[size..<(2 * size)])
    var borrow = 0
    for i in (0..<size).reversed() {
        let digit = Int(order[i]) - Int(s[i]) - borrow
        borrow = digit < 0 ? 1 : 0
        raw[size + i] = UInt8((digit + 256) % 256)
    }
    return raw
}
