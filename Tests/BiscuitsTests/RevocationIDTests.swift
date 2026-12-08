/*
 * Copyright (c) 2025 Contributors to the Eclipse Foundation.
 * SPDX-License-Identifier: Apache-2.0
 */
import Crypto
import SwiftProtobuf
import XCTest

@testable import Biscuits

final class RevocationIDTests: XCTestCase {
    func testEd25519RevocationIDs() throws {
        let biscuit = try Biscuit(rootKey: Curve25519.Signing.PrivateKey()) {
            Fact("user", 1234)
        }
        XCTAssertEqual(biscuit.authority.revocationIDs, [biscuit.authority.signature])
    }

    func testSecp256r1RevocationIDs() throws {
        try self.checkECDSARevocationIDs(rootKey: P256.Signing.PrivateKey())
    }

    func testSecp384r1RevocationIDs() throws {
        try self.checkECDSARevocationIDs(rootKey: P384.Signing.PrivateKey())
    }

    func testSecp384r1AttenuationRevocationIDs() throws {
        // The attenuation block is signed by the authority's P-384 next key
        let biscuit = try Biscuit(rootKey: Curve25519.Signing.PrivateKey(), algorithm: .secp384r1) {
            Fact("user", 1234)
        }.attenuated {
            Check.checkIf { Predicate("user", 1234) }
        }
        XCTAssertEqual(biscuit.authority.revocationIDs, [biscuit.authority.signature])
        let block = biscuit.attenuations[0]
        XCTAssertEqual(block.revocationIDs.count, 2)
        XCTAssert(block.revocationIDs.contains(block.signature))
    }

    private func checkECDSARevocationIDs<Key: Biscuit.PrivateKey>(rootKey: Key) throws {
        let biscuit = try Biscuit(rootKey: rootKey) {
            Fact("user", 1234)
        }
        let signature = biscuit.authority.signature
        let ids = biscuit.authority.revocationIDs

        // Both forms of the signature
        XCTAssertEqual(ids.count, 2)
        XCTAssert(ids.contains(signature))

        // Swapping in the other form gives a token that still verifies, with the same revocation IDs
        let flippedSignature = try XCTUnwrap(ids.first { $0 != signature })
        var proto = biscuit.proto
        proto.authority.signature = flippedSignature
        let flipped = try Biscuit(serializedData: proto.serializedData(), rootKey: rootKey.publicKey)
        XCTAssertEqual(flipped.authority.signature, flippedSignature)
        XCTAssertEqual(Set(flipped.authority.revocationIDs), Set(ids))

        // Revoking the original signature also revokes the flipped token
        XCTAssertThrowsError(
            try flipped.authorize {
                try Policy.denyIf {
                    Predicate("revocation_id", 0, Term(variable: "id"))
                    try Value.set(from: Set([signature])).contains(Term(variable: "id"))
                }
                Policy.alwaysAllow
            }
        ) { error in
            XCTAssertNotNil((error as? Biscuit.AuthorizationError)?.failedPolicy)
        }
    }
}
