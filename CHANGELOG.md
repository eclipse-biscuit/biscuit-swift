# `3.1.0`

- Add support for P384 signing algorithm

# `3.0.0`

- Add a constructor for `RootKeyID` from `UInt32`
- Add support for maximum steps to `RunLimits`
- Use a `UInt64` as the internal representation of dates
- Add `DeserializationLimits` to limit what sorts of tokens are accepted; the limits are checked
  during deserialization and can differ between the authority block and attenuations
- Add a `DatalogParser` trait (enabled by default) controlling the inclusion of the string-based Datalog parser
- Fix bugs in the behavior of hexadecimal string parsing: some APIs could crash on strings
  containing non-hexadecimal characters or odd length or non-empty strings and some did not accept
  uppercase letters.
- Replaced `revocationID` with `revocationIDs` because blocks signed with ECDSA have two revocation
  IDs.

# `2.0.1`

- Fix bug in base64url decoding: now accept base64url data with or without padding bytes

# `2.0.0`

- Fix platform minimum versions being too low for iOS, tvOS, and watchOS
- Declare support for visionOS
- Declare support for SwiftCrypto version 4.0.0
- Fix potential issue with non-canonical Datalog serialization
- Fix `UnverifiedBiscuit` verification method not verifying final proof
- Remove context argument from APIs that would let user set context in conflicting ways

# `1.1.1`

- Fix `secp256r1` signatures (#15)

# `1.1.0`

- Additional operations on `UnverifiedBiscuit` (#13)
  - Parse from base64Url
  - Attenuate (including with third-party blocks)
  - Seal 

# `1.0.0`

Initial release with support for biscuit v3.3
