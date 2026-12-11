//
// Copyright contributors to the IBM Verify FIDO2 SDK for iOS project
//

import Foundation

/// COSE_Key map labels.
///
/// Labels `1` and `3` (`kty`, `alg`) are common to every key type. Negative labels are **scoped to the key type** (`kty`),
/// so the same value is deliberately reused with a different meaning, e.g. `-1` is `crv` for EC2, `n` for RSA and `pub` for AKP.
/// Only use a negative label alongside the key type it belongs to; do not treat these values as unique across groups.
internal struct COSEKeyFieldType {
    // Common to all key types.
    static let kty: Int =  1
    static let alg: Int =  3
    
    // EC2 (kty = 2).
    static let crv: Int = -1
    static let xCoord: Int = -2
    static let yCoord: Int = -3
    
    // RSA (kty = 3).
    static let n: Int = -1
    static let e: Int = -2
    
    // AKP (kty = 7), used by ML-DSA.
    static let pub: Int = -1
}

internal struct COSEKeyCurveType {
    static let p256: Int = 1
    static let p384: Int = 2
    static let p521: Int = 3
    static let x25519: Int = 4
    static let x448: Int = 5
    static let ed25519: Int = 6
    static let ed448: Int = 7
}

internal struct COSEKeyType {
    static let ec2: UInt8 = 2
    static let rsa: UInt8 = 3
    /// Algorithm Key Pair, used by ML-DSA. See draft-ietf-cose-dilithium.
    static let akp: UInt8 = 7
}

internal protocol COSEKey {
    func toBytes() -> [UInt8]
}

internal struct COSEKeyEC2: COSEKey {
    var alg: COSEAlgorithmIdentifier
    var crv: Int
    var xCoord: [UInt8] // 32 bytes
    var yCoord: [UInt8] // 32 bytes

    var bytes: [UInt8] {
        get {
            var dic = [Int: Any]()
            dic.updateValue(Int64(COSEKeyType.ec2), forKey: COSEKeyFieldType.kty)
            dic.updateValue(Int64(self.alg.rawValue), forKey: COSEKeyFieldType.alg)
            dic.updateValue(Int64(self.crv), forKey: COSEKeyFieldType.crv)
            dic.updateValue(self.xCoord, forKey: COSEKeyFieldType.xCoord)
            dic.updateValue(self.yCoord, forKey: COSEKeyFieldType.yCoord)
            
            return CBORWriter()
                .putIntKeyMap(dic)
                .getResult()
        }
    }
    
    func toBytes() -> [UInt8] {
        var dic = [Int: Any]()
        dic.updateValue(Int64(COSEKeyType.ec2), forKey: COSEKeyFieldType.kty)
        dic.updateValue(Int64(self.alg.rawValue), forKey: COSEKeyFieldType.alg)
        dic.updateValue(Int64(self.crv), forKey: COSEKeyFieldType.crv)
        dic.updateValue(self.xCoord, forKey: COSEKeyFieldType.xCoord)
        dic.updateValue(self.yCoord, forKey: COSEKeyFieldType.yCoord)

        return CBORWriter()
            .putIntKeyMap(dic)
            .getResult()
    }
}

/// A COSE_Key for an algorithm key pair (AKP), as used by the ML-DSA algorithms.
internal struct COSEKeyAKP: COSEKey {
    var alg: COSEAlgorithmIdentifier
    var pub: [UInt8] // The raw public key.

    var bytes: [UInt8] {
        return toBytes()
    }
    
    func toBytes() -> [UInt8] {
        var dic = [Int: Any]()
        dic.updateValue(Int64(COSEKeyType.akp), forKey: COSEKeyFieldType.kty)
        dic.updateValue(Int64(self.alg.rawValue), forKey: COSEKeyFieldType.alg)
        dic.updateValue(self.pub, forKey: COSEKeyFieldType.pub)

        return CBORWriter()
            .putIntKeyMap(dic)
            .getResult()
    }
}
