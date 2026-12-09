import CommonCrypto
import Foundation

/// Native Apple CommonCrypto AES helper for SteamStub code-section decryption.
public enum AESHelper {
    /// Decrypts a SteamStub code section:
    /// 1. AES-ECB decrypts `iv` using `key` to derive the effective CBC IV (`RebuildIv`).
    /// 2. AES-CBC decrypts `data` (no padding) using `key` and the derived IV.
    public static func decryptSteamStubSection(data: Data, key: Data, iv: Data) -> Data? {
        guard key.count == kCCKeySizeAES256 || key.count == kCCKeySizeAES128 || key.count == kCCKeySizeAES192,
              iv.count == kCCBlockSizeAES128,
              !data.isEmpty,
              data.count % kCCBlockSizeAES128 == 0
        else {
            return nil
        }

        // Step 1: ECB-decrypt the IV to obtain the actual CBC IV
        guard let derivedIV = cryptECB(data: iv, key: key, operation: CCOperation(kCCDecrypt)) else {
            return nil
        }

        // Step 2: CBC-decrypt the code section with no padding
        return cryptCBC(data: data, key: key, iv: derivedIV, operation: CCOperation(kCCDecrypt))
    }

    public static func cryptECB(data: Data, key: Data, operation: CCOperation) -> Data? {
        var outLength = 0
        var outData = Data(count: data.count + kCCBlockSizeAES128)
        let outCapacity = outData.count

        let status = outData.withUnsafeMutableBytes { outPtr in
            data.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    CCCrypt(
                        operation,
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode), // No PKCS7 padding
                        keyPtr.baseAddress, key.count,
                        nil,
                        inPtr.baseAddress, data.count,
                        outPtr.baseAddress, outCapacity,
                        &outLength
                    )
                }
            }
        }

        guard status == kCCSuccess else { return nil }
        outData.count = outLength
        return outData
    }

    public static func cryptCBC(data: Data, key: Data, iv: Data, operation: CCOperation) -> Data? {
        var outLength = 0
        var outData = Data(count: data.count + kCCBlockSizeAES128)
        let outCapacity = outData.count

        let status = outData.withUnsafeMutableBytes { outPtr in
            data.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0), // CBC mode, no padding
                            keyPtr.baseAddress, key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress, data.count,
                            outPtr.baseAddress, outCapacity,
                            &outLength
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else { return nil }
        outData.count = outLength
        return outData
    }
}
