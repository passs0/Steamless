import Foundation

/// Wildcard hex byte pattern scanner (e.g. `"60 81 EC ?? ?? ?? ??"`).
public enum PatternScanner {
    /// Finds the first offset of `pattern` in `data`, or `nil` if not found.
    public static func find(_ pattern: String, in data: Data) -> Int? {
        let cleaned = pattern.replacingOccurrences(of: " ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, cleaned.count % 2 == 0 else { return nil }

        var bytes: [UInt8] = []
        var mask: [Bool] = []
        bytes.reserveCapacity(cleaned.count / 2)
        mask.reserveCapacity(cleaned.count / 2)

        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let nextIdx = cleaned.index(idx, offsetBy: 2)
            let token = cleaned[idx..<nextIdx]
            if token.contains("?") {
                bytes.append(0)
                mask.append(false)
            } else if let b = UInt8(token, radix: 16) {
                bytes.append(b)
                mask.append(true)
            } else {
                return nil
            }
            idx = nextIdx
        }

        let patLen = bytes.count
        guard patLen > 0, data.count >= patLen else { return nil }

        return data.withUnsafeBytes { rawBuf -> Int? in
            guard let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
            let limit = data.count - patLen
            for i in 0...limit {
                var matched = true
                for j in 0..<patLen {
                    if mask[j] && ptr[i + j] != bytes[j] {
                        matched = false
                        break
                    }
                }
                if matched { return i }
            }
            return nil
        }
    }
}
