import CJose
import Foundation

struct NativeError: Error {
    let code: Int64
}

final class Verifier {
    private let handle: jose_v1_handle

    init(publicKey: [UInt8], issuer: String, audience: String) throws {
        let iss = Array(issuer.utf8)
        let aud = Array(audience.utf8)
        let h = jose_v1_new(publicKey, publicKey.count, iss, iss.count, aud, aud.count)
        guard h > 0 else { throw NativeError(code: h) }
        handle = h
    }

    deinit { _ = jose_v1_close(handle) }

    func subject(_ token: String) throws -> String? {
        guard !token.isEmpty, token.utf8.count <= JOSE_V1_MAX_BYTES else { return nil }
        let bytes = Array(token.utf8)
        let capacity = Int(JOSE_V1_MAX_BYTES)
        var output = [UInt8](repeating: 0, count: capacity)
        let n = withExtendedLifetime(self) {
            jose_v1_subject(handle, bytes, bytes.count, &output, capacity)
        }
        if n == JOSE_V1_REJECTED { return nil }
        guard n > 0, n <= capacity,
              let value = String(bytes: output.prefix(Int(n)), encoding: .utf8)
        else { throw NativeError(code: Int64(n)) }
        return value
    }
}

let key = try Data(contentsOf: URL(fileURLWithPath: "build/key"))
let verifier = try Verifier(publicKey: Array(key), issuer: "https://issuer.example", audience: "orders")
let tokens = try String(contentsOfFile: "build/tokens", encoding: .utf8).split(separator: "\n")
for (i, raw) in tokens.enumerated() {
    let subject = try verifier.subject(String(raw))
    precondition(subject == (i == 0 ? "Zoë" : nil))
}
