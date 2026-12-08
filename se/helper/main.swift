// zulip-seal-se: the Secure Enclave helper of github.com/kfet/zulip-seal/se.
//
// It reads ONE JSON request line on stdin and writes one JSON answer:
//
//   {"cmd":"create-ec"}                      -> {"ok":true,"handle":H,"data":P}
//   {"cmd":"ecdh","handle":H,"data":Q}       -> {"ok":true,"data":Z}
//   {"cmd":"create-kem"}                     -> {"ok":true,"handle":H,"data":EK}
//   {"cmd":"decap","handle":H,"data":CT}     -> {"ok":true,"data":SS}
//
// All binary values are base64url without padding. H is a CryptoKit
// dataRepresentation: a Secure Enclave key handle that opens on this Mac
// only. P is an uncompressed P-256 point (65 bytes), Q a peer point, Z
// the 32-byte ECDH x-coordinate, EK an ML-KEM-768 encapsulation key, CT
// a ciphertext, SS the 32-byte shared key.
//
// create-kem answers {"ok":false} when the running macOS has no
// SecureEnclave.MLKEM768 (macOS 26 and later). The Go side then seals
// the ML-KEM seed to the P-256 key instead.
//
// Keys are made with kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly and
// .privateKeyUsage: bound to this Mac, usable by a service after the
// first unlock, with no Touch ID or password prompt.
//
// Build: swiftc -O main.swift -o zulip-seal-se   (Xcode 26 / Swift 6.2
// for the Secure Enclave ML-KEM code; an older compiler builds the
// helper without it.)

import CryptoKit
import Foundation
import Security

struct Request: Decodable {
    let cmd: String
    let handle: String?
    let data: String?
}

struct Response: Encodable {
    var ok: Bool
    var handle: String?
    var data: String?
    var error: String?
}

enum HelperError: Error, CustomStringConvertible {
    case message(String)
    var description: String {
        switch self {
        case .message(let s): return s
        }
    }
}

func b64(_ d: Data) -> String {
    d.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func unb64(_ s: String?) throws -> Data {
    guard var t = s else { throw HelperError.message("missing value") }
    t = t.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while t.count % 4 != 0 { t += "=" }
    guard let d = Data(base64Encoded: t) else { throw HelperError.message("bad base64") }
    return d
}

func accessControl() throws -> SecAccessControl {
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &err)
    else {
        throw HelperError.message("access control: \(String(describing: err?.takeRetainedValue()))")
    }
    return ac
}

func handle(_ req: Request) throws -> Response {
    guard SecureEnclave.isAvailable else { throw HelperError.message("no Secure Enclave on this Mac") }
    switch req.cmd {
    case "create-ec":
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: try accessControl())
        return Response(ok: true, handle: b64(k.dataRepresentation), data: b64(k.publicKey.x963Representation))
    case "ecdh":
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: try unb64(req.handle))
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: try unb64(req.data))
        let ss = try k.sharedSecretFromKeyAgreement(with: peer)
        return Response(ok: true, data: b64(ss.withUnsafeBytes { Data($0) }))
    case "create-kem":
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            let k = try SecureEnclave.MLKEM768.PrivateKey(accessControl: try accessControl())
            return Response(ok: true, handle: b64(k.dataRepresentation), data: b64(k.publicKey.rawRepresentation))
        }
        #endif
        throw HelperError.message("SecureEnclave.MLKEM768 needs macOS 26 and a helper built with Xcode 26")
    case "decap":
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            let k = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: try unb64(req.handle))
            let ss = try k.decapsulate(try unb64(req.data))
            return Response(ok: true, data: b64(ss.withUnsafeBytes { Data($0) }))
        }
        #endif
        throw HelperError.message("SecureEnclave.MLKEM768 needs macOS 26")
    default:
        throw HelperError.message("unknown command \(req.cmd)")
    }
}

var resp: Response
do {
    guard let line = readLine(strippingNewline: true), let d = line.data(using: .utf8) else {
        throw HelperError.message("no request")
    }
    resp = try handle(try JSONDecoder().decode(Request.self, from: d))
} catch {
    resp = Response(ok: false, error: "\(error)")
}
let out = try! JSONEncoder().encode(resp)
FileHandle.standardOutput.write(out)
