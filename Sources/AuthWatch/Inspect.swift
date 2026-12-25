import CryptoKit
import Foundation
import Security

func digest(_ data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

struct ProcessInfoSnapshot {
  var path: String
  var start: Date
  var parent: Int32
  static func read(_ pid: Int32) -> Self? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout.size(ofValue: info))
    var path = [CChar](repeating: 0, count: 4096)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
      proc_pidpath(pid, &path, UInt32(path.count)) > 0
    else { return nil }
    return Self(
      path: String(cString: path),
      start: Date(
        timeIntervalSince1970:
          Double(info.pbi_start_tvsec) + Double(info.pbi_start_tvusec) / 1e6),
      parent: Int32(info.pbi_ppid))
  }

  static func arguments(_ pid: Int32) -> [String]? {
    var mib = [CTL_KERN, KERN_PROCARGS2, pid]
    var length = Int(sysconf(_SC_ARG_MAX))
    guard length > 4 else { return nil }
    var bytes = [UInt8](repeating: 0, count: length)
    guard sysctl(&mib, 3, &bytes, &length, nil, 0) == 0, length > 4 else { return nil }
    let count = Int(bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    guard count > 0, count <= length, let end = bytes[4..<length].firstIndex(of: 0) else {
      return nil
    }
    var i = end
    while i < length && bytes[i] == 0 { i += 1 }
    var args = [String]()
    for _ in 0..<count {
      guard i < length, let j = bytes[i..<length].firstIndex(of: 0),
        let arg = String(bytes: bytes[i..<j], encoding: .utf8)
      else { return nil }
      args.append(arg)
      i = j + 1
    }
    return args
  }

  var chain: String {
    var current = self
    var parts = [String]()
    for _ in 0..<8 where current.parent > 0 {
      let pid = current.parent
      guard let p = Self.read(pid), p.start <= current.start else {
        parts.append("未知")
        break
      }
      parts.append("\(safePath(p.path)) [\(pid)]")
      current = p
    }
    return parts.isEmpty ? "未知" : parts.joined(separator: " ← ")
  }
}

func safePath(_ path: String) -> String {
  path.replacingOccurrences(of: #"/Users/[^/]+"#, with: "~", options: .regularExpression)
    .replacingOccurrences(
      of: #"(?i)(?:\w+://|password|passwd|token|secret|key=|cookie|bearer|[\w+_-]{28,})\S*"#,
      with: "•••", options: .regularExpression
    )
    .replacingOccurrences(of: #"[\p{Cc}\p{Cf}]"#, with: "?", options: .regularExpression)
}

struct Identity {
  var label: String
  var apple = false
  var hash = ""
  var version = ""
  var identifier = ""
  var trusted = false
  private final class Entry {
    let value: Identity
    init(_ value: Identity) { self.value = value }
  }
  private static let cache: NSCache<NSString, Entry> = {
    let cache = NSCache<NSString, Entry>()
    cache.countLimit = 96
    return cache
  }()
  static func inspect(_ path: String) -> Self {
    var code: SecStaticCode?
    let flags = SecCSFlags(rawValue: 0)
    let unknown = Self(label: "无法核验")
    guard path.hasPrefix("/"),
      SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, flags, &code) == 0,
      let code
    else { return unknown }
    var info: CFDictionary?
    var req: SecRequirement?
    let options = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSContentInformation)
    let status = SecCodeCopySigningInformation(code, options, &info)
    if status == errSecCSUnsigned { return Self(label: "未签名") }
    guard status == 0, let dict = info as? [String: Any] else { return unknown }
    let hash = (dict[kSecCodeInfoUnique as String] as? Data)?.base64EncodedString() ?? ""
    var st = stat()
    guard stat(path, &st) == 0 else { return unknown }
    let key =
      "\(path):\(st.st_ino):\(st.st_mtimespec.tv_sec):\(st.st_mtimespec.tv_nsec):\(st.st_size):\(hash)"
      as NSString
    if !hash.isEmpty, let cached = cache.object(forKey: key) { return cached.value }
    let result = SecStaticCodeCheckValidity(code, flags, nil)
    if result == errSecCSUnsigned { return Self(label: "未签名") }
    guard result == 0 else { return Self(label: "签名核验失败 (\(result))") }
    let apple =
      SecRequirementCreateWithString("anchor apple" as CFString, flags, &req) == 0 && req != nil
      && SecStaticCodeCheckValidity(code, flags, req) == 0
    let id = dict[kSecCodeInfoIdentifier as String] as? String ?? ""
    let team = dict[kSecCodeInfoTeamIdentifier as String] as? String ?? "未知"
    let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
    let signer = certs.first.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "无证书"
    let adhoc =
      certs.isEmpty
      || certs.first.map {
        SecCertificateCopyNormalizedIssuerSequence($0)
          == SecCertificateCopyNormalizedSubjectSequence($0)
      } == true
    var developer: SecRequirement?
    let trusted =
      SecRequirementCreateWithString("anchor apple generic" as CFString, flags, &developer) == 0
      && developer != nil && SecStaticCodeCheckValidity(code, flags, developer) == 0
    let ticket = dict[kSecCodeInfoStapledNotarizationTicket as String] != nil
    let label: String
    if apple {
      label = "Apple 系统签名"
    } else if adhoc {
      label = "自签名或临时签名"
    } else if !trusted {
      label = "已签名 · 证书链不受信任"
    } else {
      label = ticket ? "已签名 · 含票据，公证未确认" : "已签名 · 公证未确认"
    }
    let version =
      (dict[kSecCodeInfoPList as String] as? [String: Any])?["CFBundleVersion"] as? String ?? ""
    let value = Self(
      label: label + " · \(safePath(signer)) · Team \(safePath(team))", apple: apple,
      hash: hash, version: safePath(version), identifier: safePath(id), trusted: trusted && !adhoc)
    if !hash.isEmpty { cache.setObject(Entry(value), forKey: key) }
    return value
  }
}

struct Script {
  var text: String
  var summary: String
  static func snapshot(_ path: String) -> Self? {
    guard path.hasPrefix("/") else { return nil }
    let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var s = stat()
    guard fstat(fd, &s) == 0, s.st_mode & S_IFMT == S_IFREG else { return nil }
    var buffer = [UInt8](repeating: 0, count: 65537)
    let n = read(fd, &buffer, buffer.count)
    guard n >= 0 else { return nil }
    let data = Data(buffer.prefix(min(n, 65536)))
    let text = String(decoding: data, as: UTF8.self)
    let complete = n <= 65536 && n == s.st_size && String(data: data, encoding: .utf8) != nil
    let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    return Self(
      text: text,
      summary:
        "\(safePath(path)) → \(safePath(real))\n\(text.split(separator: "\n", omittingEmptySubsequences: false).count - (text.hasSuffix("\n") || text.isEmpty ? 1 : 0)) 行 · \(complete ? "完整" : "截断或编码异常") · 已静态分析，不能证明最终执行内容\nSHA256 \(digest(data))"
    )
  }
}
