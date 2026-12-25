import Foundation
import SQLite3

enum Risk: String, Codable, CaseIterable {
  case low = "低风险"
  case unknown = "未知"
  case medium = "中风险"
  case high = "高风险"
  case critical = "严重风险"
  var rank: Int { Self.allCases.firstIndex(of: self)! }
  var advice: String {
    switch self {
    case .low: return "确认本人操作后可允许"
    case .unknown: return "暂不授权，先核实来源"
    case .medium: return "核实变更对象和必要性"
    case .high: return "暂停授权，核实影响"
    case .critical: return "建议在系统弹窗中取消"
    }
  }
}

struct Verdict: Codable, Equatable {
  var risk: Risk
  var title: String
  static let unknown = Verdict(risk: .unknown, title: "请求管理员权限，用途未知")

  static func analyze(_ path: String, _ args: [String], apple: Bool = false, script: String = "")
    -> Self
  {
    guard let first = args.first else {
      if ["/usr/bin/csrutil", "/usr/sbin/spctl"].contains(path) {
        return Self(risk: .high, title: "可能修改系统安全机制 · 参数未知")
      }
      if ["/bin/rm", "/bin/chmod", "/usr/sbin/chown"].contains(path) {
        return Self(risk: .high, title: "可能删除文件或修改权限 · 参数未知")
      }
      if ["/usr/bin/curl", "/usr/bin/wget"].contains(path) {
        return Self(risk: .medium, title: "可能在管理员权限下传输网络数据 · 参数未知")
      }
      if ["/usr/sbin/softwareupdate", "/usr/sbin/networksetup", "/bin/launchctl"].contains(path) {
        return Self(risk: .medium, title: "可能修改系统、网络或后台服务 · 参数未知")
      }
      return .unknown
    }
    let rest = Array(args.dropFirst())
    let content = (rest.joined(separator: " ") + "\n" + script).lowercased()
    if path == "/usr/bin/csrutil" && rest.first == "disable"
      || path == "/usr/sbin/spctl" && rest.contains("--global-disable")
      || content.matches(#"\b(csrutil\s+disable|spctl\s+--(?:master-|global-)?disable)\b"#)
      || path == "/usr/sbin/spctl" && rest.contains("--master-disable")
    {
      return Self(risk: .critical, title: "可能关闭系统安全机制")
    }
    if content.matches(
      #"(?s)\b(curl|wget)\b.*(?:\|\s*(?:/bin/)?(?:ba|z)?sh\b|;\s*(?:/bin/)?(?:ba|z)?sh\b)"#)
    {
      return Self(risk: .critical, title: "可能从网络下载脚本并直接运行")
    }
    if ["/bin/rm", "/bin/chmod", "/usr/sbin/chown"].contains(path)
      || path == "/usr/bin/security" && rest.first?.matches(#"^find-\w+-password$"#) == true
      || content.matches(#"\b(rm|chmod|chown|security\s+find-\w+-password)\s+"#)
    {
      return Self(risk: .high, title: "可能删除文件、修改权限或读取凭据")
    }
    if ["/usr/bin/curl", "/usr/bin/wget"].contains(path) {
      return Self(risk: .medium, title: "可能在管理员权限下传输网络数据")
    }
    if path == "/usr/sbin/softwareupdate"
      && !Set(rest).isDisjoint(with: ["-i", "--install", "-ia"])
    {
      return Self(risk: .medium, title: "请求安装系统更新")
    }
    if path == "/usr/sbin/networksetup" && rest.first?.hasPrefix("-set") == true
      || path == "/bin/launchctl" && ["load", "bootstrap", "enable"].contains(rest.first ?? "")
      || content.matches(#"launch(?:daemons|agents)/|networksetup\s+-set"#)
    {
      return Self(risk: .medium, title: "可能修改网络配置或后台服务")
    }
    guard apple, first == path || first == (path as NSString).lastPathComponent else {
      return .unknown
    }
    if path == "/usr/bin/sfltool", rest == ["dumpbtm"] {
      return Self(risk: .low, title: "仅读取 Mac 后台启动项列表")
    }
    if path == "/usr/sbin/softwareupdate", rest == ["-l"] || rest == ["--list"] {
      return Self(risk: .low, title: "查询可用的系统更新")
    }
    return .unknown
  }
}

struct Observation {
  let request: Request
  var path = ""
  var args = [String]()
  var owner = ""
  var chain = "未知"
  var notes = [String]()
  init(_ r: Request) {
    request = r
    guard !r.late, let p = ProcessInfoSnapshot.read(r.pid), p.start <= r.time,
      p.path == r.path
        || (r.path.hasSuffix(".app") && p.path.hasPrefix(r.path + "/Contents/MacOS/")),
      let after = ProcessInfoSnapshot.read(r.pid),
      after.start == p.start, after.path == p.path
    else {
      notes.append("进程已退出、身份不符或无权读取参数")
      if let candidate = r.owner { notes.append("疑似 \(safePath(candidate)) · 无法复核启动时间") }
      return
    }
    let argv = ProcessInfoSnapshot.arguments(r.pid)
    guard let current = ProcessInfoSnapshot.read(r.pid), current.start == p.start,
      current.path == p.path
    else {
      notes.append("参数采集期间进程退出或身份变化")
      return
    }
    path = p.path
    chain = p.chain
    if let t = r.attributionTime, t >= p.start { owner = safePath(r.owner ?? "") }
    guard let argv, let first = argv.first else {
      notes.append("无权读取参数或参数不完整")
      return
    }
    args = argv
    if first != path && first != (path as NSString).lastPathComponent {
      notes.append("argv[0] 与执行路径不同，需核实链接或解释器")
    }
    if args.joined().utf8.count > 4096 { notes.append("长命令") }
    if args.joined().contains("base64") { notes.append("疑似编码内容") }
    if isInterpreter { notes.append("解释器 · 嵌套命令、stdin、环境及已删除脚本无法完整观测") }
  }
  var isInterpreter: Bool {
    ["sh", "bash", "zsh", "osascript", "python3", "ruby", "perl"].contains(
      (path as NSString).lastPathComponent)
  }
  var scriptPath: String? {
    guard isInterpreter, args.count >= 2 else { return nil }
    let bin = (path as NSString).lastPathComponent
    let inlineFlags: Set<String>
    let valueFlags: Set<String>
    switch bin {
    case "sh", "bash", "zsh":
      inlineFlags = ["-c"]
      valueFlags = ["-o", "+o"]
    case "osascript":
      inlineFlags = ["-e"]
      valueFlags = ["-l", "-s"]
    case "python3":
      inlineFlags = ["-c", "-m"]
      valueFlags = ["-W", "-X", "-Q"]
    case "ruby", "perl":
      inlineFlags = ["-e"]
      valueFlags = ["-I", "-r", "-C"]
    default:
      inlineFlags = ["-c", "-e"]
      valueFlags = []
    }
    var i = 1
    while i < args.count {
      let arg = args[i]
      if arg == "--" {
        i += 1
        break
      }
      if inlineFlags.contains(arg) { return nil }
      if valueFlags.contains(arg) {
        i += 2
        continue
      }
      if arg.hasPrefix("-") && arg.count > 1 {
        if ["sh", "bash", "zsh"].contains(bin) && !arg.hasPrefix("--") && arg.contains("c") {
          return nil
        }
        i += 1
        continue
      }
      break
    }
    guard i < args.count, args[i].hasPrefix("/") else { return nil }
    return args[i]
  }
  var command: String {
    let secretFlags: Set<String> = [
      "-p", "--password", "--passwd", "--pass", "--token", "--secret",
      "--api-key", "--apikey", "--key", "--auth", "--cookie", "-u", "--user",
      "-h", "--header",
    ]
    var redactNext = false
    return args.enumerated().map { i, value in
      if i == 0 { return safePath(value) }
      if redactNext {
        redactNext = false
        return "‹已脱敏›"
      }
      let lower = value.lowercased()
      if secretFlags.contains(lower) {
        redactNext = true
        return value
      }
      return Self.redactArgument(value)
    }.joined(separator: " ")
  }
  static func redactArgument(_ value: String) -> String {
    var s = value
      .replacingOccurrences(of: #"/Users/[^/\s]+"#, with: "~", options: .regularExpression)
      .replacingOccurrences(of: #"[\p{Cc}\p{Cf}]"#, with: "?", options: .regularExpression)
    if let eq = s.firstIndex(of: "="),
      String(s[..<eq]).matches(
        #"(?i)(?:pass|pwd|token|secret|key|auth|cookie|cred|bearer|session|sig|dsn)"#)
    {
      return String(s[...eq]) + "‹已脱敏›"
    }
    if s.contains("://") {
      s = s.replacingOccurrences(
        of: #"(\w+://)[^/\s@]+@"#, with: "$1‹已脱敏›@", options: .regularExpression)
      s = s.replacingOccurrences(
        of: #"\?[^\s]+"#, with: "?‹已脱敏›", options: .regularExpression)
    }
    if s.matches(#"(?i)^(?:sk-|gh[pousr]_|xox[baprs]-|akia[0-9a-z]{16}|aiza[0-9a-z_-]{20,}|bearer\s+)"#) {
      return "‹已脱敏›"
    }
    if !s.contains("/"), s.count >= 24, s.matches(#"^[A-Za-z0-9+/=_-]+$"#) {
      return "‹已脱敏›"
    }
    s = s.replacingOccurrences(
      of: #"(?i)\b((?:password|passwd|token|secret|api[_-]?key|cookie|authorization)\s*[:=]\s*)\S+"#,
      with: "$1‹已脱敏›", options: .regularExpression)
    s = s.replacingOccurrences(
      of: #"(?i)\bbearer\s+\S+"#, with: "Bearer ‹已脱敏›", options: .regularExpression)
    if s.count > 240 {
      return String(s.prefix(240)) + "…‹已截断›"
    }
    return s
  }
}

struct Evidence: Codable, Identifiable {
  var id = UUID()
  var event: String
  var time = Date()
  var source: String
  var detail: String
  var verdict: Verdict?
  var app: String?
  var command: String?
  var result: String?
  var memoryKey: String?
  var script: String?
  var pid: Int32?
}

struct Record: Identifiable {
  let id: String
  var parts: [Evidence]
  var date: Date { parts[0].time }
  var app: String { parts.first?.app ?? "来源未知" }
  var command: String { parts.first?.command ?? "" }
  var pid: Int32? { parts.compactMap(\.pid).first }
  var processName: String { app.components(separatedBy: " → ").last ?? app }
  var result: String? { parts.compactMap(\.result).last }
  var local: Verdict { parts.filter { $0.source != "AI" }.compactMap(\.verdict).last ?? .unknown }
  var verdict: Verdict {
    let ai = parts.filter { $0.source == "AI" }.compactMap(\.verdict).max {
      $0.risk.rank < $1.risk.rank
    }
    if let ai, ai.risk.rank > local.risk.rank { return ai }
    return local
  }
  var memoryKey: String? { verdict.risk == .low ? parts.compactMap(\.memoryKey).last : nil }
}

struct RequestContext: Equatable {
  let isFirstSeen: Bool
  let recentCount: Int
  static let burstWindow: TimeInterval = 300
  static let burstThreshold = 3

  var isBurst: Bool { recentCount >= Self.burstThreshold }

  static func evaluate(for record: Record, in records: [Record]) -> Self {
    let windowStart = record.date.addingTimeInterval(-Self.burstWindow)
    var hasEarlier = false
    var recent = 0
    var seenSelf = false
    for item in records where item.app == record.app {
      if item.id == record.id {
        seenSelf = true
        recent += 1
        continue
      }
      if item.date <= record.date {
        hasEarlier = true
        if item.date >= windowStart {
          recent += 1
        }
      }
    }
    if !seenSelf { recent += 1 }
    return Self(isFirstSeen: !hasEarlier, recentCount: recent)
  }
}

final class Audit {
  private var db: OpaquePointer?
  private let queue = DispatchQueue(label: "AuthWatch.audit", qos: .utility)
  enum Failure: Error { case database }
  private enum BindValue {
    case text(String)
    case double(Double)
  }
  init(path: String) throws {
    guard sqlite3_open(path, &db) == SQLITE_OK else { throw Failure.database }
    if path != ":memory:" {
      try runUnsafe("PRAGMA journal_mode=WAL")
    }
    try runUnsafe("PRAGMA synchronous=NORMAL")
    try runUnsafe("PRAGMA busy_timeout=3000")
    try runUnsafe("CREATE TABLE IF NOT EXISTS evidence (event TEXT, stamp REAL, body TEXT)")
    try runUnsafe("CREATE INDEX IF NOT EXISTS event_idx ON evidence(event)")
  }
  deinit {
    let handle = db
    queue.sync { _ = sqlite3_close(handle) }
  }
  private func runUnsafe(
    _ sql: String, _ values: [BindValue] = [], row: ((Data) throws -> Void)? = nil
  ) throws {
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw Failure.database }
    defer { sqlite3_finalize(stmt) }
    for (i, value) in values.enumerated() {
      let index = Int32(i + 1)
      let status: Int32
      switch value {
      case .text(let s):
        status = sqlite3_bind_text(
          stmt, index, s, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
      case .double(let d):
        status = sqlite3_bind_double(stmt, index, d)
      }
      guard status == SQLITE_OK else { throw Failure.database }
    }
    while true {
      switch sqlite3_step(stmt) {
      case SQLITE_ROW:
        guard let bytes = sqlite3_column_blob(stmt, 0) else { throw Failure.database }
        try row?(Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 0))))
      case SQLITE_DONE: return
      default: throw Failure.database
      }
    }
  }
  func append(_ e: Evidence) throws {
    let encoded = String(decoding: try JSONEncoder().encode(e), as: UTF8.self)
    try queue.sync {
      try runUnsafe(
        "INSERT INTO evidence VALUES (?, ?, ?)",
        [.text(e.event), .double(e.time.timeIntervalSince1970), .text(encoded)])
    }
  }
  func appendAsync(_ e: Evidence, onError: @escaping (Error) -> Void) {
    queue.async {
      do {
        let encoded = String(decoding: try JSONEncoder().encode(e), as: UTF8.self)
        try self.runUnsafe(
          "INSERT INTO evidence VALUES (?, ?, ?)",
          [.text(e.event), .double(e.time.timeIntervalSince1970), .text(encoded)])
      } catch {
        onError(error)
      }
    }
  }
  func clean(before: Date) throws {
    try queue.sync {
      try runUnsafe(
        "DELETE FROM evidence WHERE event IN (SELECT event FROM evidence WHERE stamp < ?)",
        [.double(before.timeIntervalSince1970)])
    }
  }
  func cleanAsync(before: Date, onError: @escaping (Error) -> Void) {
    queue.async {
      do {
        try self.runUnsafe(
          "DELETE FROM evidence WHERE event IN (SELECT event FROM evidence WHERE stamp < ?)",
          [.double(before.timeIntervalSince1970)])
      } catch {
        onError(error)
      }
    }
  }
  func load() throws -> [Evidence] {
    try queue.sync {
      var result = [Evidence]()
      try runUnsafe("SELECT body FROM evidence ORDER BY rowid") {
        result.append(try JSONDecoder().decode(Evidence.self, from: $0))
      }
      return result
    }
  }
}
