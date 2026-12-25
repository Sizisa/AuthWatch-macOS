import Foundation

extension String {
  func groups(_ pattern: String) -> [String]? {
    guard let regex = try? NSRegularExpression(pattern: pattern),
      let match = regex.firstMatch(in: self, range: NSRange(startIndex..., in: self))
    else { return nil }
    return (1..<match.numberOfRanges).map {
      Range(match.range(at: $0), in: self).map { String(self[$0]) } ?? ""
    }
  }
  func matches(_ pattern: String) -> Bool { range(of: pattern, options: .regularExpression) != nil }
}

struct LogLine: Decodable {
  var processImagePath: String
  var processID: Int
  var timestamp: String
  var eventMessage: String
  var subsystem: String?
}

struct Request {
  var id: String
  var time: Date
  var pid: Int32
  var path: String
  var engine: String
  var right: String
  var result: String?
  var client: String?
  var owner: String?
  var attributionTime: Date?
  var ownerPID: Int32?
  var late = false
}

struct Correlator {
  var rights: Set<String> = ["system.privilege.admin"]
  private var pending = [String: Request]()
  private var owners = [Int32: (Date, String, String, Int32)]()
  private var finished = [String: Date]()
  private let formatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSSSSSZ"
    return f
  }()
  mutating func consume(_ line: LogLine) -> [Request] {
    let m = line.eventMessage
    guard let time = formatter.date(from: line.timestamp) else { return [] }
    owners = owners.filter { time.timeIntervalSince($0.value.0) < 30 }
    if line.processImagePath == "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
      line.subsystem == "com.apple.TCC"
    {
      if let a = m.groups(
        #"^AUTHREQ_ATTRIBUTION: .*?responsible=\{TCCDProcess: identifier=([\w.-]+), pid=(\d+),[^}]+\}, (?:requesting|accessing)=\{TCCDProcess: identifier=[^,]+, pid=(\d+),[^}]*binary_path=([^}]+)\}"#
      ),
        let pid = Int32(a[2]), let ownerPID = Int32(a[1])
      {
        owners[pid] = (time, a[0], a[3], ownerPID)
      }
      return []
    }
    guard
      line.processImagePath
        == "/System/Library/Frameworks/Security.framework/Versions/A/XPCServices/authd.xpc/Contents/MacOS/authd",
      line.subsystem == "com.apple.Authorization"
    else { return [] }
    pending = pending.filter { time.timeIntervalSince($0.value.time) < 600 }
    finished = finished.filter { time.timeIntervalSince($0.value) < 600 }
    var requests = [Request]()
    func key(_ engine: String, _ right: String, _ pid: Int32) -> String {
      "\(line.processID)/\(engine)/\(right)/\(pid)"
    }
    if let a = m.groups(
      #"(?s)^Process (.+?) \(PID (\d+)\) evaluates \d+ rights? with flags \w+ \(engine (\d+), token \d+\): \((.*?)\)$"#
    ),
      let pid = Int32(a[1])
    {
      for right in rights where a[3].components(separatedBy: "\"").contains(right) {
        let k = key(a[2], right, pid)
        guard pending[k] == nil, finished[k] == nil else { continue }
        var r = Request(
          id: UUID().uuidString, time: time, pid: pid, path: a[0], engine: a[2], right: right)
        if let (t, owner, path, ownerPID) = owners[pid], path == r.path, t <= time {
          r.owner = owner
          r.attributionTime = t
          r.ownerPID = ownerPID
        }
        pending[k] = r
        requests.append(r)
      }
    } else if let a = m.groups(
      #"^(Succeeded authorizing|Failed to authorize) right '([^']+)' by client '(.+?)' \[(\d+)\] for authorization created by '(.+?)' \[(\d+)\] \([^)]+\)(?: \((-?\d+)\))? \(engine (\d+)\)$"#
    ),
      rights.contains(a[1]), let pid = Int32(a[5])
    {
      let k = key(a[7], a[1], pid)
      guard finished[k] == nil else { return [] }
      let existing = pending[k] ?? pending[key(a[7], a[1], Int32(a[3]) ?? -1)]
      let match = existing.flatMap { r in
        r.time <= time
          && (r.path == a[4] && r.pid == pid || r.path == a[2] && String(r.pid) == a[3]) ? r : nil
      }
      var r =
        match
        ?? Request(
          id: UUID().uuidString, time: time, pid: pid, path: a[4], engine: a[7], right: a[1],
          late: true)
      r.result =
        a[0].hasPrefix("Succeeded")
        ? "授权成功 · 执行未知" : a[6] == "-60006" ? "已取消 (-60006)" : "授权失败 \(a[6]) · 原因未知"
      r.client = "\(a[2]) [\(a[3])] · 创建者 \(a[4]) [\(pid)]"
      pending.removeValue(forKey: key(a[7], a[1], r.pid))
      finished[k] = time
      requests.append(r)
    }
    return requests
  }
}

final class LogStream {
  private let queue = DispatchQueue(label: "AuthWatch.log", qos: .userInitiated)
  private var process: Process?
  private var stopped = false
  private var tracker = Correlator()
  var status: (String) -> Void = { _ in }
  var receive: (Request) -> Void = { _ in }
  func stop() {
    queue.sync {
      stopped = true
      if let process, process.isRunning { process.terminate() }
      process = nil
    }
  }
  func restart() {
    queue.async {
      self.stopped = false
      if let p = self.process, p.isRunning {
        p.terminate()
      } else if self.process == nil {
        self.start()
      }
    }
  }
  private func start() {
    guard !stopped, process == nil else { return }
    let p = Process()
    let stdoutPipe = Pipe()
    let stderrPipe = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
    p.arguments = [
      "stream", "--level", "info", "--style", "ndjson", "--predicate",
      #"(process == "authd" AND subsystem == "com.apple.Authorization" AND (eventMessage CONTAINS "evaluates" OR eventMessage CONTAINS "right '")) OR (process == "tccd" AND eventMessage BEGINSWITH "AUTHREQ_ATTRIBUTION:") OR type == lossEvent"#,
    ]
    p.standardOutput = stdoutPipe
    p.standardError = stderrPipe
    do {
      try p.run()
      process = p
      status("监听中 · 等待授权日志")
    } catch {
      reconnect()
      return
    }
    DispatchQueue.global(qos: .utility).async {
      var errBuf = Data()
      while true {
        let chunk = stderrPipe.fileHandleForReading.availableData
        if chunk.isEmpty { break }
        errBuf.append(chunk)
        while let end = errBuf.firstIndex(of: 10) {
          let text = String(decoding: errBuf[..<end], as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
          errBuf.removeSubrange(...end)
          if !text.isEmpty && !text.hasPrefix("Filtering") {
            self.status("日志流告警 · 证据可能不完整")
          }
        }
      }
    }
    DispatchQueue.global(qos: .userInitiated).async {
      var buffer = Data()
      let decoder = JSONDecoder()
      while true {
        let chunk = stdoutPipe.fileHandleForReading.availableData
        if chunk.isEmpty { break }
        buffer.append(chunk)
        while let end = buffer.firstIndex(of: 10) {
          let data = Data(buffer[..<end])
          buffer.removeSubrange(...end)
          if data.range(of: Data("\"lossEvent\"".utf8)) != nil {
            self.status("系统报告日志丢失 · 证据可能不完整")
          } else if let line = try? decoder.decode(LogLine.self, from: data) {
            self.queue.async {
              let requests = self.tracker.consume(line)
              if requests.isEmpty && line.eventMessage.contains("evaluates")
                && line.eventMessage.contains("<private>")
              {
                self.status("授权字段隐藏 · 证据可能不完整")
              }
              for request in requests { self.receive(request) }
            }
          } else if !data.isEmpty && !String(decoding: data, as: UTF8.self).hasPrefix("Filtering") {
            self.status("日志丢失或格式异常 · 证据可能不完整")
          }
        }
      }
      p.waitUntilExit()
      self.queue.async { self.reconnect() }
    }
  }
  private func reconnect() {
    process = nil
    guard !stopped else { return }
    status("日志流中断 · 3 秒后重连")
    queue.asyncAfter(deadline: .now() + 3) { self.start() }
  }
}
