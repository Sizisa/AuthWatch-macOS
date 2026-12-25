import AppKit
import SwiftUI

final class Monitor: ObservableObject {
  @Published var records = [Record]()
  @Published var tab = 0
  @Published var historyTarget: String?
  @Published var activeAlerts = [String]()
  @Published var status = "正在启动监听"
  @Published var failure = ""
  @Published var recentStatus = [String]()
  @Published var previews = [String: String]()
  @Published var working = Set<String>()
  @Published var endpoint: Endpoint?
  @Published var memories =
    UserDefaults.standard.dictionary(forKey: "memories") as? [String: Date] ?? [:]
  {
    didSet { UserDefaults.standard.set(memories, forKey: "memories") }
  }
  @AppStorage("days") var days = 30
  @AppStorage("autoAI") var autoAI = false
  private let stream = LogStream()
  private var audit: Audit?
  private var pendingMemoryChecks = [String: DispatchWorkItem]()
  private var expandedAlerts = Set<String>()
  var present: (String) -> Void = { _ in }
  var open: (Int) -> Void = { _ in }
  var dismiss: (String) -> Void = { _ in }
  func stop() { stream.stop() }
  var statusChanged: (String) -> Void = { _ in }
  func start() {
    if let data = UserDefaults.standard.data(forKey: "endpoint") {
      endpoint = try? JSONDecoder().decode(Endpoint.self, from: data)
    }
    do {
      let dir = URL.applicationSupportDirectory.appending(path: "AuthWatch")
      try FileManager.default.createDirectory(
        at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let db = try Audit(path: dir.appending(path: "history.sqlite").path)
      audit = db
      let before = Date().addingTimeInterval(-Double(days) * 86400)
      try db.clean(before: before)
      memories = memories.filter { $0.value > Date() }
      loadHistory(try db.load())
    } catch { failure = "审计数据库不可用，请检查文件权限或磁盘空间" }
    stream.status = { [weak self] value in
      DispatchQueue.main.async {
        guard let self else { return }
        self.status = value
        self.statusChanged(value)
        self.append(Evidence(event: "status-\(UUID())", source: "监控", detail: value))
      }
    }
    stream.receive = { [weak self] r in
      if r.result == nil || r.late {
        let o = Observation(r)
        let verdict = Verdict.analyze(o.path, o.args)
        DispatchQueue.main.async { self?.discover(o, verdict) }
        if !o.path.isEmpty {
          DispatchQueue.global(qos: .utility).async {
            let e = Self.inspect(o)
            DispatchQueue.main.async { self?.enrich(e) }
          }
        }
      }
      if let result = r.result {
        let e = Evidence(
          event: r.id, source: "authd · 终态", detail: "\(result)\n客户端 \(safePath(r.client ?? ""))",
          result: result)
        DispatchQueue.main.async {
          self?.append(e)
          self?.dismissAlert(r.id)
        }
      }
    }
    NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
    ) { [weak self] _ in
      self?.stream.restart()
    }
    Timer.scheduledTimer(withTimeInterval: 3600, repeats: true) { [weak self] _ in self?.clean() }
    stream.restart()
  }
  private func loadHistory(_ list: [Evidence]) {
    var grouped = [Record]()
    var indexByEvent = [String: Int]()
    var statuses = [String]()
    for e in list {
      if e.source == "监控" {
        statuses.append("\(e.time.formatted()) · \(e.detail)")
      } else if let i = indexByEvent[e.event] {
        grouped[i].parts.append(e)
      } else if e.app != nil {
        indexByEvent[e.event] = grouped.count
        grouped.append(Record(id: e.event, parts: [e]))
      }
    }
    records = grouped.reversed()
    recentStatus = Array(statuses.suffix(8).reversed())
  }
  func clean() {
    let before = Date().addingTimeInterval(-Double(days) * 86400)
    audit?.cleanAsync(before: before) { [weak self] _ in
      DispatchQueue.main.async { self?.failure = "历史清理失败" }
    }
    records.removeAll { $0.date < before }
    memories = memories.filter { $0.value > Date() }
  }
  func showAlert(_ id: String) {
    if !activeAlerts.contains(id) { activeAlerts.append(id) }
    present(id)
  }
  func dismissAlert(_ id: String) {
    pendingMemoryChecks.removeValue(forKey: id)?.cancel()
    expandedAlerts.remove(id)
    guard activeAlerts.contains(id) else { return }
    activeAlerts.removeAll { $0 == id }
    dismiss(id)
  }
  func setAlertExpanded(_ id: String, _ expanded: Bool) {
    if expanded { expandedAlerts.insert(id) } else { expandedAlerts.remove(id) }
  }
  private func apply(_ e: Evidence) {
    if e.source == "监控" {
      recentStatus = Array((["\(e.time.formatted()) · \(e.detail)"] + recentStatus).prefix(8))
    } else if let i = records.firstIndex(where: { $0.id == e.event }) {
      records[i].parts.append(e)
    } else if e.app != nil {
      records.insert(Record(id: e.event, parts: [e]), at: 0)
    }
  }
  private func append(_ e: Evidence) {
    apply(e)
    audit?.appendAsync(e) { [weak self] _ in
      DispatchQueue.main.async { self?.failure = "审计写入失败，本次证据可能未保存" }
    }
  }
  private func discover(_ o: Observation, _ v: Verdict) {
    let r = o.request
    let app =
      (o.owner.isEmpty ? "" : o.owner + " → ") + safePath((r.path as NSString).lastPathComponent)
    let lag = Int(Date().timeIntervalSince(r.time) * 1000)
    let detail = """
      \(r.right) · engine \(r.engine)
      请求 \(safePath(r.path)) [\(r.pid)]
      实际路径 \(safePath(o.path.isEmpty ? "无法复核" : o.path))
      责任应用 \(o.owner.isEmpty ? "未知" : o.owner) · tccd
      父进程链 \(o.chain)
      \(r.late ? "仅捕获终态" : "日志到首轮 \(lag) ms")
      \(o.notes.joined(separator: " · "))
      """
    append(
      Evidence(
        event: r.id, time: r.time, source: "authd · 发现", detail: detail, app: app,
        command: o.command, pid: r.pid))
    append(Evidence(event: r.id, source: "首轮规则", detail: v.title, verdict: v))
    if !r.late {
      if !memories.isEmpty && !o.path.isEmpty
        && Verdict.analyze(o.path, o.args, apple: true).risk == .low
      {
        let work = DispatchWorkItem { [weak self] in
          guard let self else { return }
          self.pendingMemoryChecks.removeValue(forKey: r.id)
          if let key = self.records.first(where: { $0.id == r.id })?.memoryKey,
            self.memories[key] ?? .distantPast > Date()
          {
            return
          }
          self.showAlert(r.id)
        }
        pendingMemoryChecks[r.id] = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2, execute: work)
      } else {
        showAlert(r.id)
      }
    }
    if o.path.isEmpty { automatic(r.id) }
  }
  private static func inspect(_ o: Observation) -> Evidence {
    let identity = Identity.inspect(o.path)
    let script = o.scriptPath.flatMap(Script.snapshot)
    let v = Verdict.analyze(o.path, o.args, apple: identity.apple, script: script?.text ?? "")
    var detail = "\(identity.label)\n\(identity.identifier) \(identity.version)\n\(v.title)"
    if let path = o.scriptPath, script == nil { detail += "\n仅见路径 \(safePath(path)) · 无法读取普通文件" }
    var key: String?
    if let pid = o.request.ownerPID, let time = o.request.attributionTime,
      let process = ProcessInfoSnapshot.read(pid), process.start <= time, !o.owner.isEmpty
    {
      let owner = Identity.inspect(process.path)
      detail +=
        "\n责任应用 \(safePath(process.path)) [\(pid)]\n\(owner.identifier) \(owner.version) · \(owner.label)"
      if v.risk == .low, owner.trusted, owner.identifier == o.owner,
        !owner.version.isEmpty, !owner.hash.isEmpty, !identity.hash.isEmpty,
        o.notes.isEmpty, o.scriptPath == nil, ProcessInfoSnapshot.read(pid)?.start == process.start
      {
        let values =
          [
            o.owner, owner.version, owner.hash, process.path, identity.hash, o.path,
            o.request.right,
          ] + o.args
        key = digest(Data(values.joined(separator: "\0").utf8))
      }
    }
    return Evidence(
      event: o.request.id, source: "签名与静态分析", detail: detail, verdict: v, memoryKey: key,
      script: script?.summary)
  }
  private func enrich(_ e: Evidence) {
    append(e)
    let isRemembered =
      e.memoryKey.flatMap { memories[$0] }.map { $0 > Date() } ?? false
    if let work = pendingMemoryChecks.removeValue(forKey: e.event) {
      work.cancel()
      if !isRemembered {
        showAlert(e.event)
      }
    } else if isRemembered, activeAlerts.contains(e.event), !expandedAlerts.contains(e.event) {
      dismissAlert(e.event)
    }
    automatic(e.event)
  }
  private func automatic(_ id: String) {
    if autoAI, endpoint != nil, let r = records.first(where: { $0.id == id }),
      r.local.risk == .unknown || r.parts.contains(where: { $0.script != nil })
    {
      analyze(r)
    }
  }
  func analyze(_ r: Record) {
    guard let endpoint else {
      open(1)
      return
    }
    guard working.insert(r.id).inserted else { return }
    let sig =
      r.parts.last(where: { $0.source == "签名与静态分析" })?.detail
      .components(separatedBy: "\n").first ?? "签名未核验"
    let hasScript = r.parts.contains(where: { $0.script != nil })
    let reqCtx = RequestContext.evaluate(for: r, in: records)
    var contextNote = "常规重复记录"
    if reqCtx.isFirstSeen {
      contextNote = "历史中首次请求管理员权限"
    } else if reqCtx.isBurst {
      contextNote = "短时高频请求（5 分钟内第 \(reqCtx.recentCount) 次）"
    }
    let context = """
      权限: system.privilege.admin
      来源: \(r.app)
      签名: \(sig)
      本地风险: \(r.local.risk.rawValue) (\(r.local.title))
      历史上下文: \(contextNote)
      脱敏命令: \(r.command.isEmpty ? "无参数证据" : r.command)
      脚本: \(hasScript ? "引用了本地脚本（正文未发送）" : "无本地脚本快照")
      """
    Task { @MainActor in
      defer {
        previews.removeValue(forKey: r.id)
        working.remove(r.id)
      }
      do {
        let report = try await Report.request(endpoint, context: context, key: endpoint.readKey()) {
          [weak self] text in
          self?.previews[r.id] = text
        }
        append(
          Evidence(
            event: r.id, source: "AI", detail: report.text,
            verdict: Verdict(risk: report.risk, title: "AI 提示风险 · 请核对证据")))
      } catch {
        append(
          Evidence(
            event: r.id, source: "AI",
            detail: (error as? AnalysisError)?.rawValue ?? "网络、超时或格式错误 · 保留本地判断"))
      }
    }
  }
}
