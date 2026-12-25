import SwiftUI

extension Risk {
  var tint: Color {
    switch self {
    case .low: .green
    case .unknown, .medium: .orange
    default: .red
    }
  }
  var icon: String {
    self == .low ? "checkmark" : self == .unknown ? "questionmark" : "exclamationmark"
  }
  var actionIcon: String {
    switch self {
    case .low: "checkmark.shield.fill"
    case .unknown, .medium: "hand.raised.fill"
    case .high, .critical: "exclamationmark.octagon.fill"
    }
  }
}

private struct AIReportView: View {
  let text: String
  let streaming: Bool
  let timestamp: Date?
  let fallbackRisk: Risk
  let onRetry: () -> Void
  @State private var showDetails = false

  private var sections: [Report.Section] { Report.sections(from: text) }
  private func value(for field: String) -> String? {
    sections.first(where: { $0.field == field })?.value
  }
  private var reportRisk: Risk {
    value(for: "风险").flatMap(Risk.init(rawValue:)) ?? fallbackRisk
  }
  private var impactSections: [Report.Section] {
    ["文件", "网络", "系统"].compactMap { field in
      sections.first(where: { $0.field == field })
    }
  }
  private var detailSections: [Report.Section] {
    ["合理性", "依据", "不确定项"].compactMap { field in
      sections.first(where: { $0.field == field })
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      header
      if streaming && sections.isEmpty {
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          Text(text.isEmpty ? "正在等待模型返回内容…" : text)
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
            .lineSpacing(3)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 9))
      } else if sections.isEmpty {
        errorView
      } else {
        if !streaming, let advice = value(for: "建议") {
          adviceCard(advice)
        }
        if let purpose = value(for: "目的") {
          purposeBlock(purpose)
        }
        if !impactSections.isEmpty {
          impactCard
        }
        if !detailSections.isEmpty {
          detailsDisclosure
        }
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private var header: some View {
    HStack(spacing: 6) {
      if streaming {
        ProgressView().controlSize(.mini)
        Text("解读中 · \(sections.count)/\(Report.fields.count)")
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(Color.accentColor)
      } else {
        Label("AI 解读", systemImage: "sparkles")
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Color.accentColor)
      }
      if !streaming && !sections.isEmpty {
        HStack(spacing: 4) {
          Circle().fill(reportRisk.tint).frame(width: 5, height: 5)
          Text(reportRisk.rawValue)
        }
        .font(.system(size: 10, weight: .semibold))
        .foregroundStyle(reportRisk.tint)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(reportRisk.tint.opacity(0.14), in: Capsule())
      }
      Spacer(minLength: 4)
      if let timestamp, !streaming {
        Text(timestamp, style: .time)
          .font(.system(size: 10.5))
          .monospacedDigit()
          .foregroundStyle(.secondary)
      }
      if !streaming {
        Button(action: onRetry) {
          Label("重新分析", systemImage: "arrow.clockwise")
            .font(.system(size: 10.5, weight: .medium))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(.primary.opacity(0.06), in: Capsule())
        }
        .help("重新分析")
      }
    }
  }

  private func adviceCard(_ advice: String) -> some View {
    VStack(alignment: .leading, spacing: 5) {
      Label("操作建议", systemImage: reportRisk.actionIcon)
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(reportRisk.tint)
      Text(advice)
        .font(.system(size: 12))
        .lineSpacing(3.5)
        .foregroundStyle(.primary)
        .fixedSize(horizontal: false, vertical: true)
        .textSelection(.enabled)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(10)
    .background(reportRisk.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 9))
    .overlay(
      RoundedRectangle(cornerRadius: 9).strokeBorder(reportRisk.tint.opacity(0.28), lineWidth: 1))
  }

  private func purposeBlock(_ purpose: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      Label("用途说明", systemImage: "info.circle")
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(.secondary)
      Text(purpose)
        .font(.system(size: 12))
        .lineSpacing(3.5)
        .foregroundStyle(.primary.opacity(0.92))
        .fixedSize(horizontal: false, vertical: true)
        .textSelection(.enabled)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 2)
  }

  private var impactCard: some View {
    VStack(alignment: .leading, spacing: 5) {
      Text("影响范围")
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(.secondary)
        .padding(.horizontal, 2)
      VStack(alignment: .leading, spacing: 0) {
        ForEach(Array(impactSections.enumerated()), id: \.element.id) { index, item in
          if index > 0 { Divider().opacity(0.45) }
          VStack(alignment: .leading, spacing: 3) {
            Label(item.field, systemImage: icon(for: item.field))
              .font(.system(size: 10.5, weight: .semibold))
              .foregroundStyle(tint(for: item.field))
            Text(item.value)
              .font(.system(size: 11.5))
              .lineSpacing(3)
              .foregroundStyle(.primary.opacity(0.88))
              .fixedSize(horizontal: false, vertical: true)
              .textSelection(.enabled)
          }
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.horizontal, 10)
          .padding(.vertical, 8)
        }
      }
      .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 9))
    }
  }

  private var detailsDisclosure: some View {
    VStack(alignment: .leading, spacing: 6) {
      Button {
        withAnimation(.easeInOut(duration: 0.16)) { showDetails.toggle() }
      } label: {
        HStack(spacing: 6) {
          Image(systemName: (showDetails || streaming) ? "chevron.down" : "chevron.right")
            .font(.system(size: 9.5, weight: .semibold))
            .frame(width: 10)
          Text("合理性、依据与不确定项")
            .font(.system(size: 11, weight: .medium))
          Spacer()
          Text("\(detailSections.count) 项")
            .font(.system(size: 10))
            .foregroundStyle(.tertiary)
        }
        .foregroundStyle(.secondary)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
        .contentShape(RoundedRectangle(cornerRadius: 8))
      }
      .disabled(streaming)
      if showDetails || streaming {
        VStack(alignment: .leading, spacing: 0) {
          ForEach(Array(detailSections.enumerated()), id: \.element.id) { index, item in
            if index > 0 { Divider().opacity(0.45) }
            VStack(alignment: .leading, spacing: 3) {
              Label(item.field, systemImage: icon(for: item.field))
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(tint(for: item.field))
              Text(item.value)
                .font(.system(size: 11.5))
                .lineSpacing(3)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
          }
        }
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 9))
      }
    }
  }

  private var errorView: some View {
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: "exclamationmark.triangle.fill")
        .foregroundStyle(.orange)
        .font(.system(size: 12))
        .padding(.top, 1)
      Text(text.isEmpty ? "暂无 AI 解读结果" : text)
        .font(.system(size: 11.5))
        .lineSpacing(3)
        .foregroundStyle(.primary.opacity(0.9))
        .fixedSize(horizontal: false, vertical: true)
        .textSelection(.enabled)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(10)
    .background(.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 9))
    .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(.orange.opacity(0.25), lineWidth: 1))
  }

  private func icon(for field: String) -> String {
    switch field {
    case "文件": "doc.text"
    case "网络": "network"
    case "系统": "gearshape"
    case "合理性": "checkmark.bubble"
    case "依据": "list.bullet.clipboard"
    case "不确定项": "questionmark.circle"
    default: "circle.fill"
    }
  }

  private func tint(for field: String) -> Color {
    switch field {
    case "文件": .blue
    case "网络": .cyan
    case "系统": .purple
    case "不确定项": .orange
    default: .secondary
    }
  }
}

enum CallerIcon {
  private static let imageCache: NSCache<NSString, NSImage> = {
    let cache = NSCache<NSString, NSImage>()
    cache.countLimit = 64
    return cache
  }()

  static func image(for record: Record) -> NSImage? {
    let key = "\(record.id)|\(record.parts.count)" as NSString
    if let cached = imageCache.object(forKey: key) { return cached }
    guard let url = resolveURL(for: record) else { return nil }
    let icon = NSWorkspace.shared.icon(forFile: url.path)
    imageCache.setObject(icon, forKey: key)
    return icon
  }

  static func enclosingAppPath(in text: String) -> String? {
    let pattern = #"(?:~|)/[^\n\[\]←]*?\.app(?=/|$|\s|\[)"#
    guard let range = text.range(of: pattern, options: .regularExpression) else { return nil }
    let raw = String(text[range])
    return raw.hasPrefix("~") ? (raw as NSString).expandingTildeInPath : raw
  }

  static func resolveURL(for record: Record) -> URL? {
    let fm = FileManager.default
    let ws = NSWorkspace.shared

    func existingAppURL(_ candidate: String?) -> URL? {
      guard let candidate, !candidate.isEmpty, fm.fileExists(atPath: candidate) else { return nil }
      return URL(fileURLWithPath: candidate)
    }

    // 1. Responsible app bundle ID from `owner → process`
    if let ownerID = record.app.components(separatedBy: " → ").dropLast().first,
      !ownerID.isEmpty,
      let url = ws.urlForApplication(withBundleIdentifier: ownerID)
    {
      return url
    }

    // 2. Responsible app path from static inspection (`责任应用 <path> [pid]`)
    if let sig = record.parts.last(where: { $0.source == "签名与静态分析" })?.detail {
      for line in sig.components(separatedBy: "\n") where line.hasPrefix("责任应用 ") {
        if let url = existingAppURL(enclosingAppPath(in: String(line.dropFirst(5)))) {
          return url
        }
      }
    }

    // 3. Enclosing `.app` bundle from command or discovery paths
    if let url = existingAppURL(enclosingAppPath(in: record.command)) {
      return url
    }
    if let discovery = record.parts.first(where: { $0.source == "authd · 发现" })?.detail {
      let lines = discovery.components(separatedBy: "\n")
      for prefix in ["实际路径 ", "请求 "] {
        if let line = lines.first(where: { $0.hasPrefix(prefix) }),
          let url = existingAppURL(enclosingAppPath(in: String(line.dropFirst(prefix.count))))
        {
          return url
        }
      }
      // 4. First `.app` bundle found in parent process chain
      if let chainLine = lines.first(where: { $0.hasPrefix("父进程链 ") }) {
        for segment in chainLine.dropFirst(5).components(separatedBy: " ← ") {
          if let url = existingAppURL(enclosingAppPath(in: segment)) {
            return url
          }
        }
      }
    }

    // 5. Signed bundle identifier from static inspection (2nd line: `<bundleID> <version>`)
    if let sig = record.parts.last(where: { $0.source == "签名与静态分析" })?.detail {
      let lines = sig.components(separatedBy: "\n")
      if lines.count >= 2,
        let bundleID = lines[1].split(separator: " ").first.map(String.init),
        bundleID.contains("."),
        let url = ws.urlForApplication(withBundleIdentifier: bundleID)
      {
        return url
      }
    }

    // 6. Fallback by `.app` display name in standard Applications folders
    let name = record.processName
    if name.hasSuffix(".app") {
      let dirs = [
        "/Applications",
        "/System/Applications",
        ("~/Applications" as NSString).expandingTildeInPath,
      ]
      for dir in dirs {
        if let url = existingAppURL((dir as NSString).appendingPathComponent(name)) {
          return url
        }
      }
    }

    return nil
  }
}

struct Card: View {
  @ObservedObject var monitor: Monitor
  let record: Record
  var floating = false
  @State private var expanded = false
  @State private var copied = false
  @State private var showScript = false
  @State private var ai = false
  @State private var didAutoOpenAI = false
  @State private var callerImage: NSImage?
  private var isWorking: Bool { monitor.working.contains(record.id) }
  private var hasAI: Bool { record.parts.contains(where: { $0.source == "AI" }) }
  private var streaming: Bool { ai && isWorking }
  private var risk: Risk { record.verdict.risk }
  private var requestContext: RequestContext {
    RequestContext.evaluate(for: record, in: monitor.records)
  }
  private func autoOpenAIIfNeeded() {
    guard floating, monitor.autoAI, !didAutoOpenAI, !expanded, isWorking || hasAI else { return }
    didAutoOpenAI = true
    ai = true
    monitor.setAlertExpanded(record.id, true)
  }
  private var alertBadge: String? {
    guard floating else { return nil }
    let total = monitor.activeAlerts.count
    let pidText = record.pid.map { " [\($0)]" } ?? ""
    if total > 1, let idx = monitor.activeAlerts.firstIndex(of: record.id) {
      return "#\(idx + 1)/\(total) · \(record.processName)\(pidText)"
    }
    return "\(record.processName)\(pidText)"
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      topBar
      headerSummary
      contextBadges
      commandBox
      if expanded || ai {
        if floating {
          ScrollView {
            drawerContent
          }
          .defaultScrollAnchor(streaming ? .bottom : .top, for: .sizeChanges)
          .defaultScrollAnchor(streaming ? .bottom : .top, for: .initialOffset)
          .frame(height: 240)
        } else {
          drawerContent
        }
      }
      footerBar
    }
    .buttonStyle(CompactActionStyle())
    .padding(.horizontal, 14)
    .padding(.vertical, 12)
    .frame(width: floating ? 344 : nil)
    .frame(minWidth: floating ? nil : 344, maxWidth: floating ? nil : 440)
    .background {
      if floating {
        RoundedRectangle(cornerRadius: 16, style: .continuous).fill(.regularMaterial)
      } else {
        RoundedRectangle(cornerRadius: 16, style: .continuous).fill(
          Color(nsColor: .controlBackgroundColor))
      }
    }
    .overlay(
      RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(
        risk.rank >= Risk.high.rank ? .red.opacity(0.5) : .primary.opacity(0.12))
    )
    .onAppear {
      callerImage = CallerIcon.image(for: record)
      autoOpenAIIfNeeded()
    }
    .onChange(of: record.parts.count) {
      if callerImage == nil { callerImage = CallerIcon.image(for: record) }
      autoOpenAIIfNeeded()
    }
    .onChange(of: isWorking) {
      autoOpenAIIfNeeded()
    }
  }

  private var topBar: some View {
    HStack(spacing: 3) {
      Label("AuthWatch", systemImage: "shield.lefthalf.filled").fontWeight(.semibold)
      if let badge = alertBadge {
        Text(badge).lineLimit(1).truncationMode(.middle).help(badge).padding(.horizontal, 6)
          .padding(.vertical, 2)
          .background(.primary.opacity(0.08), in: Capsule())
      }
      Spacer()
      Text(record.date, style: .time).monospacedDigit().fixedSize()
      if floating {
        Button {
          monitor.historyTarget = record.id
          monitor.open(0)
        } label: {
          Image(systemName: "clock")
        }.accessibilityLabel("在历史记录中查看此请求").help("在历史记录中查看此请求")
      }
      Button {
        monitor.open(1)
      } label: {
        Image(systemName: "slider.horizontal.3")
      }.accessibilityLabel("设置").help("设置")
      if floating {
        Button {
          monitor.dismissAlert(record.id)
        } label: {
          Image(systemName: "xmark")
        }.buttonStyle(CompactActionStyle(tint: .red)).accessibilityLabel("关闭提示").help("关闭提示")
      }
    }
    .foregroundStyle(.secondary)
    .font(.system(size: 11))
  }

  private var headerSummary: some View {
    HStack(spacing: 13) {
      Group {
        if let image = callerImage {
          Image(nsImage: image).resizable()
        } else {
          Image(systemName: "terminal").font(.system(size: 23, weight: .medium)).foregroundStyle(
            .white
          )
          .frame(width: 50, height: 50)
          .background(
            LinearGradient(
              colors: [Color(white: 0.34), Color(white: 0.18)], startPoint: .top,
              endPoint: .bottom), in: RoundedRectangle(cornerRadius: 12))
        }
      }.frame(width: 50, height: 50)
        .overlay(alignment: .bottomTrailing) {
          Image(systemName: risk.icon).font(.system(size: 11, weight: .heavy)).foregroundStyle(
            .white
          )
          .frame(width: 22, height: 22).background(risk.tint.gradient, in: Circle())
          .overlay(Circle().stroke(.background, lineWidth: 2)).offset(x: 3, y: 3)
        }
      VStack(alignment: .leading, spacing: 4) {
        HStack(spacing: 5) {
          Circle().frame(width: 6, height: 6)
          Text(risk == .unknown ? "谨慎确认 · 用途未知" : "\(risk.advice) · \(risk.rawValue)")
        }.font(.system(size: 11, weight: .semibold)).foregroundStyle(risk.tint)
        Text(record.verdict.title).font(.system(size: 15.5, weight: .semibold)).fixedSize(
          horizontal: false, vertical: true)
        Text(
          record.app
            + (record.parts.last(where: { $0.source == "签名与静态分析" }).map {
              " · " + String($0.detail.prefix(while: { $0 != "·" && $0 != "\n" }))
            } ?? "")
        ).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
      }
    }
  }

  @ViewBuilder
  private var contextBadges: some View {
    let ctx = requestContext
    if ctx.isFirstSeen || ctx.isBurst {
      HStack(spacing: 6) {
        if ctx.isFirstSeen {
          Label("首次请求管理员权限", systemImage: "flag.fill")
            .font(.system(size: 10.5, weight: .semibold))
            .foregroundStyle(Color.indigo)
            .padding(.horizontal, 8)
            .padding(.vertical, 3.5)
            .background(Color.indigo.opacity(0.13), in: Capsule())
            .overlay(Capsule().strokeBorder(Color.indigo.opacity(0.25), lineWidth: 0.75))
            .help("当前审计历史中，此应用首次请求管理员权限")
        }
        if ctx.isBurst {
          let burstColor: Color = ctx.recentCount >= 5 ? .red : .orange
          Label("高频 · 5 分钟内第 \(ctx.recentCount) 次", systemImage: "flame.fill")
            .font(.system(size: 10.5, weight: .semibold))
            .foregroundStyle(burstColor)
            .padding(.horizontal, 8)
            .padding(.vertical, 3.5)
            .background(burstColor.opacity(0.13), in: Capsule())
            .overlay(Capsule().strokeBorder(burstColor.opacity(0.28), lineWidth: 0.75))
            .help("该应用在 5 分钟内连续多次请求管理员权限，请警惕重复诱导弹窗")
        }
      }
    }
  }

  private var commandBox: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        if record.command.isEmpty {
          Text("仅捕获到管理员权限申请，实际参数未知。").foregroundStyle(.secondary)
        } else {
          Text(record.command).font(.system(size: 11.5, design: .monospaced)).lineLimit(
            !floating && expanded ? nil : 3
          )
          .textSelection(.enabled)
        }
        Spacer(minLength: 0)
        if !record.command.isEmpty {
          Button {
            NSPasteboard.general.clearContents()
            copied = NSPasteboard.general.setString(record.command, forType: .string)
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
          } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
          }
          .foregroundStyle(copied ? Color.green : Color.secondary)
          .accessibilityLabel(copied ? "已复制" : "复制脱敏命令")
          .help(copied ? "已复制" : "复制脱敏命令")
        }
      }
      if let script = record.parts.compactMap(\.script).last {
        Divider()
        Button {
          showScript.toggle()
          if floating { monitor.setAlertExpanded(record.id, expanded || ai || showScript) }
        } label: {
          HStack {
            Label("脚本快照摘要", systemImage: showScript ? "chevron.down" : "chevron.right")
            Spacer()
          }.padding(.horizontal, 4)
        }.help(showScript ? "收起脚本摘要" : "查看脚本快照摘要")
        if showScript { Text(script).textSelection(.enabled) }
      }
    }.font(.caption).frame(minHeight: 26).padding(10).background(
      .primary.opacity(0.055), in: RoundedRectangle(cornerRadius: 9))
  }

  private var footerBar: some View {
    HStack(spacing: 8) {
      Button {
        expanded.toggle()
        ai = false
        if floating { monitor.setAlertExpanded(record.id, expanded || ai || showScript) }
      } label: {
        Label("详情", systemImage: expanded ? "chevron.down" : "chevron.right")
          .padding(.horizontal, 7)
          .padding(.vertical, 4)
          .background(
            Color.primary.opacity(expanded ? 0.09 : 0), in: RoundedRectangle(cornerRadius: 6))
      }
      .help(expanded ? "收起详情" : "查看证据和调用链")
      Button {
        if monitor.endpoint == nil {
          monitor.open(1)
          return
        }
        ai.toggle()
        expanded = false
        if floating { monitor.setAlertExpanded(record.id, expanded || ai || showScript) }
        if ai && !hasAI && !isWorking { monitor.analyze(record) }
      } label: {
        HStack(spacing: 4) {
          if isWorking {
            ProgressView().controlSize(.mini)
            Text("解读中…")
          } else {
            Image(systemName: "sparkles")
            Text("AI 解读")
            if hasAI && !ai {
              Circle()
                .fill(Color.accentColor)
                .frame(width: 5, height: 5)
            }
          }
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 4)
        .background(
          ai ? Color.accentColor.opacity(0.14) : .clear, in: RoundedRectangle(cornerRadius: 6))
      }.foregroundStyle(Color.accentColor)
        .help(
          monitor.endpoint == nil
            ? "前往设置配置 AI"
            : isWorking ? "正在生成 AI 解读" : ai ? "收起 AI 解读" : hasAI ? "查看已有 AI 解读" : "开始 AI 解读"
        )
      Spacer(minLength: 0)
      Text(record.result ?? (floating ? "请在系统弹窗中操作" : "授权结果未知")).foregroundStyle(.secondary)
        .lineLimit(2)
    }.font(.system(size: 11))
  }

  @ViewBuilder
  private var drawerContent: some View {
    if ai {
      let latestAI = record.parts.last(where: { $0.source == "AI" })
      AIReportView(
        text: streaming ? (monitor.previews[record.id] ?? "") : (latestAI?.detail ?? ""),
        streaming: streaming,
        timestamp: latestAI?.time,
        fallbackRisk: latestAI?.verdict?.risk ?? risk,
        onRetry: { monitor.analyze(record) }
      )
    } else {
      VStack(alignment: .leading, spacing: 8) {
        ForEach(record.parts) { part in
          HStack {
            Text(part.source).bold()
            Spacer()
            Text(part.time, style: .time).foregroundStyle(.secondary)
          }
          Text(part.detail)
            .lineSpacing(2.5)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
          Divider()
        }
        if let key = record.memoryKey {
          if let until = monitor.memories[key], until > Date() {
            Button("撤销记忆 · 至 \(until.formatted())") {
              monitor.memories.removeValue(forKey: key)
            }
          } else {
            Menu("不再提示此只读命令") {
              ForEach([1, 7, 30], id: \.self) { n in
                Button("\(n) 天") {
                  monitor.memories[key] = Date().addingTimeInterval(Double(n) * 86400)
                }
              }
            }.actionFeedback()
          }
        }
      }
      .font(.caption)
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }
}

struct FloatingCard: View {
  @ObservedObject var monitor: Monitor
  let id: String
  let resize: (CGSize) -> Void
  var body: some View {
    if let r = monitor.records.first(where: { $0.id == id }) {
      Card(monitor: monitor, record: r, floating: true).id(id).fixedSize()
        .onGeometryChange(for: CGSize.self) {
          $0.size
        } action: {
          resize($0)
        }
    }
  }
}
