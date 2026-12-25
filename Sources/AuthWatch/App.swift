import SwiftUI

@main
struct AuthWatchApp: App {
  @NSApplicationDelegateAdaptor(Delegate.self) var delegate
  var body: some Scene {
    Settings { EmptyView() }
  }
}

// A window disappearing only closes the UI. Authorization status still comes from authd.
struct PromptLifetime {
  private var observed: String?
  private var missing = 0

  mutating func update(alerts: [String], promptCount: Int?) -> String? {
    guard alerts.count == 1, let id = alerts.first else {
      self = Self()
      return nil
    }
    if observed != id { self = Self() }
    guard let promptCount else {
      missing = 0
      return nil
    }
    if promptCount > 0 {
      observed = promptCount == 1 ? id : nil
      missing = 0
    } else if observed == id {
      missing += 1
      if missing >= 2 {
        self = Self()
        return id
      }
    }
    return nil
  }
}

enum SecurityPromptLocator {
  static func frames() -> [NSRect]? {
    guard
      let list = CGWindowListCopyWindowInfo(
        [.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]],
      let primaryHeight = NSScreen.screens.first?.frame.height
    else { return nil }
    var results = [NSRect]()
    for info in list {
      guard let owner = info[kCGWindowOwnerName as String] as? String,
        owner == "SecurityAgent",
        let boundsDict = info[kCGWindowBounds as String] as? NSDictionary,
        let rect = CGRect(dictionaryRepresentation: boundsDict),
        rect.width >= 200, rect.height >= 120
      else { continue }
      let appKitRect = NSRect(
        x: rect.minX,
        y: primaryHeight - rect.maxY,
        width: rect.width,
        height: rect.height
      )
      results.append(appKitRect)
    }
    return results.sorted {
      if abs($0.maxY - $1.maxY) > 10 { return $0.maxY > $1.maxY }
      return $0.minX < $1.minX
    }
  }

  static func place(
    size: CGSize, index: Int, prompts: [NSRect], occupied: [NSRect], fallbackScreen: NSRect
  ) -> NSRect {
    let gap: CGFloat = 12
    var candidate: NSRect
    var bounds = fallbackScreen
    if !prompts.isEmpty {
      let prompt = prompts[min(index, prompts.count - 1)]
      if let screen = NSScreen.screens.first(where: { $0.frame.intersects(prompt) }) {
        bounds = screen.visibleFrame
      }
      let rightX = prompt.maxX + gap
      let leftX = prompt.minX - size.width - gap
      let x: CGFloat
      if rightX + size.width <= bounds.maxX - 8 {
        x = rightX
      } else if leftX >= bounds.minX + 8 {
        x = leftX
      } else {
        x = max(bounds.minX + 8, min(bounds.maxX - size.width - 8, rightX))
      }
      let y = max(bounds.minY + 8, min(bounds.maxY - size.height - 8, prompt.maxY - size.height))
      candidate = NSRect(x: x, y: y, width: size.width, height: size.height)
    } else {
      candidate = NSRect(
        x: bounds.maxX - size.width - 16,
        y: bounds.maxY - size.height - 12,
        width: size.width,
        height: size.height
      )
    }
    for existing in occupied where candidate.intersects(existing) {
      let belowY = existing.minY - size.height - 10
      if belowY >= bounds.minY + 8 {
        candidate.origin.y = belowY
      } else {
        let aboveY = existing.maxY + 10
        if aboveY + size.height <= bounds.maxY - 8 {
          candidate.origin.y = aboveY
        }
      }
    }
    return candidate
  }
}

@MainActor final class Delegate: NSObject, NSApplicationDelegate {
  // Both the development and installed copies share this per-user lock.
  private var monitorLock: FileHandle?
  private func acquireMonitorLock() throws -> Bool {
    let dir = URL.applicationSupportDirectory.appending(path: "AuthWatch")
    try FileManager.default.createDirectory(
      at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = Darwin.open(
      dir.appending(path: "monitor.lock").path,
      O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
      let code = errno
      Darwin.close(fd)
      if code == EWOULDBLOCK { return false }
      throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
    monitorLock = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    return true
  }
  let monitor = Monitor()
  let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
  var window: NSWindow?
  var panels = [String: NSPanel]()
  var panelSizes = [String: CGSize]()
  var panelOrder = [String]()
  private var lifetime = PromptLifetime()
  private var promptTimer: Timer?
  private var revealTimer: Timer?
  private var pendingReveal = Set<String>()
  private var revealFallbacks = [String: DispatchWorkItem]()
  private var lastFrames = [NSRect]()
  func applicationDidFinishLaunching(_ notification: Notification) {
    NSApp.setActivationPolicy(.accessory)
    item.button?.image = NSImage(
      systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "AuthWatch")
    item.button?.target = self
    item.button?.action = #selector(history)
    monitor.open = { [weak self] tab in self?.show(tab) }
    monitor.present = { [weak self] id in self?.alert(id) }
    monitor.dismiss = { [weak self] id in self?.closePanel(id) }
    #if DEBUG
      if CommandLine.arguments.contains("--check-layout") {
        let e = Evidence(
          event: "sample", source: "本地测试", detail: "示例",
          verdict: Verdict(risk: .unknown, title: "请求管理员权限，用途未知"),
          app: "com.openai.codex → osascript", command: "/usr/bin/osascript -e ‹已脱敏›", pid: 43029)
        monitor.records = [Record(id: e.event, parts: [e])]
        history()
        monitor.showAlert(e.event)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.85) {
          let p = self.panels[e.event]!
          print(
            "window", self.window!.frame.size, "panel", p.frame.size, "visible", p.isVisible,
            "key", p.isKeyWindow)
          self.monitor.tab = 1
          DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            print("settings", self.window!.frame.size)
            NSApp.terminate(nil)
          }
        }
        return
      }
    #endif
    do {
      guard try acquireMonitorLock() else {
        NSApp.terminate(nil)
        return
      }
    } catch {
      let alert = NSAlert(error: error)
      alert.messageText = "无法取得 AuthWatch 监听锁，监控未启动"
      alert.runModal()
      NSApp.terminate(nil)
      return
    }
    monitor.statusChanged = { [weak self] text in
      let name = text.hasPrefix("监听中") ? "shield.lefthalf.filled" : "exclamationmark.shield.fill"
      self?.item.button?.image = NSImage(systemSymbolName: name, accessibilityDescription: text)
      self?.item.button?.toolTip = text
    }
    monitor.start()
    if !UserDefaults.standard.bool(forKey: "introduced") {
      history()
      UserDefaults.standard.set(true, forKey: "introduced")
    }
  }
  func applicationWillTerminate(_ notification: Notification) { monitor.stop() }
  @objc func history() { show(0) }
  func show(_ tab: Int) {
    monitor.tab = tab
    if window == nil {
      let w = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 820, height: 580),
        styleMask: [.titled, .closable, .miniaturizable, .resizable],
        backing: .buffered,
        defer: false)
      w.title = "AuthWatch"
      w.titleVisibility = .hidden
      w.toolbarStyle = .unified
      w.titlebarSeparatorStyle = .automatic
      w.isReleasedWhenClosed = false
      w.minSize = NSSize(width: 740, height: 560)
      w.center()
      w.contentViewController = NSHostingController(rootView: Dashboard(monitor: monitor))
      window = w
    }
    window?.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }
  func closePanel(_ id: String) {
    revealFallbacks.removeValue(forKey: id)?.cancel()
    pendingReveal.remove(id)
    if pendingReveal.isEmpty {
      revealTimer?.invalidate()
      revealTimer = nil
    }
    panels.removeValue(forKey: id)?.orderOut(nil)
    panelSizes.removeValue(forKey: id)
    panelOrder.removeAll { $0 == id }
    if panelOrder.isEmpty {
      promptTimer?.invalidate()
      promptTimer = nil
      revealTimer?.invalidate()
      revealTimer = nil
      revealFallbacks.values.forEach { $0.cancel() }
      revealFallbacks.removeAll()
      pendingReveal.removeAll()
      lifetime = PromptLifetime()
      lastFrames = []
      return
    }
    layoutPanels()
  }
  private func revealPanel(_ id: String) {
    revealFallbacks.removeValue(forKey: id)?.cancel()
    pendingReveal.remove(id)
    if pendingReveal.isEmpty {
      revealTimer?.invalidate()
      revealTimer = nil
    }
    guard let p = panels[id], !p.isVisible else { return }
    p.alphaValue = 0
    p.orderFrontRegardless()
    NSAnimationContext.runAnimationGroup { context in
      context.duration = 0.12
      p.animator().alphaValue = 1
    }
  }
  private func revealAllPending() {
    let ids = Array(pendingReveal)
    for id in ids { revealPanel(id) }
  }
  private func pollForPromptBeforeReveal() {
    guard !pendingReveal.isEmpty else {
      revealTimer?.invalidate()
      revealTimer = nil
      return
    }
    guard let frames = SecurityPromptLocator.frames(), !frames.isEmpty else { return }
    lastFrames = frames
    layoutPanels()
    revealAllPending()
  }
  private func checkPrompt() {
    let frames = SecurityPromptLocator.frames()
    if let closed = lifetime.update(alerts: panelOrder, promptCount: frames?.count) {
      monitor.dismissAlert(closed)
      return
    }
    if let frames, !frames.isEmpty {
      if frames != lastFrames {
        lastFrames = frames
        layoutPanels()
      }
      if !pendingReveal.isEmpty {
        revealAllPending()
      }
    }
  }
  func layoutPanels() {
    guard let fallbackScreen = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame else {
      return
    }
    let prompts = lastFrames
    var occupied = [NSRect]()
    for (index, id) in panelOrder.enumerated() {
      guard let p = panels[id] else { continue }
      let size = panelSizes[id] ?? p.frame.size
      let frame = SecurityPromptLocator.place(
        size: size, index: index, prompts: prompts, occupied: occupied,
        fallbackScreen: fallbackScreen)
      p.setFrame(frame, display: true)
      occupied.append(frame)
    }
  }
  func alert(_ id: String) {
    let p: NSPanel
    if let existing = panels[id] {
      p = existing
    } else {
      let created = NSPanel(
        contentRect: NSRect(x: 0, y: 0, width: 344, height: 210),
        styleMask: [.nonactivatingPanel, .borderless], backing: .buffered, defer: false)
      created.isOpaque = false
      created.backgroundColor = .clear
      created.hasShadow = true
      created.level = .statusBar
      created.hidesOnDeactivate = false
      created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
      panels[id] = created
      panelOrder.append(id)
      p = created
    }
    let resize: (CGSize) -> Void = { [weak self] size in
      guard let self, self.panels[id] != nil else { return }
      self.panelSizes[id] = size
      self.layoutPanels()
    }
    let host = NSHostingView(rootView: FloatingCard(monitor: monitor, id: id, resize: resize))
    p.contentView = host
    panelSizes[id] = host.fittingSize
    checkPrompt()
    layoutPanels()
    if p.isVisible || !lastFrames.isEmpty {
      revealPanel(id)
    } else {
      // Wait briefly for SecurityAgent to appear so the panel opens directly beside it
      // instead of flashing at the top-right fallback corner and jumping over.
      pendingReveal.insert(id)
      revealFallbacks.removeValue(forKey: id)?.cancel()
      let fallback = DispatchWorkItem { [weak self] in
        guard let self, self.pendingReveal.contains(id) else { return }
        self.layoutPanels()
        self.revealPanel(id)
      }
      revealFallbacks[id] = fallback
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.6, execute: fallback)
      if revealTimer == nil {
        revealTimer = Timer.scheduledTimer(withTimeInterval: 0.04, repeats: true) { [weak self] _ in
          MainActor.assumeIsolated { self?.pollForPromptBeforeReveal() }
        }
      }
    }
    if promptTimer == nil {
      promptTimer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
        MainActor.assumeIsolated { self?.checkPrompt() }
      }
    }
  }
}

struct Dashboard: View {
  @ObservedObject var monitor: Monitor
  @State private var query = ""
  @State private var risk: Risk?
  @State private var days = 0
  @State private var selection: String?
  @State private var groupByApp = false
  @State private var selectedApp: String?
  @FocusState private var searchFocused: Bool
  @StateObject private var dropdowns = DropdownController()

  private var isFiltering: Bool { !query.isEmpty || risk != nil || days != 0 }
  private func clearFilters() {
    query = ""
    risk = nil
    days = 0
  }

  private var searchBar: some View {
    HStack(spacing: 5) {
      Button {
        searchFocused = true
      } label: {
        Image(systemName: "magnifyingglass")
      }
      .keyboardShortcut("f", modifiers: .command)
      .accessibilityLabel("搜索授权记录")
      .help("搜索授权记录 ⌘F")
      TextField("搜索应用或脱敏命令", text: $query)
        .textFieldStyle(.plain)
        .focused($searchFocused)
        .onExitCommand {
          if query.isEmpty { searchFocused = false } else { query = "" }
        }
      if !query.isEmpty {
        Button {
          query = ""
          searchFocused = true
        } label: {
          Image(systemName: "xmark.circle.fill")
        }.accessibilityLabel("清空搜索").help("清空搜索")
      }
    }
    .buttonStyle(CompactActionStyle())
    .padding(.horizontal, 4).padding(.vertical, 3)
    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
    .overlay {
      RoundedRectangle(cornerRadius: 8).strokeBorder(
        searchFocused ? Color.accentColor : Color(nsColor: .separatorColor),
        lineWidth: searchFocused ? 1.5 : 0.75
      ).allowsHitTesting(false)
    }
  }

  var filtered: [Record] {
    monitor.records.filter {
      (risk == nil || $0.verdict.risk == risk)
        && (days == 0 || $0.date.timeIntervalSinceNow >= -Double(days) * 86400)
        && (query.isEmpty || ($0.app + " " + $0.command).localizedCaseInsensitiveContains(query))
    }
  }
  var body: some View {
    ZStack {
      VStack(spacing: 0) {
        if !monitor.failure.isEmpty {
          Text(monitor.failure)
            .font(.caption)
            .foregroundStyle(.red)
            .padding(.vertical, 6)
        }
        if monitor.tab == 0 { history } else { Preferences(monitor: monitor) }
        Divider()
        Text("仅监听 system.privilege.admin · 不涵盖终端 sudo 或其他专用权限 · 授权成功不代表命令执行成功")
          .foregroundStyle(.secondary).font(.caption).padding(.vertical, 8).padding(.horizontal, 12)
      }
      DropdownOverlayLayer(controller: dropdowns)
        .zIndex(100)
    }
    .coordinateSpace(name: DropdownSpace.name)
    .onGeometryChange(for: CGSize.self) { $0.size } action: { size in
      if dropdowns.containerSize != size {
        dropdowns.containerSize = size
        dropdowns.close()
      }
    }
    .environmentObject(dropdowns)
    .onChange(of: monitor.tab) { _, _ in dropdowns.close() }
    .toolbar {
      ToolbarItem(placement: .navigation) {
        HStack(spacing: 5) {
          Image(systemName: "shield.lefthalf.filled")
          Text(monitor.status)
        }
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(monitor.status.hasPrefix("监听") ? Color.green : Color.orange)
        .lineLimit(1)
        .padding(.horizontal, 6)
      }
      ToolbarItem(placement: .principal) {
        Picker("页面", selection: $monitor.tab) {
          Text("授权记录").tag(0)
          Text("设置").tag(1)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .frame(width: 184).actionFeedback()
      }
      ToolbarItem(placement: .primaryAction) {
        Button("退出") { NSApp.terminate(nil) }.actionFeedback(.red).help("退出 AuthWatch 并停止监听")
      }
    }
  }
  var history: some View {
    let rows = filtered
    let groups = AppGroup.group(rows)
    let top = groups.max { $0.records.count < $1.records.count }
    let activeGroup = groups.first(where: { $0.id == selectedApp }) ?? groups.first
    let activeRecord: Record? =
      groupByApp
      ? (activeGroup?.records.first(where: { $0.id == selection }) ?? activeGroup?.records.first)
      : (rows.first(where: { $0.id == selection }) ?? rows.first)
    return HStack(spacing: 0) {
      VStack(alignment: .leading, spacing: 8) {
        searchBar
        Picker("查看方式", selection: $groupByApp) {
          Text("按记录").tag(false)
          Text("按应用").tag(true)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .controlSize(.small)
        .actionFeedback()
        .onChange(of: groupByApp) { _, isGrouped in
          if isGrouped {
            if let current = rows.first(where: { $0.id == selection }) {
              selectedApp = current.app
            } else {
              selectedApp = groups.first?.id
            }
          } else if let current = activeRecord {
            selection = current.id
          }
        }
        HStack(spacing: 8) {
          DropdownPicker(
            label: "风险等级",
            selection: $risk,
            items: [(nil as Risk?, "全部风险")] + Risk.allCases.map { (Optional($0), $0.rawValue) }
          )
          .actionFeedback()
          .help("按风险等级筛选")
          DropdownPicker(
            label: "时间范围",
            selection: $days,
            items: [
              (0, "全部时间"),
              (1, "近 24 小时"),
              (7, "近 7 天"),
            ]
          )
          .actionFeedback()
          .help("按请求时间筛选")
        }
        HStack {
          Text(
            groupByApp
              ? (isFiltering
                ? "匹配 \(groups.count) 个应用 · \(rows.count) 条"
                : "共 \(groups.count) 个应用 · \(rows.count) 条")
              : (isFiltering ? "匹配 \(rows.count) 条" : "全部记录 · \(rows.count)")
          )
          .fontWeight(.medium).foregroundStyle(.secondary)
          Spacer()
          if isFiltering {
            Button("重置筛选", action: clearFilters)
              .buttonStyle(CompactActionStyle()).foregroundStyle(Color.accentColor)
          }
        }.font(.caption).frame(height: 22).padding(.horizontal, 3)
        if groupByApp {
          appGroupList(groups)
        } else {
          recordList(rows)
        }
        if let top {
          Text("最频繁 · \(top.app) · \(top.records.count) 次").font(.caption).lineLimit(1)
        }
      }.padding(12).frame(width: 302)
      Divider()
      ZStack {
        LinearGradient(
          colors: [.blue.opacity(0.17), .orange.opacity(0.10), .cyan.opacity(0.12)],
          startPoint: .topLeading, endPoint: .bottomTrailing)
        if let r = activeRecord {
          ScrollView {
            VStack(spacing: 14) {
              if groupByApp, let group = activeGroup {
                AppGroupOverview(
                  group: group,
                  selectedRecordID: r.id,
                  workingIDs: monitor.working,
                  onSelect: { selection = $0 }
                )
              }
              Card(monitor: monitor, record: r).id(r.id)
                .shadow(color: .black.opacity(0.08), radius: 8, y: 4)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 22)
            .frame(maxWidth: .infinity)
          }.id(groupByApp ? "app-\(activeGroup?.id ?? "")" : r.id)
        } else if isFiltering {
          ContentUnavailableView(
            "没有匹配的授权记录", systemImage: "magnifyingglass",
            description: Text("试试其他应用名称，或放宽时间和风险筛选条件。"))
        } else {
          ContentUnavailableView(
            "暂无授权记录", systemImage: "shield",
            description: Text("检测到管理员权限请求时，AuthWatch 会在系统授权框旁显示提示。"))
        }
      }
    }
  }

  private func recordList(_ rows: [Record]) -> some View {
    ScrollViewReader { proxy in
      List(rows, selection: $selection) { r in
        let rowHasAI = r.parts.contains(where: { $0.source == "AI" })
        let rowWorking = monitor.working.contains(r.id)
        HStack(spacing: 9) {
          Image(systemName: r.verdict.risk.icon + ".circle.fill")
            .foregroundStyle(r.verdict.risk.tint)
            .font(.system(size: 15))
            .accessibilityLabel(r.verdict.risk.rawValue)
          VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
              Text(r.app).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
              Spacer(minLength: 0)
              if rowWorking {
                ProgressView().controlSize(.mini).help("正在生成 AI 解读")
              } else if rowHasAI {
                Image(systemName: "sparkles")
                  .font(.system(size: 10, weight: .medium))
                  .foregroundStyle(Color.accentColor)
                  .help("已有 AI 解读")
              }
            }
            HStack(spacing: 4) {
              Text(Self.shortDate(r.date))
                .monospacedDigit().fixedSize()
              Spacer(minLength: 0)
              Text(r.result ?? "结果未知").lineLimit(1)
            }.font(.caption).foregroundStyle(.secondary)
          }
        }
        .padding(.vertical, 6).padding(.horizontal, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .actionFeedback(showFocus: false)
        .help("\(r.app)\n\(r.verdict.risk.rawValue) · \(r.result ?? "结果未知")")
        .contextMenu {
          if !r.command.isEmpty {
            Button("复制脱敏命令") {
              NSPasteboard.general.clearContents()
              NSPasteboard.general.setString(r.command, forType: .string)
            }
          }
          Button("复制审计摘要") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(Self.auditSummary(for: r), forType: .string)
          }
          if monitor.endpoint != nil {
            Divider()
            Button(rowHasAI ? "重新 AI 解读" : "开始 AI 解读") {
              selection = r.id
              monitor.analyze(r)
            }
            .disabled(rowWorking)
          }
        }
      }
      .listStyle(.sidebar)
      .onChange(of: rows.map(\.id), initial: true) { _, ids in
        if !ids.contains(where: { $0 == selection }) { selection = ids.first }
      }
      .onChange(of: monitor.historyTarget, initial: true) { _, target in
        guard let target else { return }
        monitor.historyTarget = nil
        groupByApp = false
        if !rows.contains(where: { $0.id == target }) { clearFilters() }
        selection = target
        DispatchQueue.main.async { proxy.scrollTo(target, anchor: .center) }
      }
    }
  }

  private func appGroupList(_ groups: [AppGroup]) -> some View {
    List(groups, selection: $selectedApp) { group in
      let hasAI = group.records.contains { r in r.parts.contains(where: { $0.source == "AI" }) }
      let icon = CallerIcon.image(for: group.latest)
      HStack(spacing: 9) {
        Group {
          if let icon {
            Image(nsImage: icon).resizable()
          } else {
            Image(systemName: "terminal")
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(.white)
              .frame(width: 26, height: 26)
              .background(
                LinearGradient(
                  colors: [Color(white: 0.34), Color(white: 0.18)], startPoint: .top,
                  endPoint: .bottom), in: RoundedRectangle(cornerRadius: 6))
          }
        }
        .frame(width: 26, height: 26)
        .overlay(alignment: .bottomTrailing) {
          Circle()
            .fill(group.maxRisk.tint)
            .frame(width: 8, height: 8)
            .overlay(Circle().stroke(.background, lineWidth: 1.5))
            .offset(x: 2, y: 2)
        }
        VStack(alignment: .leading, spacing: 3) {
          HStack(spacing: 5) {
            Text(group.app).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 0)
            if hasAI {
              Image(systemName: "sparkles")
                .font(.system(size: 9.5, weight: .medium))
                .foregroundStyle(Color.accentColor)
            }
            Text("\(group.records.count)")
              .font(.system(size: 10.5, weight: .semibold))
              .monospacedDigit()
              .foregroundStyle(.secondary)
              .padding(.horizontal, 6)
              .padding(.vertical, 1)
              .background(.primary.opacity(0.08), in: Capsule())
          }
          HStack(spacing: 4) {
            Text(group.maxRisk.rawValue)
              .foregroundStyle(group.maxRisk.tint)
            Text("·")
              .foregroundStyle(.tertiary)
            Text("最近 \(Self.shortDate(group.latestDate))")
              .monospacedDigit()
          }
          .font(.caption)
          .foregroundStyle(.secondary)
          .lineLimit(1)
        }
      }
      .padding(.vertical, 5).padding(.horizontal, 4)
      .frame(maxWidth: .infinity, alignment: .leading)
      .actionFeedback(showFocus: false)
      .help("\(group.app)\n共 \(group.records.count) 次请求 · 最高风险 \(group.maxRisk.rawValue)")
    }
    .listStyle(.sidebar)
    .onChange(of: groups.map(\.id), initial: true) { _, ids in
      if !ids.contains(where: { $0 == selectedApp }) { selectedApp = ids.first }
    }
    .onChange(of: selectedApp) { _, newApp in
      if let group = groups.first(where: { $0.id == newApp }) {
        if !group.records.contains(where: { $0.id == selection }) {
          selection = group.records.first?.id
        }
      }
    }
    .onChange(of: monitor.historyTarget, initial: true) { _, target in
      guard let target else { return }
      monitor.historyTarget = nil
      groupByApp = false
      selection = target
    }
  }

  static func shortDate(_ date: Date) -> String {
    let time = date.formatted(.dateTime.hour(.twoDigits(amPM: .omitted)).minute(.twoDigits))
    if Calendar.current.isDateInToday(date) { return "今天 \(time)" }
    if Calendar.current.isDateInYesterday(date) { return "昨天 \(time)" }
    return date.formatted(.dateTime.month().day().hour().minute())
  }

  private static func auditSummary(for record: Record) -> String {
    var lines = [
      "应用: \(record.app)",
      "时间: \(record.date.formatted())",
      "风险: \(record.verdict.risk.rawValue) · \(record.verdict.title)",
      "结果: \(record.result ?? "授权结果未知")",
    ]
    if !record.command.isEmpty {
      lines.append("命令: \(record.command)")
    }
    if let ai = record.parts.last(where: { $0.source == "AI" })?.detail, !ai.isEmpty {
      lines.append("AI 解读:\n\(ai)")
    }
    return lines.joined(separator: "\n")
  }
}

struct AppGroup: Identifiable {
  let app: String
  let records: [Record]
  var id: String { app }
  var latest: Record { records[0] }
  var latestDate: Date { latest.date }
  var maxRisk: Risk { records.map(\.verdict.risk).max { $0.rank < $1.rank } ?? .unknown }

  static func group(_ records: [Record]) -> [AppGroup] {
    var order = [String]()
    var buckets = [String: [Record]]()
    for r in records {
      if buckets[r.app] == nil { order.append(r.app) }
      buckets[r.app, default: []].append(r)
    }
    return order.compactMap { app in
      guard let list = buckets[app], !list.isEmpty else { return nil }
      let sorted = list.sorted { $0.date > $1.date }
      return AppGroup(app: app, records: sorted)
    }.sorted { $0.latestDate > $1.latestDate }
  }
}

private struct AppGroupOverview: View {
  let group: AppGroup
  let selectedRecordID: String
  let workingIDs: Set<String>
  let onSelect: (String) -> Void
  @State private var showAll = false

  private var visibleRecords: [Record] {
    showAll ? group.records : Array(group.records.prefix(5))
  }
  private var authorizedCount: Int {
    group.records.filter { $0.result?.contains("授权成功") == true }.count
  }
  private var cancelledCount: Int {
    group.records.filter { $0.result?.contains("已取消") == true }.count
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 11) {
        Group {
          if let icon = CallerIcon.image(for: group.latest) {
            Image(nsImage: icon).resizable()
          } else {
            Image(systemName: "terminal")
              .font(.system(size: 16, weight: .medium))
              .foregroundStyle(.white)
              .frame(width: 34, height: 34)
              .background(
                LinearGradient(
                  colors: [Color(white: 0.34), Color(white: 0.18)], startPoint: .top,
                  endPoint: .bottom), in: RoundedRectangle(cornerRadius: 8))
          }
        }
        .frame(width: 34, height: 34)

        VStack(alignment: .leading, spacing: 3) {
          Text(group.app)
            .font(.system(size: 14, weight: .semibold))
            .lineLimit(1)
            .truncationMode(.middle)
          HStack(spacing: 6) {
            Text("共 \(group.records.count) 次")
            Text("·").foregroundStyle(.tertiary)
            Text(group.maxRisk.rawValue).foregroundStyle(group.maxRisk.tint)
            if authorizedCount > 0 {
              Text("·").foregroundStyle(.tertiary)
              Text("通过 \(authorizedCount)")
            }
            if cancelledCount > 0 {
              Text("·").foregroundStyle(.tertiary)
              Text("取消 \(cancelledCount)")
            }
          }
          .font(.caption)
          .foregroundStyle(.secondary)
          .lineLimit(1)
        }
        Spacer(minLength: 0)
      }

      Divider().opacity(0.6)

      VStack(spacing: 3) {
        ForEach(visibleRecords) { r in
          let isSelected = r.id == selectedRecordID
          let hasAI = r.parts.contains(where: { $0.source == "AI" })
          let isWorking = workingIDs.contains(r.id)
          Button {
            onSelect(r.id)
          } label: {
            HStack(spacing: 8) {
              Image(systemName: r.verdict.risk.icon + ".circle.fill")
                .foregroundStyle(r.verdict.risk.tint)
                .font(.system(size: 12))
              Text(Dashboard.shortDate(r.date))
                .font(.system(size: 11.5))
                .monospacedDigit()
                .foregroundStyle(isSelected ? .primary : .secondary)
              Text(r.result ?? "结果未知")
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .lineLimit(1)
              Spacer(minLength: 4)
              if isWorking {
                ProgressView().controlSize(.mini)
              } else if hasAI {
                Image(systemName: "sparkles")
                  .font(.system(size: 9.5))
                  .foregroundStyle(Color.accentColor)
              }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
              isSelected ? Color.accentColor.opacity(0.14) : Color.clear,
              in: RoundedRectangle(cornerRadius: 7, style: .continuous)
            )
            .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
          }
          .buttonStyle(.plain)
        }
      }

      if group.records.count > 5 {
        Button {
          withAnimation(.easeInOut(duration: 0.16)) { showAll.toggle() }
        } label: {
          HStack(spacing: 4) {
            Text(showAll ? "收起记录" : "展开全部 \(group.records.count) 条记录")
            Image(systemName: showAll ? "chevron.up" : "chevron.down")
              .font(.system(size: 9.5, weight: .semibold))
          }
          .font(.caption)
          .foregroundStyle(Color.accentColor)
          .frame(maxWidth: .infinity)
          .padding(.vertical, 3)
        }
        .buttonStyle(.plain)
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 12)
    .frame(minWidth: 344, maxWidth: 440)
    .background(
      Color(nsColor: .controlBackgroundColor),
      in: RoundedRectangle(cornerRadius: 16, style: .continuous)
    )
    .overlay(
      RoundedRectangle(cornerRadius: 16, style: .continuous)
        .strokeBorder(.primary.opacity(0.12), lineWidth: 1)
    )
    .shadow(color: .black.opacity(0.06), radius: 6, y: 3)
  }
}
