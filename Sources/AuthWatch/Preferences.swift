import ServiceManagement
import SwiftUI

private struct SettingsCard<Content: View>: View {
  @ViewBuilder let content: Content

  var body: some View {
    VStack(spacing: 0) {
      content
    }
    .background(
      Color(nsColor: .controlBackgroundColor),
      in: RoundedRectangle(cornerRadius: 12, style: .continuous)
    )
    .overlay(
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .strokeBorder(Color(nsColor: .separatorColor).opacity(0.5), lineWidth: 0.75)
    )
  }
}

struct Preferences: View {
  @ObservedObject var monitor: Monitor
  @State private var config = Endpoint()
  @State private var key = ""
  @State private var models = [String]()
  @State private var modelStatus = ""
  @State private var revision = 0
  @State private var loading = false
  @State private var testing = false
  @State private var keyError = false
  @State private var showStatusHistory = false

  private enum NoticeKind {
    case info, success, warning
  }
  @State private var message = ""
  @State private var messageKind: NoticeKind = .info
  @State private var loginError = ""
  @State private var login = SMAppService.mainApp.status == .enabled

  private func setMessage(_ text: String, _ kind: NoticeKind = .info) {
    message = text
    messageKind = kind
  }

  private func refresh() {
    revision += 1
    models = []
    loading = true
    modelStatus = ""
    message = ""
  }

  private func changeBase(_ base: String) {
    config.base = base
    config.model = monitor.endpoint?.base == base ? monitor.endpoint?.model ?? "" : ""
    key = ""
    keyError = false
    do { key = try config.readKey() } catch { keyError = true }
    refresh()
  }

  private func fetchModels(_ generation: Int) async {
    guard generation != 0 else { return }
    defer { if generation == revision { loading = false } }
    guard !keyError else {
      modelStatus = AnalysisError.key.rawValue
      return
    }
    let target = config
    let token = key.trimmingCharacters(in: .whitespacesAndNewlines)
    do {
      try await Task.sleep(for: .milliseconds(650))
      let ids = try await target.models(key: token)
      guard !Task.isCancelled, generation == revision else { return }
      models = ids
      if !ids.contains(config.model) { config.model = ids.count == 1 ? ids[0] : "" }
    } catch {
      guard !Task.isCancelled, generation == revision else { return }
      modelStatus = (error as? AnalysisError)?.rawValue ?? "获取模型失败，请检查网络后刷新"
    }
  }

  private var canUseModel: Bool { !loading && !testing && models.contains(config.model) }
  private var isAIEnabled: Bool { monitor.endpoint != nil }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        generalGroup
        aiGroup
        statusGroup
      }
      .frame(maxWidth: 600)
      .padding(.horizontal, 28)
      .padding(.vertical, 22)
      .frame(maxWidth: .infinity)
    }
    .onAppear {
      if let saved = monitor.endpoint {
        config = saved
        changeBase(saved.base)
      }
    }
  }

  // MARK: - General

  private var generalGroup: some View {
    VStack(alignment: .leading, spacing: 7) {
      sectionCaption("本机")
      SettingsCard {
        settingRow(
          title: "登录时启动",
          subtitle: "开机后在菜单栏自动守护管理员权限请求"
        ) {
          Toggle(
            "登录时启动",
            isOn: Binding(
              get: { login },
              set: { on in
                loginError = ""
                do {
                  if on {
                    try SMAppService.mainApp.register()
                  } else {
                    try SMAppService.mainApp.unregister()
                  }
                  login = SMAppService.mainApp.status == .enabled
                  if login != on { loginError = "请在系统设置的登录项中检查状态" }
                } catch {
                  loginError = "操作失败，请确认已安装 .app 并允许登录项"
                }
              })
          )
          .labelsHidden()
          .toggleStyle(.switch)
          .actionFeedback()
        }
        if !loginError.isEmpty {
          Label(loginError, systemImage: "exclamationmark.triangle.fill")
            .font(.caption).foregroundStyle(.orange)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16).padding(.bottom, 10)
        }

        rowDivider

        settingRow(
          title: "历史保留",
          subtitle: "超过期限的本地审计记录将自动清理"
        ) {
          DropdownPicker(
            label: "历史保留期限",
            selection: $monitor.days,
            items: [7, 30, 90, 365].map { ($0, "\($0) 天") }
          )
          .frame(width: 100)
          .actionFeedback()
          .help("缩短期限后将立即清理过期记录")
          .onChange(of: monitor.days) { monitor.clean() }
        }

        rowDivider

        settingRow(
          title: "低风险只读记忆",
          subtitle: monitor.memories.isEmpty
            ? "当前没有已记忆的静默命令"
            : "已记住 \(monitor.memories.count) 条只读命令，有效期内不再弹窗"
        ) {
          Button("全部撤销") {
            monitor.memories = [:]
          }
          .actionFeedback(.red).disabled(monitor.memories.isEmpty)
        }
      }
    }
  }

  // MARK: - AI

  private var aiGroup: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        sectionCaption("AI 解读")
        Spacer()
        statusPill(
          title: isAIEnabled ? "已启用" : "未启用",
          color: isAIEnabled ? .green : .secondary
        )
        if isAIEnabled {
          Button("停用") {
            monitor.endpoint = nil
            monitor.autoAI = false
            UserDefaults.standard.removeObject(forKey: "endpoint")
            setMessage("已停用 · 本地保留已保存的密钥", .info)
          }
          .buttonStyle(CompactActionStyle(tint: .red)).foregroundStyle(.red)
          .font(.caption)
        }
      }

      SettingsCard {
        if let active = monitor.endpoint {
          HStack(spacing: 8) {
            Image(systemName: "sparkles")
              .foregroundStyle(Color.accentColor)
              .font(.system(size: 12))
            Text("\(active.model) · \(active.base)")
              .font(.caption)
              .foregroundStyle(.secondary)
              .lineLimit(1)
              .truncationMode(.middle)
            Spacer()
          }
          .padding(.horizontal, 16)
          .padding(.vertical, 10)
          rowDivider
        }

        settingRow(
          title: "自动分析未知命令及脚本",
          subtitle: "仅在本地规则无法判定或检测到脚本快照时自动触发"
        ) {
          Toggle("自动分析未知命令及脚本", isOn: $monitor.autoAI)
            .labelsHidden()
            .toggleStyle(.switch)
            .actionFeedback().disabled(!isAIEnabled)
            .help(isAIEnabled ? "自动分析未知命令及脚本" : "请先配置并启用 AI")
        }

        rowDivider

        VStack(alignment: .leading, spacing: 12) {
          fieldRow("Base URL") {
            TextField(
              "Base URL",
              text: Binding(get: { config.base }, set: changeBase),
              prompt: Text("https://api.openai.com/v1")
            )
            .labelsHidden().textFieldStyle(.roundedBorder)
            .autocorrectionDisabled()
          }

          fieldRow("API Key") {
            SecureField(
              "API Key",
              text: Binding(
                get: { key },
                set: {
                  key = $0
                  keyError = false
                  refresh()
                }),
              prompt: Text("本地服务可留空")
            )
            .labelsHidden().textFieldStyle(.roundedBorder)
          }

          fieldRow("模型") {
            HStack(spacing: 8) {
              DropdownPicker(
                label: "模型",
                selection: Binding(
                  get: { models.contains(config.model) ? config.model : "" },
                  set: {
                    config.model = $0
                    message = ""
                  }
                ),
                items: [("", loading ? "正在获取…" : "请选择模型")] + models.map { ($0, $0) },
                placeholder: loading ? "正在获取…" : "请选择模型"
              )
              .actionFeedback()
              .disabled(models.isEmpty || testing)
              .frame(maxWidth: .infinity, alignment: .leading)
              .help(config.model.isEmpty ? "选择服务返回的模型" : config.model)

              if loading {
                ProgressView().controlSize(.small)
              }
              Button {
                refresh()
              } label: {
                Image(systemName: "arrow.clockwise")
              }
              .actionFeedback()
              .disabled(testing || loading)
              .accessibilityLabel("刷新模型列表")
              .help("刷新模型列表")
            }
          }
          .task(id: revision) { await fetchModels(revision) }

          if !modelStatus.isEmpty {
            HStack(spacing: 6) {
              Image(systemName: "exclamationmark.triangle.fill")
              Text(modelStatus)
            }
            .font(.caption)
            .foregroundStyle(.orange)
            .padding(.leading, 82)
          }

          fieldRow("超时") {
            HStack(spacing: 8) {
              Text("\(config.timeout) 秒")
                .font(.system(size: 13))
                .monospacedDigit()
                .frame(width: 44, alignment: .leading)
              Stepper("请求超时秒数", value: $config.timeout, in: 5...90)
                .labelsHidden().actionFeedback()
              Spacer()
            }
          }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)

        rowDivider

        VStack(alignment: .leading, spacing: 10) {
          HStack(spacing: 8) {
            Button("移除本地密钥", role: .destructive) {
              removeLocalKey()
            }
            .actionFeedback(.red).disabled(testing || config.url == nil)

            Spacer()

            Button(testing ? "测试中…" : "测试连接") {
              testConnection()
            }
            .actionFeedback().disabled(!canUseModel)

            Button(isAIEnabled && monitor.endpoint?.base == config.base ? "保存配置" : "同意发送并启用") {
              saveAndEnable()
            }
            .buttonStyle(.borderedProminent)
            .actionFeedback().disabled(!canUseModel)
          }

          if !message.isEmpty {
            noticeBanner
          } else if !canUseModel && !loading && modelStatus.isEmpty {
            Label(
              models.isEmpty ? "填写服务地址和密钥，或点击刷新获取模型列表。" : "选择模型后即可测试连接和保存配置。",
              systemImage: "info.circle"
            )
            .font(.caption).foregroundStyle(.secondary)
          }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
      }

      VStack(alignment: .leading, spacing: 3) {
        Text("修改地址或密钥后会自动获取模型列表。密钥以明文保存在当前用户的本地目录中。")
        Text("分析内容包括权限名、应用来源、签名摘要、本地风险、规则摘要和脱敏命令，不含脚本正文。API Key 仅用于服务认证。连接测试使用模拟请求。")
      }
      .font(.system(size: 11))
      .foregroundStyle(.secondary)
      .lineSpacing(2)
      .padding(.horizontal, 4)
      .padding(.top, 2)
    }
  }

  // MARK: - Status

  private var statusGroup: some View {
    VStack(alignment: .leading, spacing: 7) {
      sectionCaption("监控状态")
      SettingsCard {
        HStack(spacing: 10) {
          Image(
            systemName: monitor.status.hasPrefix("监听")
              ? "shield.lefthalf.filled" : "exclamationmark.shield.fill"
          )
          .foregroundStyle(monitor.status.hasPrefix("监听") ? Color.green : Color.orange)
          .font(.system(size: 15))
          Text(monitor.status)
            .font(.system(size: 13))
          Spacer()
          if !monitor.recentStatus.isEmpty {
            Button {
              withAnimation(.easeInOut(duration: 0.16)) {
                showStatusHistory.toggle()
              }
            } label: {
              HStack(spacing: 4) {
                Text(showStatusHistory ? "收起日志" : "最近 \(monitor.recentStatus.count) 条")
                Image(systemName: showStatusHistory ? "chevron.up" : "chevron.down")
                  .font(.system(size: 9.5, weight: .semibold))
              }
              .font(.caption)
              .foregroundStyle(.secondary)
            }
            .buttonStyle(CompactActionStyle())
          }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)

        if showStatusHistory {
          rowDivider
          VStack(alignment: .leading, spacing: 6) {
            ForEach(monitor.recentStatus.indices, id: \.self) { index in
              if index > 0 { Divider().opacity(0.35) }
              Text(monitor.recentStatus[index])
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
          }
          .padding(.horizontal, 16)
          .padding(.vertical, 10)
        }
      }
    }
  }

  // MARK: - Helpers

  private func sectionCaption(_ title: String) -> some View {
    Text(title)
      .font(.system(size: 12, weight: .semibold))
      .foregroundStyle(.secondary)
      .padding(.horizontal, 4)
  }

  private var rowDivider: some View {
    Divider().padding(.leading, 16)
  }

  private func settingRow<Control: View>(
    title: String,
    subtitle: String,
    @ViewBuilder control: () -> Control
  ) -> some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .font(.system(size: 13))
        Text(subtitle)
          .font(.caption)
          .foregroundStyle(.secondary)
      }
      Spacer(minLength: 12)
      control()
    }
    .padding(.horizontal, 16)
    .padding(.vertical, 11)
  }

  private func fieldRow<Content: View>(_ label: String, @ViewBuilder content: () -> Content)
    -> some View
  {
    HStack(spacing: 12) {
      Text(label)
        .font(.system(size: 12.5))
        .foregroundStyle(.secondary)
        .frame(width: 70, alignment: .trailing)
      content()
    }
  }

  private func statusPill(title: String, color: Color) -> some View {
    HStack(spacing: 4) {
      Circle().fill(color).frame(width: 6, height: 6)
      Text(title)
    }
    .font(.system(size: 11, weight: .medium))
    .foregroundStyle(color)
    .padding(.horizontal, 7)
    .padding(.vertical, 2)
    .background(color.opacity(0.12), in: Capsule())
  }

  private var noticeBanner: some View {
    let color: Color =
      testing
      ? .accentColor
      : (messageKind == .success ? .green : messageKind == .warning ? .orange : .secondary)
    return HStack(spacing: 8) {
      if testing {
        ProgressView().controlSize(.small)
      } else {
        Image(
          systemName: messageKind == .success
            ? "checkmark.circle.fill"
            : messageKind == .warning ? "exclamationmark.triangle.fill" : "info.circle.fill"
        )
        .foregroundStyle(color)
      }
      Text(message)
        .font(.caption)
        .foregroundStyle(.primary.opacity(0.9))
      Spacer(minLength: 0)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 7)
    .background(color.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
  }

  // MARK: - Actions

  private func testConnection() {
    let target = config
    let token = key.trimmingCharacters(in: .whitespacesAndNewlines)
    let generation = revision
    testing = true
    setMessage("正在测试连接与响应结构…", .info)
    Task {
      defer { testing = false }
      do {
        _ = try await Report.request(target, context: "模拟请求 · 命令未知", key: token)
        guard generation == revision else { return }
        setMessage("连接和结构校验通过", .success)
      } catch {
        guard generation == revision else { return }
        setMessage((error as? AnalysisError)?.rawValue ?? "测试失败，请检查网络或响应格式", .warning)
      }
    }
  }

  private func saveAndEnable() {
    do {
      guard config.url != nil, !config.model.isEmpty else { throw AnalysisError.url }
      try config.save(key.trimmingCharacters(in: .whitespacesAndNewlines))
      UserDefaults.standard.set(try JSONEncoder().encode(config), forKey: "endpoint")
      if monitor.endpoint != config { monitor.autoAI = false }
      monitor.endpoint = config
      setMessage("配置已保存并启用", .success)
    } catch {
      setMessage((error as? AnalysisError)?.rawValue ?? "保存失败", .warning)
    }
  }

  private func removeLocalKey() {
    do {
      try config.save("")
      if monitor.endpoint?.base == config.base {
        monitor.endpoint = nil
        monitor.autoAI = false
        UserDefaults.standard.removeObject(forKey: "endpoint")
      }
      key = ""
      keyError = false
      config.model = ""
      revision = 0
      models = []
      loading = false
      modelStatus = ""
      setMessage("已移除此地址的本地密钥", .info)
    } catch {
      setMessage(AnalysisError.key.rawValue, .warning)
    }
  }
}
