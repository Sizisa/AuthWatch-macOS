import SwiftUI

private struct ActionFeedback: ViewModifier {
  @Environment(\.isEnabled) private var enabled
  @Environment(\.isFocused) private var hasFocus
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @State private var hovering = false
  var pressed: Bool
  var tint: Color
  var showFocus = true

  func body(content: Content) -> some View {
    let shape = RoundedRectangle(cornerRadius: 6, style: .continuous)
    let focused = showFocus && hasFocus
    let highlight = enabled && (hovering || focused)
    content
      .contentShape(Rectangle())
      .overlay {
        shape.fill(tint.opacity(enabled && pressed ? 0.19 : highlight ? 0.09 : 0))
          .overlay(
            shape.strokeBorder(
              tint.opacity(enabled && focused ? 0.85 : highlight ? 0.32 : 0),
              lineWidth: focused ? 1.5 : 0.75)
          )
          .allowsHitTesting(false)
      }
      .pointerStyle(enabled ? .link : nil)
      .onHover { hovering = $0 }
      .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: highlight)
  }
}

extension View {
  // Preserve native controls' own focus rings, keyboard handling and disabled appearance.
  func actionFeedback(_ tint: Color = .accentColor, showFocus: Bool = true) -> some View {
    modifier(ActionFeedback(pressed: false, tint: tint, showFocus: showFocus))
  }
}

struct CompactActionStyle: ButtonStyle {
  var tint: Color = .accentColor
  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .frame(minWidth: 24, minHeight: 24)
      .modifier(ActionFeedback(pressed: configuration.isPressed, tint: tint))
  }
}

enum DropdownSpace {
  static let name = "AuthWatchDropdownSpace"
}

struct DropdownOption: Identifiable, Equatable {
  let id: String
  let title: String
}

struct ActiveDropdown {
  let id: UUID
  let anchorFrame: CGRect
  let options: [DropdownOption]
  let selectedID: String
  let onSelect: (String) -> Void
}

@MainActor
final class DropdownController: ObservableObject {
  @Published var active: ActiveDropdown?
  var containerSize: CGSize = .zero

  func toggle(
    id: UUID,
    anchorFrame: CGRect,
    options: [DropdownOption],
    selectedID: String,
    onSelect: @escaping (String) -> Void
  ) {
    if active?.id == id {
      active = nil
    } else {
      active = ActiveDropdown(
        id: id,
        anchorFrame: anchorFrame,
        options: options,
        selectedID: selectedID,
        onSelect: onSelect
      )
    }
  }

  func close() {
    if active != nil {
      active = nil
    }
  }
}

struct DropdownPicker<SelectionValue: Hashable>: View {
  let label: String
  @Binding var selection: SelectionValue
  let items: [(value: SelectionValue, title: String)]
  var placeholder: String = ""

  @EnvironmentObject private var controller: DropdownController
  @Environment(\.isEnabled) private var enabled
  @State private var id = UUID()
  @State private var buttonFrame: CGRect = .zero

  private var isOpen: Bool { controller.active?.id == id }

  private var currentTitle: String {
    items.first(where: { $0.value == selection })?.title ?? placeholder
  }

  var body: some View {
    Button {
      guard enabled, !items.isEmpty, buttonFrame.width > 0 else { return }
      let indexed = items.enumerated().map { index, item in
        DropdownOption(id: String(index), title: item.title)
      }
      let selectedIndex = items.firstIndex(where: { $0.value == selection }).map(String.init) ?? ""
      controller.toggle(
        id: id,
        anchorFrame: buttonFrame,
        options: indexed,
        selectedID: selectedIndex
      ) { chosen in
        if let idx = Int(chosen), items.indices.contains(idx) {
          selection = items[idx].value
        }
        controller.close()
      }
    } label: {
      HStack(spacing: 6) {
        Text(currentTitle)
          .font(.system(size: 12.5))
          .foregroundStyle(enabled ? .primary : .secondary)
          .lineLimit(1)
          .truncationMode(.middle)
        Spacer(minLength: 2)
        Image(systemName: "chevron.up.chevron.down")
          .font(.system(size: 9, weight: .semibold))
          .foregroundStyle(enabled ? .secondary : .tertiary)
      }
      .padding(.horizontal, 8)
      .frame(height: 24)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(
        Color(nsColor: .controlColor),
        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 6, style: .continuous)
          .strokeBorder(
            isOpen ? Color.accentColor.opacity(0.85) : Color(nsColor: .separatorColor).opacity(0.9),
            lineWidth: isOpen ? 1.25 : 0.75
          )
      )
      .shadow(color: .black.opacity(0.06), radius: 0.5, y: 0.5)
    }
    .buttonStyle(.plain)
    .accessibilityLabel(label)
    .accessibilityValue(currentTitle)
    .onGeometryChange(for: CGRect.self) { proxy in
      proxy.frame(in: .named(DropdownSpace.name))
    } action: { frame in
      buttonFrame = frame
    }
  }
}

enum DropdownLayout {
  static let rowHeight: CGFloat = 26
  static let verticalPadding: CGFloat = 8
  static let outerMargin: CGFloat = 8
  static let anchorGap: CGFloat = 4

  struct Placement: Equatable {
    let rect: CGRect
    let needsScroll: Bool
  }

  static func place(anchor: CGRect, optionCount: Int, container: CGSize) -> Placement {
    let maxAllowedWidth = max(60, container.width - outerMargin * 2)
    let menuWidth = min(anchor.width, maxAllowedWidth)
    let menuX = min(
      max(anchor.minX, outerMargin),
      max(outerMargin, container.width - menuWidth - outerMargin)
    )

    let contentHeight = CGFloat(max(1, optionCount)) * rowHeight + verticalPadding
    let spaceBelow = max(0, container.height - anchor.maxY - anchorGap - outerMargin)
    let spaceAbove = max(0, anchor.minY - anchorGap - outerMargin)
    let openDownward = spaceBelow >= min(contentHeight, 160) || spaceBelow >= spaceAbove
    let availableHeight = openDownward ? spaceBelow : spaceAbove
    let maxAllowedHeight = max(rowHeight + verticalPadding, container.height - outerMargin * 2)
    let menuHeight = min(contentHeight, min(maxAllowedHeight, max(rowHeight + verticalPadding, availableHeight)))
    let menuY: CGFloat =
      openDownward
      ? min(anchor.maxY + anchorGap, max(outerMargin, container.height - menuHeight - outerMargin))
      : max(outerMargin, anchor.minY - anchorGap - menuHeight)
    return Placement(
      rect: CGRect(x: menuX, y: menuY, width: menuWidth, height: menuHeight),
      needsScroll: contentHeight > menuHeight + 0.5
    )
  }
}

struct DropdownOverlayLayer: View {
  @ObservedObject var controller: DropdownController
  @State private var hoveredID: String?

  var body: some View {
    if let active = controller.active {
      let placement = DropdownLayout.place(
        anchor: active.anchorFrame,
        optionCount: active.options.count,
        container: controller.containerSize
      )

      ZStack(alignment: .topLeading) {
        Color.clear
          .contentShape(Rectangle())
          .onTapGesture { controller.close() }

        Button("") { controller.close() }
          .keyboardShortcut(.cancelAction)
          .frame(width: 0, height: 0)
          .opacity(0)
          .accessibilityHidden(true)

        Group {
          if placement.needsScroll {
            ScrollView(.vertical) {
              optionList(active)
            }
          } else {
            optionList(active)
          }
        }
        .frame(width: placement.rect.width, height: placement.rect.height, alignment: .topLeading)
        .background(
          .thickMaterial,
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        .overlay(
          RoundedRectangle(cornerRadius: 8, style: .continuous)
            .strokeBorder(Color(nsColor: .separatorColor).opacity(0.85), lineWidth: 0.75)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        .shadow(color: .black.opacity(0.18), radius: 10, y: 4)
        .position(x: placement.rect.midX, y: placement.rect.midY)
        .onAppear { hoveredID = nil }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
  }

  private func optionList(_ active: ActiveDropdown) -> some View {
    VStack(spacing: 0) {
      ForEach(active.options) { option in
        let isSelected = option.id == active.selectedID
        let isHovered = hoveredID == option.id
        Button {
          active.onSelect(option.id)
        } label: {
          HStack(spacing: 5) {
            Image(systemName: "checkmark")
              .font(.system(size: 10, weight: .semibold))
              .opacity(isSelected ? 1 : 0)
              .frame(width: 12)
            Text(option.title)
              .font(.system(size: 12.5, weight: isSelected ? .medium : .regular))
              .lineLimit(1)
              .truncationMode(.middle)
            Spacer(minLength: 0)
          }
          .foregroundStyle(isHovered ? Color.white : Color.primary)
          .padding(.horizontal, 7)
          .frame(height: DropdownLayout.rowHeight)
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(
            isHovered ? Color.accentColor : Color.clear,
            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
          )
          .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(option.title)
        .onHover { inside in
          if inside {
            hoveredID = option.id
          } else if hoveredID == option.id {
            hoveredID = nil
          }
        }
      }
    }
    .padding(4)
  }
}
