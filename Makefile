APP = .build/AuthWatch.app
INSTALL_DIR ?= /Applications

.PHONY: app install test clean
app:
	swift build $(SWIFT_FLAGS) -c release
	mkdir -p $(APP)/Contents/MacOS $(APP)/Contents/Resources
	cp Info.plist $(APP)/Contents/
	cp Resources/AppIcon.icns $(APP)/Contents/Resources/
	cp .build/release/AuthWatch $(APP)/Contents/MacOS/
	codesign --force --sign - $(APP)
	codesign --verify --strict $(APP)

install: app
	rm -rf "$(INSTALL_DIR)/AuthWatch.app"
	cp -R $(APP) "$(INSTALL_DIR)/AuthWatch.app"
	touch "$(INSTALL_DIR)/AuthWatch.app"

test:
	DEVELOPER_DIR="$${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}" swift test --scratch-path .build/xcode $(SWIFT_FLAGS)

clean:
	rm -rf .build
