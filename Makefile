APP := build/寻重.app
.PHONY: build test
build:
	mkdir -p "$(APP)/Contents/MacOS"
	cp Info.plist "$(APP)/Contents/"
	xcrun swiftc -parse-as-library -O Lens.swift -o "$(APP)/Contents/MacOS/DupeLens"
	codesign --force --sign - "$(APP)"
	codesign --verify --strict "$(APP)"

test:
	mkdir -p build
	xcrun swiftc -DTESTING Lens.swift Tests/main.swift -o build/tests
	./build/tests
