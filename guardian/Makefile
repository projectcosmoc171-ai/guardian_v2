CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Iinclude -DGUARDIAN_LINUX

SRCS := src/main.cpp src/utils.cpp src/sha256.cpp src/scanner.cpp \
        src/integrity.cpp src/remediation.cpp platform/linux/checks.cpp

WIN_CXX   := x86_64-w64-mingw32-g++
WIN_FLAGS := -std=c++17 -O2 -Wall -Wextra -Iinclude -DGUARDIAN_WINDOWS \
             -static -lws2_32 -liphlpapi -lpsapi -ladvapi32 -static-libgcc -static-libstdc++

WIN_SRCS := src/main.cpp src/utils.cpp src/sha256.cpp src/scanner.cpp \
            src/integrity.cpp src/remediation.cpp platform/windows/checks.cpp

.PHONY: all linux windows clean

all: linux

linux: build/guardian_linux
	cp -r signatures build/
	@echo ""
	@echo "Built: build/guardian_linux"
	@echo "Run:   sudo ./build/guardian_linux quickscan"

build/guardian_linux: $(SRCS) | build
	$(CXX) $(CXXFLAGS) $(SRCS) -o $@

windows: build/guardian.exe
	@if [ ! -d build/signatures ]; then cp -r signatures build/; fi
	@echo ""
	@echo "Built: build/guardian.exe"
	@echo "Copy build/guardian.exe + build/signatures/ to your Windows VM"

build/guardian.exe: $(WIN_SRCS) | build
	$(WIN_CXX) $(WIN_FLAGS) $(WIN_SRCS) -o $@ $(WIN_FLAGS)

build:
	mkdir -p build

clean:
	rm -rf build quarantine guardian_baseline.db
