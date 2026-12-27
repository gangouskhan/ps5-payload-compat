SDK ?= $(if $(PS5_PAYLOAD_SDK),$(PS5_PAYLOAD_SDK),/opt/ps5-payload-sdk)
CRYPTO ?= $(SDK)/target/user/homebrew
SRC := src/main.c src/scan.c src/store.c src/web.c src/platform.c src/targets.c
WARN := -Wall -Wextra -Werror
INCLUDE := -Isrc -Igenerated
HOST_CC ?= clang
HOST_FLAGS ?= -O2 -g

.PHONY: all host ps5 test clean
all: host ps5
generated/assets.h: web/index.html web/app.js web/style.css tools/embed.py
	python3 tools/embed.py
host: build/payload-compat-host
build/payload-compat-host: $(SRC) src/compat.h generated/rules.h generated/assets.h
	mkdir -p build
	$(HOST_CC) $(HOST_FLAGS) $(WARN) $(INCLUDE) $(SRC) -o $@ -lcrypto
ps5: build/payload-compat-auto14.elf
build/payload-compat-auto14.elf: $(SRC) src/compat.h generated/rules.h generated/assets.h
	mkdir -p build
	PS5_PAYLOAD_SDK="$(SDK)" "$(SDK)/bin/prospero-clang" -O2 -g $(WARN) $(INCLUDE) -I"$(CRYPTO)/include" -DPLATFORM_PS5 $(SRC) -o $@ -L"$(CRYPTO)/lib" -lcrypto -lkernel_sys -lpthread -lSceSystemService -lSceUserService
test: host
	python3 tests/test_app.py
clean:
	rm -f build/payload-compat-host build/payload-compat-auto14.elf generated/assets.h
