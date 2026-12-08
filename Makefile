CLANG ?= clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')
BUILD_DIR := build
BPF_SRC := bpf/arixshield_xdp.c
BPF_OBJ := $(BUILD_DIR)/arixshield_xdp.o

CFLAGS := -O2 -g -Wall -Wextra -target bpf -D__TARGET_ARCH_$(ARCH)
INCLUDES := -I/usr/include/$(shell uname -m)-linux-gnu -I/usr/include

.PHONY: all clean install

all: $(BPF_OBJ)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BPF_OBJ): $(BPF_SRC) | $(BUILD_DIR)
	$(CLANG) $(CFLAGS) $(INCLUDES) -c $< -o $@

install: all
	install -d /opt/arixshield-lite/build /etc/arixshield-lite
	@if [ "$$(realpath $(BPF_OBJ))" != "$$(realpath /opt/arixshield-lite/build/arixshield_xdp.o 2>/dev/null || echo '')" ]; then \
		install -m 644 $(BPF_OBJ) /opt/arixshield-lite/build/arixshield_xdp.o; \
	fi
	@if [ ! -f /etc/arixshield-lite/arixshield.conf ]; then \
		install -m 644 config/arixshield.conf /etc/arixshield-lite/arixshield.conf; \
	fi
	install -m 755 scripts/arixshield.sh /usr/local/bin/arixshield

clean:
	rm -rf $(BUILD_DIR)
