CC = gcc
OUTPUT = prueba
BUILD_DIR = build
SRC_DIR = src
INCLUDE_DIR = include
TESTS_DIR = tests
LIB_NAME = libcrypto
STATIC_LIB = $(BUILD_DIR)/$(LIB_NAME).a
SHARED_LIB = $(BUILD_DIR)/$(LIB_NAME).so

HAS_AES_NI := $(shell grep -q ' aes ' /proc/cpuinfo && echo "YES")
HAS_AVX2   := $(shell grep -q ' avx2 ' /proc/cpuinfo && echo "YES")
HAS_VAES   := $(shell grep -q ' vaes ' /proc/cpuinfo && echo "YES")

COMMON_FLAGS = -O3 -g -march=native -mtune=native -flto -I$(INCLUDE_DIR) -lm
SECURITY_FLAGS = -fstack-protector-strong -fPIE -pie -D_FORTIFY_SOURCE=2
CFLAGS = $(COMMON_FLAGS) $(SECURITY_FLAGS) -MMD -MP

HEADERS_AES = $(INCLUDE_DIR)/aes_ctx.h $(INCLUDE_DIR)/aes.h $(INCLUDE_DIR)/rng.h
CFLAGS_AES = $(CFLAGS) -funroll-loops -fomit-frame-pointer
ifeq ($(HAS_AES_NI), "YES")
	CFLAGS_AES += -maes
	@echo "Info: Compiling with AES-NI support (-maes)"
endif
ifeq ($(HAS_AVX2), "YES")
	CFLAGS_AES += -mavx2
	@echo "Info: Compiling with AVX2 support (-mavx2)"
endif
ifeq ($(HAS_VAES), "YES")
	CFLAGS_AES += -mvaes
	@echo "Info: Compiling with VAES support (-mvaes)"
endif

HEADERS_SHA = $(INCLUDE_DIR)/sha256.h $(INCLUDE_DIR)/sha256_ctx.h
CFLAGS_SHA = $(CFLAGS) -msha -funroll-loops -fomit-frame-pointer
HEADERS_CHACHA20 = $(INCLUDE_DIR)/chacha20_ctx.h $(INCLUDE_DIR)/chacha20.h $(INCLUDE_DIR)/rng.h
CFLAGS_CHACHA20 = $(CFLAGS) -fstrict-aliasing -fno-plt -fomit-frame-pointer
HEADERS_SM4 = $(INCLUDE_DIR)/sm4_ctx.h $(INCLUDE_DIR)/sm4.h $(INCLUDE_DIR)/rng.h
CFLAGS_SM4 = $(CFLAGS) -funroll-loops -ftree-vectorize

DEBUG_FLAGS = -ggdb3 -fno-omit-frame-pointer

SRC_COMMON = $(SRC_DIR)/core/rng.c
SRC_AES = $(SRC_DIR)/core/aes.c $(SRC_DIR)/structures/aes_ctx.c
SRC_AES_ASM = $(SRC_DIR)/asm/aes.s
SRC_SHA = $(SRC_DIR)/core/sha256.c $(SRC_DIR)/structures/sha256_ctx.c
SRC_CHACHA20 = $(SRC_DIR)/core/chacha20.c $(SRC_DIR)/structures/chacha20_ctx.c
SRC_SM4 = $(SRC_DIR)/core/sm4.c $(SRC_DIR)/structures/sm4_ctx.c

OBJ_COMMON = $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRC_COMMON))
OBJ_AES = $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRC_AES))
OBJ_AES_ASM = $(patsubst $(SRC_DIR)/%.s,$(BUILD_DIR)/%.o,$(SRC_AES_ASM))
OBJ_SHA = $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRC_SHA))
OBJ_CHACHA20 = $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRC_CHACHA20))
OBJ_SM4 = $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRC_SM4))

OBJ_ALL = $(OBJ_COMMON) $(OBJ_AES) $(OBJ_AES_ASM) $(OBJ_SHA) $(OBJ_CHACHA20) $(OBJ_SM4)

TEST_MAIN_OBJ = $(BUILD_DIR)/main.o
TEST_AES_OBJ = $(BUILD_DIR)/test_aes.o
TEST_SHA_OBJ = $(BUILD_DIR)/test_sha.o
TEST_CHACHA20_OBJ = $(BUILD_DIR)/test_chacha20.o
TEST_SM4_OBJ = $(BUILD_DIR)/test_sm4.o

DEPS = $(OBJ_ALL:.o=.d) $(TEST_MAIN_OBJ:.o=.d) $(TEST_AES_OBJ:.o=.d) $(TEST_SHA_OBJ:.o=.d) $(TEST_CHACHA20_OBJ:.o=.d) $(TEST_SM4_OBJ:.o=.d)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

.PHONY: check_aes_support
check_aes_support:
	@if [ "$(HAS_AES_NI)" != "YES" ]; then \
		echo "****************************************************************"; \
		echo "ERROR: Your CPU doesn't support AES-NI."; \
		echo "The super duper ultra galaxy phantom 4 magnum ultimate High-performance AES lib can't compile."; \
		echo "****************************************************************"; \
		exit 1; \
	fi
	@if [ "$(HAS_AVX2)" != "YES" ]; then \
		echo "ERROR: Your CPU doesn't support AVX2."; \
		echo "The super duper ultra galaxy phantom 4 magnum ultimate High-performance AES lib can't compile."; \
		echo "****************************************************************"; \
		exit 1; \
	fi
	@echo "Check: CPU support AES-NI and AVX2."

$(OBJ_COMMON): $(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	@echo "Compiling (Common): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJ_AES): $(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR) check_aes_support
	@echo "Compiling (AES): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_AES) -c $< -o $@

$(OBJ_AES_ASM): $(BUILD_DIR)/%.o: $(SRC_DIR)/%.s | $(BUILD_DIR)
	@echo "Ensamblando (ASM): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJ_SHA): $(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	@echo "Compiling (SHA): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_SHA) -c $< -o $@

$(OBJ_CHACHA20): $(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	@echo "Compiling (ChaCha20): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_CHACHA20) -c $< -o $@

$(OBJ_SM4): $(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	@echo "Compiling (SM4): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_SM4) -c $< -o $@

$(TEST_MAIN_OBJ): $(SRC_DIR)/main.c | $(BUILD_DIR)
	@echo "Compiling (Test Main): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

$(TEST_AES_OBJ): $(TESTS_DIR)/test_aes.c | $(BUILD_DIR)
	@echo "Compiling (Test AES): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_AES) -c $< -o $@

$(TEST_SHA_OBJ): $(TESTS_DIR)/test_sha.c | $(BUILD_DIR)
	@echo "Compiling (Test SHA): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_SHA) -c $< -o $@

$(TEST_CHACHA20_OBJ): $(TESTS_DIR)/test_chacha20.c | $(BUILD_DIR)
	@echo "Compiling (Test ChaCha20): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_CHACHA20) -c $< -o $@

$(TEST_SM4_OBJ): $(TESTS_DIR)/test_sm4.c | $(BUILD_DIR)
	@echo "Compiling (Test SM4): $<"
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_SM4) -c $< -o $@


$(STATIC_LIB): $(OBJ_ALL)
	ar rcs $@ $^

$(SHARED_LIB): $(OBJ_ALL)
	$(CC) -shared -fPIC -o $@ $^

.PHONY: all clean test performance audit install uninstall check_aes_support
all: $(STATIC_LIB) $(SHARED_LIB)

test: test_aes test_sha test_chacha20 test_sm4

test_aes: $(TEST_MAIN_OBJ) $(OBJ_AES) $(OBJ_AES_ASM) $(OBJ_COMMON)
	@echo "Linking (Test AES)..."
	$(CC) $(CFLAGS_AES) $^ -o $(BUILD_DIR)/$(OUTPUT)
	$(BUILD_DIR)/$(OUTPUT)

test_sha: $(TEST_MAIN_OBJ) $(OBJ_SHA)
	@echo "Linking (Test SHA)..."
	$(CC) $(CFLAGS_SHA) $^ -o $(BUILD_DIR)/$(OUTPUT)
	$(BUILD_DIR)/$(OUTPUT)

test_chacha20: $(TEST_MAIN_OBJ) $(OBJ_CHACHA20) $(OBJ_COMMON)
	@echo "Linking (Test ChaCha20)..."
	$(CC) $(CFLAGS_CHACHA20) $^ -o $(BUILD_DIR)/$(OUTPUT)
	$(BUILD_DIR)/$(OUTPUT)

test_sm4: $(TEST_MAIN_OBJ) $(OBJ_SM4) $(OBJ_COMMON)
	@echo "Linking (Test SM4)..."
	$(CC) $(CFLAGS_SM4) $^ -o $(BUILD_DIR)/$(OUTPUT)
	$(BUILD_DIR)/$(OUTPUT)

performance: performance_aes performance_sha performance_chacha20

performance_aes: $(TEST_AES_OBJ) $(OBJ_AES) $(OBJ_AES_ASM) $(OBJ_COMMON)
	@echo "Linking (Perf AES)..."
	$(CC) $(CFLAGS_AES) $^ -o $(BUILD_DIR)/$(OUTPUT)
	perf stat -e cycles,instructions,cache-misses,cache-references $(BUILD_DIR)/$(OUTPUT)

performance_sha: $(TEST_SHA_OBJ) $(OBJ_SHA)
	@echo "Linking (Perf SHA)..."
	$(CC) $(CFLAGS_SHA) $^ -o $(BUILD_DIR)/$(OUTPUT)
	perf record $(BUILD_DIR)/$(OUTPUT)
	perf report

performance_chacha20: $(TEST_CHACHA20_OBJ) $(OBJ_CHACHA20) $(OBJ_COMMON)
	@echo "Linking (Perf ChaCha20)..."
	$(CC) $(CFLAGS_CHACHA20) $^ -o $(BUILD_DIR)/$(OUTPUT)
	perf stat -e cycles,instructions,cache-misses,cache-references $(BUILD_DIR)/$(OUTPUT)

performance_sm4: $(TEST_SM4_OBJ) $(OBJ_SM4) $(OBJ_COMMON)
	@echo "Linking (Perf SM4)..."
	$(CC) $(CFLAGS_SM4) $^ -o $(BUILD_DIR)/$(OUTPUT) -lm
	perf stat -e cycles,instructions,cache-misses,cache-references $(BUILD_DIR)/$(OUTPUT)

audit: audit_aes audit_chacha20

audit_aes: $(TEST_AES_OBJ) $(OBJ_AES) $(OBJ_AES_ASM) $(OBJ_COMMON)
	@echo "Linking (Audit AES)..."
	$(CC) $(CFLAGS_AES) $^ -o $(BUILD_DIR)/$(OUTPUT)
	sudo perf stat -e cycles,instructions,cache-misses,branch-misses --repeat 100 --pre "sync && echo 3 > /proc/sys/vm/drop_caches" $(BUILD_DIR)/$(OUTPUT)

audit_chacha20: $(TEST_CHACHA20_OBJ) $(OBJ_CHACHA20) $(OBJ_COMMON)
	@echo "Linking (Audit ChaCha20)..."
	$(CC) $(CFLAGS_CHACHA20) $^ -o $(BUILD_DIR)/$(OUTPUT)
	sudo perf stat -e cycles,instructions,cache-misses,branch-misses --repeat 100 --pre "sync && echo 3 > /proc/sys/vm/drop_caches" $(BUILD_DIR)/$(OUTPUT)


install: all
	sudo mkdir -p /usr/include/crypto
	sudo cp include/*.h /usr/include/crypto/
	sudo cp $(STATIC_LIB) /usr/lib/
	sudo cp $(SHARED_LIB) /usr/lib/
	sudo ldconfig

uninstall:
	sudo rm -f /usr/lib/$(LIB_NAME).a
	sudo rm -f /usr/lib/$(LIB_NAME).so
	sudo rm -rf /usr/include/crypto
	sudo ldconfig

clean:
	rm -f $(OUTPUT) perf.data
	rm -rf $(BUILD_DIR)
	find . -type f -name "*.o" -delete
	find . -type f -name "*.d" -delete

-include $(DEPS)