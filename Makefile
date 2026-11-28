# ltesim —— 4G PHY-less 测试 UE 的用户面库
#
# 这个 Makefile 只构建**不依赖 open5gs 的部分**：
#   gtpu / tun / bearer / session / uplane
# 目的很明确 —— 这些是数据面上最容易静默出错的地方，必须能在任何一台
# 装有 gcc 的机器上独立编译、独立测试，而不需要先搭出整个 5G/4G 核心网。
#
# 完整的 UE（NAS + S1AP）见 docs/BUILD.md；它需要 open5gs 的 ASN.1 库。

CC     ?= cc
AR     ?= ar
CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra -Werror -std=c11 -D_DEFAULT_SOURCE -Isrc
LDLIBS += -pthread

LIB_SRC = src/gtpu.c src/tun.c src/bearer.c src/session.c src/uplane.c
LIB_OBJ = $(LIB_SRC:.c=.o)
LIB     = libltesim.a

TESTS   = test_gtpu test_bearer test_session

.PHONY: all check clean

all: $(LIB)

$(LIB): $(LIB_OBJ)
	$(AR) rcs $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

build/%: tests/%.c $(LIB)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $< $(LIB) $(LDLIBS)

check: $(addprefix build/,$(TESTS))
	@set -e; for t in $(addprefix build/,$(TESTS)); do \
		echo "=== $$t"; ./$$t; \
	done
	@echo "=== 全部通过"

clean:
	rm -rf build $(LIB_OBJ) $(LIB)
