# Host unit tests for ministack's pure-logic modules.
#   make test   builds and runs all tests, plain and with ASan/UBSan
SRC     := ../../src
INC     := ../../include
CC      ?= cc
CFLAGS  := -Wall -Wextra -Werror -std=c99 -O2 -g -I$(INC) -I../../../udpfs/tests/host
ASAN    := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
TESTS   := test_dhcp test_dhcp_client test_ip_route
OUT     := build

test_dhcp_SRCS := test_dhcp.c $(SRC)/dhcp_proto.c
test_ip_route_SRCS := test_ip_route.c
# dhcp.c against faked IOP/ministack calls: stubs/ shadows the IOP headers
test_dhcp_client_SRCS := test_dhcp_client.c $(SRC)/dhcp.c $(SRC)/dhcp_proto.c
$(OUT)/plain/test_dhcp_client $(OUT)/asan/test_dhcp_client: CFLAGS := -Istubs $(CFLAGS)

.PHONY: test plain asan clean
test: plain asan

plain: $(TESTS:%=$(OUT)/plain/%)
	@rc=0; for t in $^; do echo "== $$t"; ./$$t || rc=1; done; exit $$rc

asan: $(TESTS:%=$(OUT)/asan/%)
	@rc=0; for t in $^; do echo "== $$t"; ./$$t || rc=1; done; exit $$rc

.SECONDEXPANSION:
$(OUT)/plain/%: $$(%_SRCS) $(wildcard $(INC)/*.h stubs/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $($*_SRCS)

$(OUT)/asan/%: $$(%_SRCS) $(wildcard $(INC)/*.h stubs/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(ASAN) -o $@ $($*_SRCS)

clean:
	rm -rf build
