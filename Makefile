CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Wpedantic -std=c11
CPPFLAGS += -Ihost -Ithird_party/zsdr/include -Ifirmware/main
LDLIBS += -lm

BUILD := build
ZBDECODE_SRCS := host/zbdecode.c host/zbdecode_main.c third_party/zsdr/ieee154_phy.c
ZBDECODE_OBJS := $(patsubst %.c,$(BUILD)/%.o,$(ZBDECODE_SRCS))
TEST_OBJS := $(patsubst %.c,$(BUILD)/%.o,tests/test_zbdecode.c host/zbdecode.c third_party/zsdr/ieee154_phy.c)
MAC_TEST_OBJS := $(patsubst %.c,$(BUILD)/%.o,tests/test_zb_mac.c)
NWK_TEST_OBJS := $(patsubst %.c,$(BUILD)/%.o,tests/test_zb_nwk.c)
CCM_TEST_OBJS := $(patsubst %.c,$(BUILD)/%.o,tests/test_zb_ccm.c firmware/main/zb_aes.c firmware/main/zb_ccm.c)
SEC_TEST_OBJS := $(patsubst %.c,$(BUILD)/%.o,tests/test_zb_sec.c firmware/main/zb_aes.c firmware/main/zb_ccm.c firmware/main/zb_sec.c)
JOIN_TEST_OBJS := $(patsubst %.c,$(BUILD)/%.o,tests/test_zb_join.c)

.PHONY: all test clean

all: $(BUILD)/zbdecode $(BUILD)/test_zbdecode

$(BUILD)/zbdecode: $(ZBDECODE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/test_zbdecode: $(TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/%.o: %.c host/zbdecode.h firmware/main/zb_mac.h firmware/main/zb_nwk.h third_party/zsdr/include/zsdr/ieee154_phy.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/test_zb_mac: $(MAC_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD)/test_zb_nwk: $(NWK_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD)/test_zb_ccm: $(CCM_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD)/test_zb_sec: $(SEC_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD)/test_zb_join: $(JOIN_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

test: $(BUILD)/test_zbdecode $(BUILD)/test_zb_mac $(BUILD)/test_zb_nwk $(BUILD)/test_zb_ccm $(BUILD)/test_zb_sec $(BUILD)/test_zb_join
	$(BUILD)/test_zbdecode
	$(BUILD)/test_zb_mac
	$(BUILD)/test_zb_nwk
	$(BUILD)/test_zb_ccm
	$(BUILD)/test_zb_sec
	$(BUILD)/test_zb_join
	python3 -B -m unittest discover -s tests -p 'test_*.py'
	python3 -B -m unittest discover -s firmware/tests -p 'test_*.py'

clean:
	rm -rf $(BUILD) tools/__pycache__ tests/__pycache__
