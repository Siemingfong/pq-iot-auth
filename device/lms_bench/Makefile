# lms_bench: LMS/HSS (RFC 8554) signing benchmark for FIT IoT-LAB M3 nodes (STM32F103, Cortex-M3).
# Build on the IoT-LAB frontend:  source /opt/riot.source && make BOARD=iotlab-m3
APPLICATION = lms_bench
BOARD ?= iotlab-m3
RIOTBASE ?= $(HOME)/RIOT

EXTERNAL_MODULE_DIRS += $(CURDIR)
USEMODULE += hashsigs
USEMODULE += hashes
# SHA-256 used by hash-sigs: its portable C code (default) or RIOT's sys/hashes
SHA ?= hashsigs
ifeq (riot,$(SHA))
  CFLAGS += '-DEXT_SHA256_H="riot_sha256.h"'
endif
CFLAGS += -DSHA_NAME=\"$(SHA)\"
USEMODULE += ztimer ztimer_usec
USEMODULE += random
USEMODULE += malloc_monitor
USEMODULE += shell shell_cmds_default ps
FEATURES_REQUIRED += periph_flashpage

# MODE=bench (timing/energy sweep) or MODE=crash (signing under power cuts, see README)
MODE ?= bench
ifeq (crash,$(MODE))
  STRATEGY ?= ahead
  EVERY ?= 16
  CFLAGS += -DMODE_CRASH -DEVERY=$(EVERY)
  ifeq (ahead,$(STRATEGY))
    CFLAGS += -DSTRATEGY_AHEAD=1
  else
    CFLAGS += -DSTRATEGY_AHEAD=0
  endif
endif
# paint the main stack so that its peak use can be measured
CFLAGS += -DSCHED_TEST_STACK=1

# working-key memory target for hash-sigs (bytes) and aux data kept from key generation
MEM_TARGET ?= 8192
AUX_LEN ?= 1024
CFLAGS += -DMEM_TARGET=$(MEM_TARGET) -DAUX_LEN=$(AUX_LEN)
ifneq (,$(filter native%,$(BOARD)))
  CFLAGS += -DTHREAD_STACKSIZE_MAIN=65536   # functional tests on the host
  CFLAGS += -DFLASHPAGE_SIZE=2048 -DFLASHPAGE_NUMOF=16   # same page size as the STM32F103
else
  # hash-sigs' hss_generate_working_key alone has a 10.3 KB frame (gcc -fstack-usage)
  CFLAGS += -DTHREAD_STACKSIZE_MAIN=16384
endif
# hash-sigs is benchmarked as shipped: optimise for speed
CFLAGS_OPT = -O2
CFLAGS += $(EXTRA_CFLAGS)

DEVELHELP ?= 0
QUIET ?= 1
include $(RIOTBASE)/Makefile.include
