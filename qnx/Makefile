# Cross-build for QNX SDP 8.0 (source ~/qnx800/qnxsdp-env.sh first).
#   make            -> x86_64 binaries in build/x86_64/
#   make ARCH=aarch64le
# attestd links against the tpm2-tss and OpenSSL libraries that ship with
# SDP 8.0 (package com.qnx.qnx800.target.security.tcg).
ARCH       ?= x86_64
QCC        ?= qcc
VARIANT     = $(if $(filter aarch64le,$(ARCH)),gcc_ntoaarch64le,gcc_ntox86_64)
OUT         = build/$(ARCH)
CFLAGS      = -V$(VARIANT) -O2 -Wall -Wextra -std=gnu11

all: $(OUT)/tpm-tis $(OUT)/v2/tpm-tis $(OUT)/tpm-sup $(OUT)/libtcti_tis.so.1 $(OUT)/naive/libtcti_tis.so.1 $(OUT)/ctrl-loop $(OUT)/restart-probe $(OUT)/attestd

$(OUT):
	mkdir -p $@

$(OUT)/tpm-tis: tpm-tis/main.c ../src/tis.c ../src/tis.h tpm-tis/tpm_devctl.h | $(OUT)
	$(QCC) $(CFLAGS) -o $@ tpm-tis/main.c ../src/tis.c

# A second build that reports version=2 and polls the status register instead
# of waiting for the TPM's interrupt, for the update run in the live image.
$(OUT)/v2/tpm-tis: tpm-tis/main.c ../src/tis.c ../src/tis.h tpm-tis/tpm_devctl.h | $(OUT)
	mkdir -p $(OUT)/v2
	$(QCC) $(CFLAGS) -DTPM_TIS_VERSION='"2"' -DTPM_TIS_POLL -o $@ tpm-tis/main.c ../src/tis.c

# Keeps tpm-tis running; starts it under its secpol type when a policy is in force.
$(OUT)/tpm-sup: tpm-sup/main.c | $(OUT)
	$(QCC) $(CFLAGS) -o $@ $< -lsecpol

# Standard TSS2 TCTI module over /dev/tpm0, loaded by QNX's tabrm (-t / tabrm.cfg)
# and by tpm2-tools through tctildr. Builds against the SDP's tss2 headers.
$(OUT)/libtcti_tis.so.1: tcti-tis/tcti_tis.c tpm-tis/tpm_devctl.h | $(OUT)
	$(QCC) $(CFLAGS) -shared -fPIC -Wl,-soname,libtcti_tis.so.1 -o $@ $<

# A test build of the TCTI module that resends after any lost connection, the
# baseline for at-live.sh naive in the live image; never used otherwise.
$(OUT)/naive/libtcti_tis.so.1: tcti-tis/tcti_tis.c tpm-tis/tpm_devctl.h | $(OUT)
	mkdir -p $(OUT)/naive
	$(QCC) $(CFLAGS) -DTCTI_TIS_RESEND_ALWAYS -shared -fPIC -Wl,-soname,libtcti_tis.so.1 -o $@ $<

$(OUT)/tis-selftest: ../host/tis_selftest.c ../src/tis.c ../src/tpm_cmd.c | $(OUT)
	@echo "host-only test; see host/run-qtest.sh"

$(OUT)/ctrl-loop: ../demo/ctrl_loop.c | $(OUT)
	$(QCC) $(CFLAGS) -o $@ $<

# Time from killing the driver to the first good TPM response through tabrm.
$(OUT)/restart-probe: ../demo/restart_probe.c | $(OUT)
	$(QCC) $(CFLAGS) -o $@ $< -ltss2-tctildr

$(OUT)/attestd: ../agent/attestd.c | $(OUT)
	$(QCC) $(CFLAGS) -o $@ $< -ltss2-esys -ltss2-mu -ltss2-rc -ltss2-tctildr -lcrypto -lsocket

clean:
	rm -rf build
