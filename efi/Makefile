# Builds UEFI applications with clang + lld (no gnu-efi needed).
# Run inside the qnx-at-tpmtools container:  make -C efi
CC      = clang
CFLAGS  = -target x86_64-unknown-windows -ffreestanding -fno-stack-protector -fshort-wchar \
          -mno-red-zone -fno-builtin -O2 -Wall -Wextra -Wno-unused-parameter
LDFLAGS = -target x86_64-unknown-windows -nostdlib -fuse-ld=lld \
          -Wl,-entry:efi_main -Wl,-subsystem:efi_application

all: tcg-probe.efi qnx-loader.efi

%.efi: %.c efi_min.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

tcg-probe.efi: tcg_probe.c efi_min.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

qnx-loader.efi: qnx_loader.c efi_min.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f *.efi *.lib
