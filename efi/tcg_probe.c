/*
 * tcg-probe.efi: booted by OVMF as \EFI\BOOT\BOOTX64.EFI. Copies the TCG2
 * (crypto-agile) event log and the SHA-256 values of PCR0-7 out through the
 * QEMU debug console port (isa-debugcon, iobase 0xe9), then powers off.
 *
 * Framing on the port:  "QTCG" u32le(len) <event log bytes>
 *                       "QPCR" u32le(len) <TPM2_PCR_Read response>
 *                       "QEND"
 */
#include "efi_min.h"

#define DEBUGCON_PORT 0xE9

static void outb(UINT16 port, UINT8 v) { __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(port)); }

static void put(const void *p, UINTN n)
{
	const UINT8 *b = p;
	while (n--)
		outb(DEBUGCON_PORT, *b++);
}

static void put_u32(UINT32 v) { put(&v, 4); }

static void frame(const char tag[4], const void *p, UINT32 n)
{
	put(tag, 4);
	put_u32(n);
	put(p, n);
}

void *memset(void *d, int c, UINTN n) { UINT8 *p = d; while (n--) *p++ = (UINT8)c; return d; }
void *memcpy(void *d, const void *s, UINTN n) { UINT8 *p = d; const UINT8 *q = s; while (n--) *p++ = *q++; return d; }

static UINT32 rd32(const UINT8 *p) { return p[0] | p[1] << 8 | p[2] << 16 | (UINT32)p[3] << 24; }
static UINT16 rd16(const UINT8 *p) { return (UINT16)(p[0] | p[1] << 8); }

/*
 * Size of one TCG_PCR_EVENT2 at p, using the digest sizes announced in the
 * Spec ID event at the start of the log.
 */
static UINTN event2_size(const UINT8 *p, const UINT16 *alg_ids, const UINT16 *alg_sizes, UINT32 nalg)
{
	const UINT8 *q = p + 8;            /* PCRIndex, EventType */
	UINT32 count = rd32(q);
	q += 4;
	for (UINT32 i = 0; i < count; i++) {
		UINT16 alg = rd16(q);
		UINT16 size = 0;
		for (UINT32 j = 0; j < nalg; j++)
			if (alg_ids[j] == alg)
				size = alg_sizes[j];
		if (!size)
			return 0;
		q += 2 + size;
	}
	return (UINTN)(q - p) + 4 + rd32(q);
}

static EFI_GUID tcg2_guid = EFI_TCG2_PROTOCOL_GUID;
static UINT8 rsp[1024];

/* Event log copy left by qnx-loader.efi, when the probe runs as its payload. */
static void dump_handoff(EFI_SYSTEM_TABLE *st)
{
	static const UINT8 guid[16] = { 0x0a, 0x5e, 0x1c, 0x6f, 0x9d, 0x3b, 0x2e, 0x4c,
	                                0x9a, 0x41, 0x51, 0xf0, 0xc7, 0xd2, 0xe8, 0xb3 };
	for (UINTN i = 0; i < st->NumberOfTableEntries; i++) {
		const UINT8 *g = (const UINT8 *)&st->ConfigurationTable[i].VendorGuid;
		UINTN k = 0;
		while (k < 16 && g[k] == guid[k])
			k++;
		if (k == 16) {
			const UINT8 *h = st->ConfigurationTable[i].VendorTable;
			frame("QHND", h, rd32(h + 8) + rd32(h + 12));
		}
	}
}

EFI_STATUS efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
	EFI_BOOT_SERVICES *bs = st->BootServices;
	EFI_TCG2_PROTOCOL *tcg2 = 0;
	EFI_PHYSICAL_ADDRESS log = 0, last = 0;
	BOOLEAN truncated = 0;
	(void)image;

	bs->SetWatchdogTimer(0, 0, 0, 0);
	st->ConOut->OutputString(st->ConOut, L"tcg-probe: reading TCG2 event log\r\n");

	if (EFI_ERROR(bs->LocateProtocol(&tcg2_guid, 0, (void **)&tcg2)) || !tcg2) {
		put("QERR", 4);
		put_u32(1);
		goto out;
	}
	if (EFI_ERROR(tcg2->GetEventLog(tcg2, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &log, &last, &truncated)) ||
	    !log) {
		put("QERR", 4);
		put_u32(2);
		goto out;
	}

	{
		/* First event: TCG_PCR_EVENT (SHA1 layout) carrying TCG_EfiSpecIDEventStruct. */
		const UINT8 *p = (const UINT8 *)(UINTN)log;
		UINT32 spec_size = rd32(p + 28);
		const UINT8 *spec = p + 32;
		UINT32 nalg = rd32(spec + 24);
		UINT16 ids[8], sizes[8];
		UINTN total;
		if (nalg > 8)
			nalg = 8;
		for (UINT32 i = 0; i < nalg; i++) {
			ids[i] = rd16(spec + 28 + 4 * i);
			sizes[i] = rd16(spec + 30 + 4 * i);
		}
		total = 32 + spec_size;
		if (last > log)
			total = (UINTN)(last - log) + event2_size((const UINT8 *)(UINTN)last, ids, sizes, nalg);
		frame("QTCG", p, (UINT32)total);
	}

	{
		/* TPM2_PCR_Read(sha256, PCR0-7) */
		static UINT8 cmd[] = {
			0x80, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x01, 0x7E,
			0x00, 0x00, 0x00, 0x01, 0x00, 0x0B, 0x03, 0xFF, 0x00, 0x00,
		};
		if (!EFI_ERROR(tcg2->SubmitCommand(tcg2, sizeof cmd, cmd, sizeof rsp, rsp)))
			frame("QPCR", rsp, (rsp[2] << 24) | (rsp[3] << 16) | (rsp[4] << 8) | rsp[5]);
	}
	dump_handoff(st);
	put("QEND", 4);
	st->ConOut->OutputString(st->ConOut, L"tcg-probe: done\r\n");

out:
	st->RuntimeServices->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, 0);
	return EFI_SUCCESS;
}
