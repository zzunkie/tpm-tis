/*
 * qnx-loader.efi: measured-boot shim for QNX, installed as
 * \EFI\BOOT\BOOTX64.EFI next to the QNX boot image \EFI\QNX\IFS.EFI.
 *
 *  1. LoadImage() the QNX image from the same ESP. UEFI firmware measures it
 *     into PCR4 (EV_EFI_BOOT_SERVICES_APPLICATION) before it can run.
 *  2. Find the image filesystem (IFS) inside the loaded image and measure
 *     every regular file into PCR9 (EV_IPL, event data "ifs:<path>"), so a
 *     verifier can name the file that changed, not only "the image changed".
 *  3. Copy the complete TCG2 event log, which now includes those measurements,
 *     into reserved memory at a fixed address (QNX_TCG_LOG_PHYS, falling back
 *     to the highest free page below 4 GiB), behind a small header. Publish it
 *     as an EFI configuration table and in the child's load options
 *     ("tcglog=0x..."), then StartImage() the QNX image.
 *
 * The QNX attestation agent maps the copy with mmap_device_memory() and
 * sends it to the verifier alongside each quote. Events the firmware adds
 * after the copy (ExitBootServices, PCR5) are known strings the verifier
 * appends itself.
 */
#include "efi_min.h"

#define QNX_IMAGE_PATH L"\\EFI\\QNX\\IFS.EFI"
#define QNX_TCG_LOG_PHYS 0x10000000ULL /* 256 MiB; attestd -f phys:0x10000000 */
#define IFS_PCR 9

/* {6f1c5e0a-3b9d-4c2e-9a41-51f0c7d2e8b3} */
#define QNX_TCG_LOG_GUID \
	{ 0x6f1c5e0a, 0x3b9d, 0x4c2e, { 0x9a, 0x41, 0x51, 0xf0, 0xc7, 0xd2, 0xe8, 0xb3 } }

struct qnx_tcg_log_hdr {
	UINT8 magic[8];        /* "QNXTCGL1" */
	UINT32 header_size;
	UINT32 log_size;
	UINT64 log_phys;       /* firmware's own copy, for reference */
};

void *memset(void *d, int c, UINTN n) { UINT8 *p = d; while (n--) *p++ = (UINT8)c; return d; }
void *memcpy(void *d, const void *s, UINTN n) { UINT8 *p = d; const UINT8 *q = s; while (n--) *p++ = *q++; return d; }

static UINT32 rd32(const UINT8 *p) { return p[0] | p[1] << 8 | p[2] << 16 | (UINT32)p[3] << 24; }
static UINT16 rd16(const UINT8 *p) { return (UINT16)(p[0] | p[1] << 8); }

static EFI_SYSTEM_TABLE *ST;

static void say(CHAR16 *s) { ST->ConOut->OutputString(ST->ConOut, s); }

static void say_hex(UINT64 v)
{
	CHAR16 buf[19];
	buf[0] = L'0';
	buf[1] = L'x';
	for (int i = 0; i < 16; i++) {
		UINT8 n = (UINT8)((v >> (60 - 4 * i)) & 0xF);
		buf[2 + i] = (CHAR16)(n < 10 ? L'0' + n : L'a' + n - 10);
	}
	buf[18] = 0;
	say(buf);
}

static UINTN dp_len(const EFI_DEVICE_PATH_PROTOCOL *n) { return n->Length[0] | n->Length[1] << 8; }
static int dp_end(const EFI_DEVICE_PATH_PROTOCOL *n) { return n->Type == 0x7F && n->SubType == 0xFF; }

static UINTN wstrlen(const CHAR16 *s) { UINTN n = 0; while (s[n]) n++; return n; }

/* Device path of the ESP partition followed by a file path node. */
static EFI_DEVICE_PATH_PROTOCOL *file_path(EFI_BOOT_SERVICES *bs, EFI_DEVICE_PATH_PROTOCOL *dev,
                                           const CHAR16 *path)
{
	UINTN dev_size = 0, name_size = (wstrlen(path) + 1) * 2;
	const EFI_DEVICE_PATH_PROTOCOL *n = dev;
	UINT8 *buf, *p;
	while (!dp_end(n)) {
		dev_size += dp_len(n);
		n = (const EFI_DEVICE_PATH_PROTOCOL *)((const UINT8 *)n + dp_len(n));
	}
	if (EFI_ERROR(bs->AllocatePool(EfiLoaderData, dev_size + 4 + name_size + 4, (void **)&buf)))
		return 0;
	memcpy(buf, dev, dev_size);
	p = buf + dev_size;
	p[0] = 4;  /* MEDIA_DEVICE_PATH */
	p[1] = 4;  /* MEDIA_FILEPATH_DP */
	p[2] = (UINT8)((4 + name_size) & 0xFF);
	p[3] = (UINT8)((4 + name_size) >> 8);
	memcpy(p + 4, path, name_size);
	p += 4 + name_size;
	p[0] = 0x7F;
	p[1] = 0xFF;
	p[2] = 4;
	p[3] = 0;
	return (EFI_DEVICE_PATH_PROTOCOL *)buf;
}

static UINTN event2_size(const UINT8 *p, const UINT16 *ids, const UINT16 *sizes, UINT32 nalg)
{
	const UINT8 *q = p + 8;
	UINT32 count = rd32(q);
	q += 4;
	for (UINT32 i = 0; i < count; i++) {
		UINT16 alg = rd16(q), size = 0;
		for (UINT32 j = 0; j < nalg; j++)
			if (ids[j] == alg)
				size = sizes[j];
		if (!size)
			return 0;
		q += 2 + size;
	}
	return (UINTN)(q - p) + 4 + rd32(q);
}

static UINTN log_size(EFI_PHYSICAL_ADDRESS log, EFI_PHYSICAL_ADDRESS last)
{
	const UINT8 *p = (const UINT8 *)(UINTN)log;
	UINT32 spec_size = rd32(p + 28);
	const UINT8 *spec = p + 32;
	UINT32 nalg = rd32(spec + 24);
	UINT16 ids[8], sizes[8];
	if (nalg > 8)
		nalg = 8;
	for (UINT32 i = 0; i < nalg; i++) {
		ids[i] = rd16(spec + 28 + 4 * i);
		sizes[i] = rd16(spec + 30 + 4 * i);
	}
	if (last <= log)
		return 32 + spec_size;
	return (UINTN)(last - log) + event2_size((const UINT8 *)(UINTN)last, ids, sizes, nalg);
}

/* ---- IFS walk (layout in verifier/ifs.py) ---- */

static const UINT8 *find_ifs(const UINT8 *img, UINTN size)
{
	static const UINT8 sig[7] = { 'i', 'm', 'a', 'g', 'e', 'f', 's' };
	for (UINTN i = 0; i + 64 < size; i++) {
		UINTN k = 0;
		while (k < 7 && img[i + k] == sig[k])
			k++;
		if (k == 7) {
			UINT32 image_size = rd32(img + i + 8), hdr_dir = rd32(img + i + 12), dir_off = rd32(img + i + 16);
			if (!(img[i + 7] & 1) && dir_off && dir_off < hdr_dir && hdr_dir <= image_size &&
			    i + image_size <= size)
				return img + i;
		}
	}
	return 0;
}

static UINT8 ev_buf[4 + EFI_TCG2_EVENT_HEADER_SIZE + 4 + 512];

static EFI_STATUS measure(EFI_TCG2_PROTOCOL *tcg2, const UINT8 *data, UINTN len, const char *path)
{
	UINTN n = 0, plen = 0;
	const char *pre = "ifs:";
	UINT8 *e = ev_buf + 4 + EFI_TCG2_EVENT_HEADER_SIZE;
	while (pre[n]) { e[n] = (UINT8)pre[n]; n++; }
	while (path[plen] && n < 4 + 500) { e[n++] = (UINT8)path[plen++]; }
	UINT32 total = (UINT32)(4 + EFI_TCG2_EVENT_HEADER_SIZE + n);
	UINT8 *h = ev_buf;
	h[0] = (UINT8)total; h[1] = (UINT8)(total >> 8); h[2] = 0; h[3] = 0;   /* Size */
	h[4] = EFI_TCG2_EVENT_HEADER_SIZE; h[5] = h[6] = h[7] = 0;             /* HeaderSize */
	h[8] = 1; h[9] = 0;                                                    /* HeaderVersion */
	h[10] = IFS_PCR; h[11] = h[12] = h[13] = 0;                            /* PCRIndex */
	h[14] = (UINT8)EV_IPL; h[15] = h[16] = h[17] = 0;                      /* EventType */
	return tcg2->HashLogExtendEvent(tcg2, 0, (EFI_PHYSICAL_ADDRESS)(UINTN)data, len, ev_buf);
}

static UINTN measure_ifs(EFI_TCG2_PROTOCOL *tcg2, const UINT8 *img, UINTN size)
{
	const UINT8 *h = find_ifs(img, size), *p, *end;
	UINTN count = 0;
	if (!h)
		return 0;
	p = h + rd32(h + 16);
	end = h + rd32(h + 12);
	while (p < end) {
		UINT16 dsize = rd16(p);
		UINT32 ino = rd32(p + 4), mode = rd32(p + 8);
		if (dsize == 0)
			break;
		if (ino && (mode & 0170000) == 0100000) {
			UINT32 off = rd32(p + 24), fsz = rd32(p + 28);
			if (!EFI_ERROR(measure(tcg2, h + off, fsz, (const char *)(p + 32))))
				count++;
		}
		p += dsize;
	}
	return count;
}

static EFI_GUID tcg2_guid = EFI_TCG2_PROTOCOL_GUID;
static EFI_GUID loaded_image_guid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID device_path_guid = EFI_DEVICE_PATH_PROTOCOL_GUID;
static EFI_GUID qnx_log_guid = QNX_TCG_LOG_GUID;
static CHAR16 options[64];

EFI_STATUS efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
	EFI_BOOT_SERVICES *bs = st->BootServices;
	EFI_LOADED_IMAGE_PROTOCOL *self = 0, *child_info = 0;
	EFI_DEVICE_PATH_PROTOCOL *dev = 0, *path;
	EFI_TCG2_PROTOCOL *tcg2 = 0;
	EFI_HANDLE child = 0;
	EFI_PHYSICAL_ADDRESS log = 0, last = 0, copy = 0;
	BOOLEAN truncated = 0;
	EFI_STATUS s;

	ST = st;
	say(L"qnx-loader: measured boot shim\r\n");

	if (EFI_ERROR(bs->HandleProtocol(image, &loaded_image_guid, (void **)&self)) ||
	    EFI_ERROR(bs->HandleProtocol(self->DeviceHandle, &device_path_guid, (void **)&dev))) {
		say(L"qnx-loader: cannot find boot device\r\n");
		return 1;
	}
	path = file_path(bs, dev, QNX_IMAGE_PATH);
	s = bs->LoadImage(0, image, path, 0, 0, &child);
	if (EFI_ERROR(s)) {
		say(L"qnx-loader: LoadImage failed for " QNX_IMAGE_PATH L"\r\n");
		return s;
	}
	say(L"qnx-loader: QNX image loaded and measured into PCR4\r\n");

	if (!EFI_ERROR(bs->LocateProtocol(&tcg2_guid, 0, (void **)&tcg2)) && tcg2 &&
	    !EFI_ERROR(bs->HandleProtocol(child, &loaded_image_guid, (void **)&child_info))) {
		UINTN n = measure_ifs(tcg2, (const UINT8 *)child_info->ImageBase, (UINTN)child_info->ImageSize);
		say(L"qnx-loader: IFS files measured into PCR9: ");
		say_hex(n);
		say(L"\r\n");
	}

	if (tcg2 &&
	    !EFI_ERROR(tcg2->GetEventLog(tcg2, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &log, &last, &truncated)) &&
	    log) {
		UINTN n = log_size(log, last);
		UINTN pages = (sizeof(struct qnx_tcg_log_hdr) + n + 4095) / 4096;
		copy = QNX_TCG_LOG_PHYS;
		s = bs->AllocatePages(AllocateAddress, EfiReservedMemoryType, pages, &copy);
		if (EFI_ERROR(s)) {
			copy = 0xFFFFFFFF;
			s = bs->AllocatePages(AllocateMaxAddress, EfiReservedMemoryType, pages, &copy);
		}
		if (!EFI_ERROR(s)) {
			struct qnx_tcg_log_hdr *h = (struct qnx_tcg_log_hdr *)(UINTN)copy;
			memcpy(h->magic, "QNXTCGL1", 8);
			h->header_size = sizeof *h;
			h->log_size = (UINT32)n;
			h->log_phys = log;
			memcpy(h + 1, (const void *)(UINTN)log, n);
			bs->InstallConfigurationTable(&qnx_log_guid, h);
			say(L"qnx-loader: event log copied to ");
			say_hex(copy);
			say(L"\r\n");
		} else {
			copy = 0;
			say(L"qnx-loader: no memory for the event log copy\r\n");
		}
	} else {
		say(L"qnx-loader: no TCG2 event log (TPM missing?)\r\n");
	}

	if (copy && !EFI_ERROR(bs->HandleProtocol(child, &loaded_image_guid, (void **)&child_info))) {
		const CHAR16 *pre = L"tcglog=0x";
		UINTN i = 0;
		while (pre[i]) {
			options[i] = pre[i];
			i++;
		}
		for (int k = 0; k < 16; k++) {
			UINT8 nib = (UINT8)((copy >> (60 - 4 * k)) & 0xF);
			options[i++] = (CHAR16)(nib < 10 ? L'0' + nib : L'a' + nib - 10);
		}
		options[i] = 0;
		child_info->LoadOptions = options;
		child_info->LoadOptionsSize = (UINT32)((i + 1) * 2);
	}

	return bs->StartImage(child, 0, 0);
}
