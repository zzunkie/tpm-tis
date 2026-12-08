/*
 * attestd: sealing and remote-attestation agent. It does no measuring of its
 * own: the firmware and qnx-loader.efi measure the boot chain and the IFS
 * files before QNX starts; attestd reports those measurements and gates a
 * device credential on them.
 *
 * Portable C on top of tpm2-tss ESYS. On QNX it reaches the TPM through
 * QNX's tabrm ("libtcti_tabrm.so.1"), which in turn uses the tpm-tis driver;
 * on a development host it talks to swtpm ("swtpm:host=127.0.0.1,port=2321").
 *
 *   attestd ak-pub <out.json>
 *   attestd seal    -p <pcrs> [-d <pcr-digest-hex>] -i <secret> (-o <blob> | -H <handle>)
 *   attestd seal    -k <release key> -i <secret> (-o <blob> | -H <handle>)
 *   attestd unseal  -p <pcrs> (-i <blob> | -H <handle>) -o <secret-out>  (exit 3: refused)
 *   attestd unseal  -k <release key> -r <release policy> (-i <blob> | -H <handle>) -o <secret-out>
 *   attestd quote   -p <pcrs> -n <nonce-hex> -o <evidence.json> [-f fwlog] [-l log]
 *   attestd serve   -P <port> -p <pcrs> [-f fwlog] [-l log] [-H <handle>] [-k <release key>]
 *       requests, one per connection:
 *         "nonce <hex>"                 -> evidence JSON
 *         "provision <pcrs> <digest>"   -> seal a fresh 32-byte credential to the
 *                                          golden PCR digest at <handle>
 *         "provision-release"           -> seal a fresh 32-byte credential to the
 *                                          release key at <handle>
 *   attestd counter-define -x <nv-index>
 *   attestd counter-read   -x <nv-index>          (prints the value)
 *   attestd counter-raise  -x <nv-index> -v <n>   (increments until >= n; never lowers)
 *
 * Release policy: with -k, the credential is sealed to TPM2_PolicyAuthorize with
 * the vendor's release signing key (a TPM2B_PUBLIC from verifier/release.py),
 * not to PCR values. Each release ships a policy signed with that key:
 * PolicyPCR(its golden PCR4+PCR9) and PolicyNV(rollback floor <= its version).
 * unseal -r runs those steps in a session, has the TPM check the signature
 * (VerifySignature), and PolicyAuthorize turns the session into the sealed
 * object's policy. An update brings its own signed policy and needs no
 * re-sealing; once the floor is above a release, its policy no longer works.
 *
 * The NV counter is the hardware-backed floor for QTD anti-rollback: the boot
 * script passes its value to "mount -t qtd -o rollback=<floor>", and after a
 * successful update the new image version is written up with counter-raise.
 * A TPM counter can only move forward, so an attacker who rolls back both the
 * IFS and the QTD partition still cannot lower the floor.
 *
 * Global option: -T <tcti-config> (default: $TPM2TOOLS_TCTI or device:/dev/tpm0)
 *
 * The attestation key and the storage key are primary keys created from a
 * fixed template, so they are the same key on every boot without storing
 * anything on disk: AK in the endorsement hierarchy, SRK in the owner one.
 */
#define _POSIX_C_SOURCE 200809L
#ifdef __QNXNTO__
#define _QNX_SOURCE /* mmap_device_memory, PROT_NOCACHE */
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tctildr.h>

#ifdef __QNXNTO__
#include <sys/mman.h>
#endif

#define EXIT_POLICY 3

static ESYS_CONTEXT *ectx;
static TSS2_TCTI_CONTEXT *tcti;

static void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "attestd: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	exit(1);
}

static void check(TSS2_RC rc, const char *what)
{
	if (rc != TSS2_RC_SUCCESS)
		die("%s: %s", what, Tss2_RC_Decode(rc));
}

static void tpm_open(const char *conf)
{
	if (!conf)
		conf = getenv("TPM2TOOLS_TCTI");
	if (!conf)
		conf = "device:/dev/tpm0";
	check(Tss2_TctiLdr_Initialize(conf, &tcti), "TCTI init");
	check(Esys_Initialize(&ectx, tcti, NULL), "ESYS init");
}

static void tpm_close(void)
{
	Esys_Finalize(&ectx);
	Tss2_TctiLdr_Finalize(&tcti);
}

/* ---------- small helpers ---------- */

static size_t read_file(const char *path, uint8_t **out)
{
	FILE *f = fopen(path, "rb");
	size_t cap = 4096, n = 0;
	uint8_t *buf;
	if (!f)
		die("open %s: %s", path, strerror(errno));
	buf = malloc(cap);
	for (;;) {
		size_t r;
		if (n == cap)
			buf = realloc(buf, cap *= 2);
		r = fread(buf + n, 1, cap - n, f);
		if (!r)
			break;
		n += r;
	}
	fclose(f);
	*out = buf;
	return n;
}

static void write_file(const char *path, const void *p, size_t n, mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0 || write(fd, p, n) != (ssize_t)n)
		die("write %s: %s", path, strerror(errno));
	close(fd);
}

static void hex(FILE *f, const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		fprintf(f, "%02x", p[i]);
}

static size_t unhex(const char *s, uint8_t *out, size_t max)
{
	size_t n = strlen(s) / 2;
	if (n > max)
		die("hex value too long");
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(s + 2 * i, "%2x", &v) != 1)
			die("bad hex");
		out[i] = (uint8_t)v;
	}
	return n;
}

static TPML_PCR_SELECTION parse_pcrs(const char *list)
{
	TPML_PCR_SELECTION sel;
	char *copy = strdup(list), *tok, *save = NULL;
	memset(&sel, 0, sizeof sel);
	sel.count = 1;
	sel.pcrSelections[0].hash = TPM2_ALG_SHA256;
	sel.pcrSelections[0].sizeofSelect = 3;
	for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		int p = atoi(tok);
		if (p < 0 || p > 23)
			die("bad PCR %s", tok);
		sel.pcrSelections[0].pcrSelect[p / 8] |= (uint8_t)(1u << (p % 8));
	}
	free(copy);
	return sel;
}

static int pcr_selected(const TPML_PCR_SELECTION *sel, int p)
{
	return sel->pcrSelections[0].pcrSelect[p / 8] >> (p % 8) & 1;
}

static void pcr_read(int pcr, uint8_t out[32])
{
	TPML_PCR_SELECTION sel;
	TPML_PCR_SELECTION *sel_out = NULL;
	TPML_DIGEST *values = NULL;
	UINT32 counter;
	char buf[8];
	snprintf(buf, sizeof buf, "%d", pcr);
	sel = parse_pcrs(buf);
	check(Esys_PCR_Read(ectx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &sel, &counter, &sel_out,
	                    &values), "PCR_Read");
	if (values->count != 1 || values->digests[0].size != 32)
		die("PCR_Read returned no sha256 value for PCR%d", pcr);
	memcpy(out, values->digests[0].buffer, 32);
	Esys_Free(sel_out);
	Esys_Free(values);
}

/* ---------- keys ---------- */

static ESYS_TR create_primary(ESYS_TR hierarchy, const TPM2B_PUBLIC *tmpl, TPM2B_PUBLIC **pub_out)
{
	TPM2B_SENSITIVE_CREATE sens;
	TPM2B_DATA outside;
	TPML_PCR_SELECTION creation_pcr;
	TPM2B_PUBLIC *pub = NULL;
	TPM2B_CREATION_DATA *cdata = NULL;
	TPM2B_DIGEST *chash = NULL;
	TPMT_TK_CREATION *ticket = NULL;
	ESYS_TR h;
	memset(&sens, 0, sizeof sens);
	memset(&outside, 0, sizeof outside);
	memset(&creation_pcr, 0, sizeof creation_pcr);
	check(Esys_CreatePrimary(ectx, hierarchy, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &sens,
	                         tmpl, &outside, &creation_pcr, &h, &pub, &cdata, &chash, &ticket),
	      "CreatePrimary");
	if (pub_out)
		*pub_out = pub;
	else
		Esys_Free(pub);
	Esys_Free(cdata);
	Esys_Free(chash);
	Esys_Free(ticket);
	return h;
}

static ESYS_TR create_ak(TPM2B_PUBLIC **pub)
{
	static const TPM2B_PUBLIC tmpl = {
		.publicArea = {
			.type = TPM2_ALG_ECC,
			.nameAlg = TPM2_ALG_SHA256,
			.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
			                    TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
			                    TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_SIGN_ENCRYPT,
			.parameters.eccDetail = {
				.symmetric.algorithm = TPM2_ALG_NULL,
				.scheme = { .scheme = TPM2_ALG_ECDSA, .details.ecdsa.hashAlg = TPM2_ALG_SHA256 },
				.curveID = TPM2_ECC_NIST_P256,
				.kdf.scheme = TPM2_ALG_NULL,
			},
		},
	};
	return create_primary(ESYS_TR_RH_ENDORSEMENT, &tmpl, pub);
}

static ESYS_TR create_srk(void)
{
	static const TPM2B_PUBLIC tmpl = {
		.publicArea = {
			.type = TPM2_ALG_ECC,
			.nameAlg = TPM2_ALG_SHA256,
			.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
			                    TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
			                    TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_NODA,
			.parameters.eccDetail = {
				.symmetric = { .algorithm = TPM2_ALG_AES, .keyBits.aes = 128, .mode.aes = TPM2_ALG_CFB },
				.scheme.scheme = TPM2_ALG_NULL,
				.curveID = TPM2_ECC_NIST_P256,
				.kdf.scheme = TPM2_ALG_NULL,
			},
		},
	};
	return create_primary(ESYS_TR_RH_OWNER, &tmpl, NULL);
}

/* ---------- commands ---------- */

static int cmd_ak_pub(const char *out)
{
	TPM2B_PUBLIC *pub = NULL;
	ESYS_TR ak = create_ak(&pub);
	FILE *f = fopen(out, "w");
	if (!f)
		die("open %s", out);
	fprintf(f, "{\"curve\": \"P-256\", \"x\": \"");
	hex(f, pub->publicArea.unique.ecc.x.buffer, pub->publicArea.unique.ecc.x.size);
	fprintf(f, "\", \"y\": \"");
	hex(f, pub->publicArea.unique.ecc.y.buffer, pub->publicArea.unique.ecc.y.size);
	fprintf(f, "\"}\n");
	fclose(f);
	Esys_FlushContext(ectx, ak);
	Esys_Free(pub);
	return 0;
}

static ESYS_TR start_policy_session(int trial, ESYS_TR salt_key)
{
	TPMT_SYM_DEF sym;
	ESYS_TR s;
	memset(&sym, 0, sizeof sym);
	if (trial) {
		sym.algorithm = TPM2_ALG_NULL;
	} else {
		/* Salted, encrypting session: the unsealed secret crosses the bus encrypted. */
		sym.algorithm = TPM2_ALG_AES;
		sym.keyBits.aes = 128;
		sym.mode.aes = TPM2_ALG_CFB;
	}
	check(Esys_StartAuthSession(ectx, trial ? ESYS_TR_NONE : salt_key, ESYS_TR_NONE, ESYS_TR_NONE,
	                            ESYS_TR_NONE, ESYS_TR_NONE, NULL,
	                            trial ? TPM2_SE_TRIAL : TPM2_SE_POLICY, &sym, TPM2_ALG_SHA256, &s),
	      "StartAuthSession");
	if (!trial)
		check(Esys_TRSess_SetAttributes(ectx, s, TPMA_SESSION_ENCRYPT | TPMA_SESSION_CONTINUESESSION,
		                                0xFF), "session attributes");
	return s;
}

/* Make obj persistent at handle, replacing whatever was there. */
static void persist(ESYS_TR obj, TPM2_HANDLE handle)
{
	ESYS_TR old, out;
	if (Esys_TR_FromTPMPublic(ectx, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &old) ==
	    TSS2_RC_SUCCESS)
		check(Esys_EvictControl(ectx, ESYS_TR_RH_OWNER, old, ESYS_TR_PASSWORD, ESYS_TR_NONE,
		                        ESYS_TR_NONE, handle, &out), "EvictControl (remove old)");
	check(Esys_EvictControl(ectx, ESYS_TR_RH_OWNER, obj, ESYS_TR_PASSWORD, ESYS_TR_NONE,
	                        ESYS_TR_NONE, handle, &out), "EvictControl");
}

static int seal_buf(const TPM2B_DIGEST *policy, uint8_t *secret, size_t n, const char *out,
                    TPM2_HANDLE handle);
static TPM2B_DIGEST *pcr_policy(const char *pcrs, const char *digest_hex);
static TPM2B_DIGEST *release_seal_policy(const char *keyfile);

static int cmd_seal(const char *pcrs, const char *digest_hex, const char *keyfile, const char *in,
                    const char *out, TPM2_HANDLE handle)
{
	uint8_t *secret;
	size_t n = read_file(in, &secret);
	TPM2B_DIGEST *policy = keyfile ? release_seal_policy(keyfile) : pcr_policy(pcrs, digest_hex);
	int rc = seal_buf(policy, secret, n, out, handle);
	memset(secret, 0, n);
	free(secret);
	Esys_Free(policy);
	return rc;
}

/* The policy digest of PolicyPCR over pcrs: the golden digest when given,
 * else the PCR values now. */
static TPM2B_DIGEST *pcr_policy(const char *pcrs, const char *digest_hex)
{
	TPML_PCR_SELECTION sel = parse_pcrs(pcrs);
	TPM2B_DIGEST pcr_digest, *policy = NULL;
	ESYS_TR trial;

	memset(&pcr_digest, 0, sizeof pcr_digest);
	if (digest_hex)  /* seal to the golden values, not to whatever is booted now */
		pcr_digest.size = (UINT16)unhex(digest_hex, pcr_digest.buffer, sizeof pcr_digest.buffer);

	trial = start_policy_session(1, ESYS_TR_NONE);
	check(Esys_PolicyPCR(ectx, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pcr_digest, &sel),
	      "PolicyPCR (trial)");
	check(Esys_PolicyGetDigest(ectx, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &policy),
	      "PolicyGetDigest");
	Esys_FlushContext(ectx, trial);
	return policy;
}

static int seal_buf(const TPM2B_DIGEST *policy, uint8_t *secret, size_t n, const char *out,
                    TPM2_HANDLE handle)
{
	TPM2B_SENSITIVE_CREATE sens;
	TPM2B_PUBLIC tmpl;
	TPM2B_DATA outside;
	TPML_PCR_SELECTION creation_pcr;
	TPM2B_PRIVATE *priv = NULL;
	TPM2B_PUBLIC *pub = NULL;
	TPM2B_CREATION_DATA *cdata = NULL;
	TPM2B_DIGEST *chash = NULL;
	TPMT_TK_CREATION *ticket = NULL;
	uint8_t blob[4096];
	size_t off = 0;
	ESYS_TR srk;

	if (n > sizeof sens.sensitive.data.buffer)
		die("secret too large (max %zu bytes)", sizeof sens.sensitive.data.buffer);

	memset(&sens, 0, sizeof sens);
	sens.sensitive.data.size = (UINT16)n;
	memcpy(sens.sensitive.data.buffer, secret, n);

	memset(&tmpl, 0, sizeof tmpl);
	tmpl.publicArea.type = TPM2_ALG_KEYEDHASH;
	tmpl.publicArea.nameAlg = TPM2_ALG_SHA256;
	tmpl.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT;
	tmpl.publicArea.authPolicy = *policy;
	tmpl.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL;
	memset(&outside, 0, sizeof outside);
	memset(&creation_pcr, 0, sizeof creation_pcr);

	srk = create_srk();
	check(Esys_Create(ectx, srk, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &sens, &tmpl,
	                  &outside, &creation_pcr, &priv, &pub, &cdata, &chash, &ticket), "Create");
	memset(&sens, 0, sizeof sens);
	if (out) {
		check(Tss2_MU_TPM2B_PRIVATE_Marshal(priv, blob, sizeof blob, &off), "marshal private");
		check(Tss2_MU_TPM2B_PUBLIC_Marshal(pub, blob, sizeof blob, &off), "marshal public");
		write_file(out, blob, off, 0600);
	}
	if (handle) {
		ESYS_TR obj;
		check(Esys_Load(ectx, srk, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, priv, pub, &obj),
		      "Load sealed object");
		persist(obj, handle);
		Esys_FlushContext(ectx, obj);
	}

	Esys_FlushContext(ectx, srk);
	Esys_Free(priv);
	Esys_Free(pub);
	Esys_Free(cdata);
	Esys_Free(chash);
	Esys_Free(ticket);
	return 0;
}

static uint64_t counter_value(ESYS_TR h);

/* ---------- release policy (TPM2_PolicyAuthorize, verifier/release.py) ---------- */

#define RELEASE_REF "at-release"

struct release {
	unsigned long long version;
	char pcrs[64];
	TPM2_HANDLE nv;
	TPM2B_DIGEST policy;
	TPM2B_NONCE ref;
	TPMT_SIGNATURE sig;
};

static void parse_release(const char *path, struct release *r)
{
	uint8_t *buf;
	size_t n = read_file(path, &buf);
	char *text = realloc(buf, n + 1), *line, *save = NULL, a[80], b[80];
	unsigned long nv;
	int have = 0;
	text[n] = 0;
	memset(r, 0, sizeof *r);
	r->sig.sigAlg = TPM2_ALG_ECDSA;
	r->sig.signature.ecdsa.hash = TPM2_ALG_SHA256;
	for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (sscanf(line, "version %llu", &r->version) == 1)
			have |= 1;
		else if (sscanf(line, "pcrs %63s", r->pcrs) == 1)
			have |= 2;
		else if (sscanf(line, "nv %lx", &nv) == 1)
			r->nv = (TPM2_HANDLE)nv, have |= 4;
		else if (sscanf(line, "ref %63s", a) == 1)
			r->ref.size = (UINT16)strlen(a), memcpy(r->ref.buffer, a, r->ref.size), have |= 8;
		else if (sscanf(line, "policy %79s", a) == 1)
			r->policy.size = (UINT16)unhex(a, r->policy.buffer, sizeof r->policy.buffer), have |= 16;
		else if (sscanf(line, "sig %79s %79s", a, b) == 2) {
			r->sig.signature.ecdsa.signatureR.size =
				(UINT16)unhex(a, r->sig.signature.ecdsa.signatureR.buffer, 32);
			r->sig.signature.ecdsa.signatureS.size =
				(UINT16)unhex(b, r->sig.signature.ecdsa.signatureS.buffer, 32);
			have |= 32;
		}
	}
	free(text);
	if (have != 63)
		die("%s: not a release policy (version, pcrs, nv, ref, policy, sig)", path);
}

/* The vendor's release signing key, public part only, in the owner hierarchy
 * so that VerifySignature returns a ticket PolicyAuthorize accepts. */
static ESYS_TR load_release_key(const char *path, TPM2B_NAME **name)
{
	uint8_t *buf;
	size_t n = read_file(path, &buf), off = 0;
	TPM2B_PUBLIC pub;
	ESYS_TR key;
	memset(&pub, 0, sizeof pub);
	check(Tss2_MU_TPM2B_PUBLIC_Unmarshal(buf, n, &off, &pub), "release key");
	free(buf);
	check(Esys_LoadExternal(ectx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, &pub,
	                        ESYS_TR_RH_OWNER, &key), "LoadExternal (release key)");
	check(Esys_TR_GetName(ectx, key, name), "release key name");
	return key;
}

/* authPolicy for sealing: PolicyAuthorize(release key, "at-release"). */
static TPM2B_DIGEST *release_seal_policy(const char *keyfile)
{
	TPM2B_NAME *name = NULL;
	TPM2B_DIGEST approved, *policy = NULL;
	TPM2B_NONCE ref;
	TPMT_TK_VERIFIED none;
	ESYS_TR key = load_release_key(keyfile, &name), trial;

	memset(&approved, 0, sizeof approved);
	ref.size = sizeof RELEASE_REF - 1;
	memcpy(ref.buffer, RELEASE_REF, ref.size);
	memset(&none, 0, sizeof none);  /* a trial session does not check the ticket */
	none.tag = TPM2_ST_VERIFIED;
	none.hierarchy = TPM2_RH_NULL;
	trial = start_policy_session(1, ESYS_TR_NONE);
	check(Esys_PolicyAuthorize(ectx, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &approved, &ref,
	                           name, &none), "PolicyAuthorize (trial)");
	check(Esys_PolicyGetDigest(ectx, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &policy),
	      "PolicyGetDigest");
	Esys_FlushContext(ectx, trial);
	Esys_FlushContext(ectx, key);
	Esys_Free(name);
	return policy;
}

/* Run a release's policy in sess: PolicyPCR on the PCRs as booted, PolicyNV
 * (floor <= version), then PolicyAuthorize with the TPM-checked signature.
 * On refusal, why says which step refused. */
static TSS2_RC release_session(ESYS_TR sess, const char *keyfile, const char *relfile,
                               char *why, size_t whylen)
{
	struct release r;
	TPML_PCR_SELECTION sel;
	TPM2B_DIGEST empty, ahash;
	TPM2B_OPERAND operand;
	TPM2B_NAME *name = NULL;
	TPMT_TK_VERIFIED *ticket = NULL;
	ESYS_TR key, nv;
	unsigned int len = 0;
	EVP_MD_CTX *md;
	TSS2_RC rc;

	parse_release(relfile, &r);
	sel = parse_pcrs(r.pcrs);
	memset(&empty, 0, sizeof empty);
	rc = Esys_PolicyPCR(ectx, sess, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &empty, &sel);
	if (rc != TSS2_RC_SUCCESS) {
		snprintf(why, whylen, "PolicyPCR");
		return rc;
	}
	rc = Esys_TR_FromTPMPublic(ectx, r.nv, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &nv);
	if (rc != TSS2_RC_SUCCESS) {
		snprintf(why, whylen, "no rollback floor counter at 0x%08x", r.nv);
		return rc;
	}
	operand.size = 8;
	for (int i = 0; i < 8; i++)
		operand.buffer[i] = (uint8_t)(r.version >> (56 - 8 * i));
	rc = Esys_PolicyNV(ectx, nv, nv, sess, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &operand, 0,
	                   TPM2_EO_UNSIGNED_LE);
	if (rc != TSS2_RC_SUCCESS) {
		snprintf(why, whylen, "the rollback floor in the TPM (%llu) is above release %llu",
		         (unsigned long long)counter_value(nv), r.version);
		return rc;
	}
	/* The TPM checks the signature over SHA-256(policy || ref) itself. */
	md = EVP_MD_CTX_new();
	if (!md || !EVP_DigestInit_ex(md, EVP_sha256(), NULL) ||
	    !EVP_DigestUpdate(md, r.policy.buffer, r.policy.size) ||
	    !EVP_DigestUpdate(md, r.ref.buffer, r.ref.size) || !EVP_DigestFinal_ex(md, ahash.buffer, &len))
		die("sha256");
	EVP_MD_CTX_free(md);
	ahash.size = (UINT16)len;
	key = load_release_key(keyfile, &name);
	rc = Esys_VerifySignature(ectx, key, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &ahash, &r.sig,
	                          &ticket);
	if (rc != TSS2_RC_SUCCESS)
		snprintf(why, whylen, "release %llu's policy is not signed by the release key", r.version);
	else {
		rc = Esys_PolicyAuthorize(ectx, sess, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &r.policy,
		                          &r.ref, name, ticket);
		if (rc != TSS2_RC_SUCCESS)
			snprintf(why, whylen, "release %llu's signed policy does not match the booted PCR%s values "
			         "or this file's fields", r.version, r.pcrs);
		else
			snprintf(why, whylen, "release %llu's signed policy (PCR%s, floor <= %llu)", r.version,
			         r.pcrs, r.version);
	}
	Esys_Free(ticket);
	Esys_Free(name);
	Esys_FlushContext(ectx, key);
	return rc;
}

static int cmd_unseal(const char *pcrs, const char *keyfile, const char *relfile, const char *in,
                      const char *out, TPM2_HANDLE handle)
{
	char why[160] = "";
	TPML_PCR_SELECTION sel;
	TPM2B_DIGEST empty;
	TPM2B_PRIVATE priv;
	TPM2B_PUBLIC pub;
	TPM2B_SENSITIVE_DATA *data = NULL;
	ESYS_TR srk, obj, sess;
	TSS2_RC rc, prc;

	srk = create_srk();
	if (handle) {
		if (Esys_TR_FromTPMPublic(ectx, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &obj) !=
		    TSS2_RC_SUCCESS) {
			fprintf(stderr, "attestd: nothing sealed at 0x%08x\n", handle);
			Esys_FlushContext(ectx, srk);
			return EXIT_POLICY;
		}
	} else {
		uint8_t *blob;
		size_t n = read_file(in, &blob), off = 0;
		memset(&priv, 0, sizeof priv);
		memset(&pub, 0, sizeof pub);
		check(Tss2_MU_TPM2B_PRIVATE_Unmarshal(blob, n, &off, &priv), "unmarshal private");
		check(Tss2_MU_TPM2B_PUBLIC_Unmarshal(blob, n, &off, &pub), "unmarshal public");
		free(blob);
		check(Esys_Load(ectx, srk, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &priv, &pub, &obj),
		      "Load sealed object");
	}
	sess = start_policy_session(0, srk);
	memset(&empty, 0, sizeof empty);
	if (relfile) {
		prc = release_session(sess, keyfile, relfile, why, sizeof why);
	} else {
		sel = parse_pcrs(pcrs);
		prc = Esys_PolicyPCR(ectx, sess, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &empty, &sel);
	}
	rc = prc == TSS2_RC_SUCCESS ? Esys_Unseal(ectx, obj, sess, ESYS_TR_NONE, ESYS_TR_NONE, &data) : prc;
	Esys_FlushContext(ectx, sess);
	if (!handle)
		Esys_FlushContext(ectx, obj);
	Esys_FlushContext(ectx, srk);
	if (rc != TSS2_RC_SUCCESS) {
		if (relfile && prc != TSS2_RC_SUCCESS)
			fprintf(stderr, "attestd: unseal refused: %s (%s)\n", why, Tss2_RC_Decode(rc));
		else
			fprintf(stderr, "attestd: unseal refused: %s\n", Tss2_RC_Decode(rc));
		return EXIT_POLICY;
	}
	if (relfile)
		fprintf(stderr, "attestd: unsealed by %s\n", why);
	write_file(out, data->buffer, data->size, 0600);
	memset(data->buffer, 0, data->size);
	Esys_Free(data);
	return 0;
}

static void emit_file_hex(FILE *f, const char *key, const char *path)
{
	uint8_t *buf;
	size_t n;
	if (!path)
		return;
	n = read_file(path, &buf);
	fprintf(f, ", \"%s\": \"", key);
	hex(f, buf, n);
	fprintf(f, "\"");
	free(buf);
}

/* firmware log: a file, or on QNX "phys:0x..." for the copy qnx-loader.efi left */
static void emit_fwlog(FILE *f, const char *src)
{
	if (!src)
		return;
#ifdef __QNXNTO__
	if (strncmp(src, "phys:", 5) == 0) {
		uint64_t phys = strtoull(src + 5, NULL, 0);
		const uint8_t *h = mmap_device_memory(NULL, 4096, PROT_READ | PROT_NOCACHE, 0, phys);
		uint32_t hsz, lsz;
		const uint8_t *m;
		if (h == MAP_FAILED || memcmp(h, "QNXTCGL1", 8) != 0)
			die("no event log copy at %s", src);
		memcpy(&hsz, h + 8, 4);
		memcpy(&lsz, h + 12, 4);
		m = mmap_device_memory(NULL, hsz + lsz, PROT_READ | PROT_NOCACHE, 0, phys);
		fprintf(f, ", \"fwlog\": \"");
		hex(f, m + hsz, lsz);
		fprintf(f, "\"");
		munmap_device_memory((void *)m, hsz + lsz);
		munmap_device_memory((void *)h, 4096);
		return;
	}
#endif
	emit_file_hex(f, "fwlog", src);
}

static void emit_oslog(FILE *f, const char *path)
{
	FILE *lf;
	char line[1024];
	int first = 1;
	if (!path || !(lf = fopen(path, "r")))
		return;
	fprintf(f, ", \"oslog\": [");
	while (fgets(line, sizeof line, lf)) {
		size_t n = strlen(line);
		while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = 0;
		if (!n)
			continue;
		fprintf(f, "%s%s", first ? "" : ", ", line);
		first = 0;
	}
	fprintf(f, "]");
	fclose(lf);
}

static void write_evidence(FILE *f, const char *pcrs, const uint8_t *nonce, size_t nonce_len,
                           const char *fwlog, const char *oslog)
{
	TPML_PCR_SELECTION sel = parse_pcrs(pcrs);
	TPM2B_DATA qd;
	TPMT_SIG_SCHEME scheme = { .scheme = TPM2_ALG_NULL };
	TPM2B_ATTEST *quoted = NULL;
	TPMT_SIGNATURE *sig = NULL;
	uint8_t sigbuf[sizeof(TPMT_SIGNATURE)];
	size_t off = 0;
	ESYS_TR ak;
	int first = 1;

	memset(&qd, 0, sizeof qd);
	if (nonce_len > sizeof qd.buffer)
		die("nonce too long");
	qd.size = (UINT16)nonce_len;
	memcpy(qd.buffer, nonce, nonce_len);

	ak = create_ak(NULL);
	check(Esys_Quote(ectx, ak, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &qd, &scheme, &sel,
	                 &quoted, &sig), "Quote");
	Esys_FlushContext(ectx, ak);
	check(Tss2_MU_TPMT_SIGNATURE_Marshal(sig, sigbuf, sizeof sigbuf, &off), "marshal signature");

	fprintf(f, "{\"quote\": \"");
	hex(f, quoted->attestationData, quoted->size);
	fprintf(f, "\", \"sig\": \"");
	hex(f, sigbuf, off);
	fprintf(f, "\", \"pcrs\": {");
	for (int p = 0; p < 24; p++) {
		uint8_t v[32];
		if (!pcr_selected(&sel, p))
			continue;
		pcr_read(p, v);
		fprintf(f, "%s\"%d\": \"", first ? "" : ", ", p);
		hex(f, v, 32);
		fprintf(f, "\"");
		first = 0;
	}
	fprintf(f, "}");
	emit_fwlog(f, fwlog);
	emit_oslog(f, oslog);
	fprintf(f, "}\n");
	Esys_Free(quoted);
	Esys_Free(sig);
}

static int cmd_quote(const char *pcrs, const char *nonce_hex, const char *out, const char *fwlog,
                     const char *oslog)
{
	uint8_t nonce[64];
	size_t n = unhex(nonce_hex, nonce, sizeof nonce);
	FILE *f = fopen(out, "w");
	if (!f)
		die("open %s", out);
	write_evidence(f, pcrs, nonce, n, fwlog, oslog);
	fclose(f);
	return 0;
}

/* One request per connection: "nonce <hex>\n" -> evidence JSON. */
static void provision(FILE *out, char *args, TPM2_HANDLE handle)
{
	char *spcrs = strtok(args, " "), *digest = strtok(NULL, " ");
	TPM2B_DIGEST *rnd = NULL;
	if (!spcrs || !digest || !handle) {
		fprintf(out, "{\"sealed\": false, \"error\": \"usage: provision <pcrs> <digest>\"}\n");
		return;
	}
	TPM2B_DIGEST *policy = pcr_policy(spcrs, digest);
	check(Esys_GetRandom(ectx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, 32, &rnd), "GetRandom");
	seal_buf(policy, rnd->buffer, rnd->size, NULL, handle);
	memset(rnd->buffer, 0, rnd->size);
	Esys_Free(rnd);
	Esys_Free(policy);
	fprintf(out, "{\"sealed\": true, \"handle\": \"0x%08x\", \"pcrs\": \"%s\"}\n", handle, spcrs);
	fprintf(stderr, "attestd: device credential sealed to the golden PCR%s digest at 0x%08x\n",
	        spcrs, handle);
}

static void provision_release(FILE *out, const char *keyfile, TPM2_HANDLE handle)
{
	TPM2B_DIGEST *rnd = NULL, *policy;
	if (!keyfile || !handle) {
		fprintf(out, "{\"sealed\": false, \"error\": \"serve was started without -k or -H\"}\n");
		return;
	}
	policy = release_seal_policy(keyfile);
	check(Esys_GetRandom(ectx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, 32, &rnd), "GetRandom");
	seal_buf(policy, rnd->buffer, rnd->size, NULL, handle);
	memset(rnd->buffer, 0, rnd->size);
	Esys_Free(rnd);
	Esys_Free(policy);
	fprintf(out, "{\"sealed\": true, \"handle\": \"0x%08x\", \"policy\": \"release key\"}\n", handle);
	fprintf(stderr, "attestd: device credential sealed to the release key at 0x%08x\n", handle);
}

static int cmd_serve(int port, const char *pcrs, const char *fwlog, const char *oslog,
                     TPM2_HANDLE handle, const char *keyfile)
{
	struct sockaddr_in sa;
	int one = 1, s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		die("socket: %s", strerror(errno));
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(s, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(s, 4) < 0)
		die("bind/listen port %d: %s", port, strerror(errno));
	fprintf(stderr, "attestd: serving evidence on port %d\n", port);
	for (;;) {
		char line[256];
		uint8_t nonce[64];
		size_t n;
		FILE *in, *out;
		int c = accept(s, NULL, NULL);
		if (c < 0)
			continue;
		in = fdopen(c, "r");
		out = fdopen(dup(c), "w");
		if (in && out && fgets(line, sizeof line, in)) {
			line[strcspn(line, "\r\n")] = 0;
			if (strncmp(line, "nonce ", 6) == 0) {
				n = unhex(line + 6, nonce, sizeof nonce);
				write_evidence(out, pcrs, nonce, n, fwlog, oslog);
			} else if (strncmp(line, "provision ", 10) == 0) {
				provision(out, line + 10, handle);
			} else if (strcmp(line, "provision-release") == 0) {
				provision_release(out, keyfile, handle);
			}
		}
		if (out)
			fclose(out);
		if (in)
			fclose(in);
	}
	return 0;
}

/* ---------- NV monotonic counter (QTD rollback floor) ---------- */

static ESYS_TR nv_handle(TPM2_HANDLE index)
{
	ESYS_TR h;
	check(Esys_TR_FromTPMPublic(ectx, index, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &h),
	      "NV index lookup");
	return h;
}

static int cmd_counter_define(TPM2_HANDLE index)
{
	TPM2B_AUTH auth;
	TPM2B_NV_PUBLIC pub;
	ESYS_TR h;
	memset(&auth, 0, sizeof auth);
	memset(&pub, 0, sizeof pub);
	pub.nvPublic.nvIndex = index;
	pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
	pub.nvPublic.attributes = (TPM2_NT_COUNTER << TPMA_NV_TPM2_NT_SHIFT) | TPMA_NV_AUTHREAD |
	                          TPMA_NV_AUTHWRITE | TPMA_NV_OWNERREAD | TPMA_NV_NO_DA;
	pub.nvPublic.dataSize = 8;
	check(Esys_NV_DefineSpace(ectx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
	                          &auth, &pub, &h), "NV_DefineSpace");
	/* A counter is readable only after its first increment. */
	check(Esys_NV_Increment(ectx, h, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE), "NV_Increment");
	return 0;
}

static uint64_t counter_value(ESYS_TR h)
{
	TPM2B_MAX_NV_BUFFER *data = NULL;
	uint64_t v = 0;
	check(Esys_NV_Read(ectx, h, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, 8, 0, &data),
	      "NV_Read");
	for (int i = 0; i < data->size; i++)
		v = v << 8 | data->buffer[i];
	Esys_Free(data);
	return v;
}

static int cmd_counter_read(TPM2_HANDLE index)
{
	printf("%llu\n", (unsigned long long)counter_value(nv_handle(index)));
	return 0;
}

static int cmd_counter_raise(TPM2_HANDLE index, uint64_t target)
{
	ESYS_TR h = nv_handle(index);
	uint64_t v = counter_value(h);
	if (target > v + 1000000)
		die("refusing to raise the counter by more than 1e6 at once");
	while (v < target) {
		check(Esys_NV_Increment(ectx, h, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE),
		      "NV_Increment");
		v++;
	}
	printf("%llu\n", (unsigned long long)v);
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
	        "usage: attestd [-T tcti] ak-pub <out.json>\n"
	        "       attestd [-T tcti] seal (-p <pcrs> [-d <pcr-digest-hex>] | -k <release key>) -i <secret> (-o <blob> | -H <handle>)\n"
	        "       attestd [-T tcti] unseal (-p <pcrs> | -k <release key> -r <release policy>) (-i <blob> | -H <handle>) -o <out>\n"
	        "       attestd [-T tcti] quote -p <pcrs> -n <nonce-hex> -o <out> [-f fwlog] [-l log]\n"
	        "       attestd [-T tcti] serve -P <port> -p <pcrs> [-f fwlog] [-l log] [-H <handle>] [-k <release key>]\n"
	        "       attestd [-T tcti] counter-define|counter-read -x <nv-index>\n"
	        "       attestd [-T tcti] counter-raise -x <nv-index> -v <n>\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *tconf = NULL, *pcrs = NULL, *digest = NULL, *in = NULL, *out = NULL;
	const char *nonce = NULL, *fwlog = NULL, *log = NULL, *keyfile = NULL, *relfile = NULL, *cmd;
	TPM2_HANDLE nv_index = 0x01800100, handle = 0;
	uint64_t value = 0;
	int port = 7300, opt, rc;

	if (argc > 2 && strcmp(argv[1], "-T") == 0) {
		tconf = argv[2];
		argv += 2;
		argc -= 2;
	}
	if (argc < 2)
		usage();
	cmd = argv[1];
	argv++;
	argc--;
	optind = 1;
	while ((opt = getopt(argc, argv, "p:d:i:o:n:f:l:P:x:v:H:k:r:")) != -1) {
		switch (opt) {
		case 'p': pcrs = optarg; break;
		case 'd': digest = optarg; break;
		case 'i': in = optarg; break;
		case 'o': out = optarg; break;
		case 'n': nonce = optarg; break;
		case 'f': fwlog = optarg; break;
		case 'l': log = optarg; break;
		case 'P': port = atoi(optarg); break;
		case 'x': nv_index = (TPM2_HANDLE)strtoul(optarg, NULL, 0); break;
		case 'v': value = strtoull(optarg, NULL, 0); break;
		case 'H': handle = (TPM2_HANDLE)strtoul(optarg, NULL, 0); break;
		case 'k': keyfile = optarg; break;
		case 'r': relfile = optarg; break;
		default: usage();
		}
	}

	tpm_open(tconf);
	if (!strcmp(cmd, "ak-pub") && optind < argc)
		rc = cmd_ak_pub(argv[optind]);
	else if (!strcmp(cmd, "seal") && (pcrs || keyfile) && in && (out || handle))
		rc = cmd_seal(pcrs, digest, keyfile, in, out, handle);
	else if (!strcmp(cmd, "unseal") && (pcrs || (keyfile && relfile)) && (in || handle) && out)
		rc = cmd_unseal(pcrs, keyfile, relfile, in, out, handle);
	else if (!strcmp(cmd, "quote") && pcrs && nonce && out)
		rc = cmd_quote(pcrs, nonce, out, fwlog, log);
	else if (!strcmp(cmd, "serve") && pcrs)
		rc = cmd_serve(port, pcrs, fwlog, log, handle, keyfile);
	else if (!strcmp(cmd, "counter-define"))
		rc = cmd_counter_define(nv_index);
	else if (!strcmp(cmd, "counter-read"))
		rc = cmd_counter_read(nv_index);
	else if (!strcmp(cmd, "counter-raise") && value)
		rc = cmd_counter_raise(nv_index, value);
	else
		usage();
	tpm_close();
	return rc;
}
