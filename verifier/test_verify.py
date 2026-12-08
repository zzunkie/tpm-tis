"""Checks the verifier against a real swtpm quote (tools/make-quote-fixture.sh)."""
import hashlib
import pathlib
import unittest

import at_verify as v

FIX = pathlib.Path(__file__).parent / "fixtures"


def load():
    msg = (FIX / "quote.msg").read_bytes()
    sig = (FIX / "quote.sig").read_bytes()
    ak = (FIX / "ak.pem").read_bytes()
    nonce = bytes.fromhex((FIX / "nonce.hex").read_text().strip())
    raw = (FIX / "quote.pcrs").read_bytes()
    pcrs = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    ev = bytes.fromhex((FIX / "pcr16-event.hex").read_text().strip())
    return msg, sig, ak, nonce, pcrs, ev


class QuoteTests(unittest.TestCase):
    def test_valid_quote(self):
        msg, sig, ak, nonce, pcrs, _ = load()
        r = v.verify(msg, sig, ak, nonce, pcrs)
        self.assertTrue(r.ok, r.reason)
        self.assertEqual(sorted(r.pcr_values), [0, 4, 7, 16])

    def test_tampered_attestation(self):
        msg, sig, ak, nonce, pcrs, _ = load()
        bad = bytearray(msg)
        bad[-1] ^= 1
        r = v.verify(bytes(bad), sig, ak, nonce, pcrs)
        self.assertFalse(r.ok)
        self.assertIn("signature", r.reason)

    def test_wrong_nonce(self):
        msg, sig, ak, nonce, pcrs, _ = load()
        r = v.verify(msg, sig, ak, b"\x00" * len(nonce), pcrs)
        self.assertFalse(r.ok)
        self.assertIn("nonce", r.reason)

    def test_lied_pcr_value(self):
        msg, sig, ak, nonce, pcrs, _ = load()
        pcrs[3] = bytes(32)
        r = v.verify(msg, sig, ak, nonce, pcrs)
        self.assertFalse(r.ok)
        self.assertIn("PCR digest", r.reason)

    def test_log_and_manifest(self):
        msg, sig, ak, nonce, pcrs, ev = load()
        events = [v.Event(16, ev, "ifs:/proc/boot/procnto-smp-instr")]
        golden = [v.Event(16, ev, "ifs:/proc/boot/procnto-smp-instr", "x86_64.build:12")]
        self.assertTrue(v.verify(msg, sig, ak, nonce, pcrs, events, golden).ok)

        other = hashlib.sha256(b"patched kernel").digest()
        golden_new = [v.Event(16, other, "ifs:/proc/boot/procnto-smp-instr", "x86_64.build:12")]
        r = v.verify(msg, sig, ak, nonce, pcrs, events, golden_new)
        self.assertFalse(r.ok)
        self.assertEqual(r.findings[0].kind, "changed")
        self.assertEqual(r.findings[0].where, "x86_64.build:12")

    def test_log_that_hides_a_measurement(self):
        msg, sig, ak, nonce, pcrs, _ = load()
        fake = [v.Event(16, hashlib.sha256(b"clean").digest(), "ifs:/proc/boot/procnto-smp-instr")]
        r = v.verify(msg, sig, ak, nonce, pcrs, fake)
        self.assertFalse(r.ok)
        self.assertEqual(r.findings[0].kind, "log-mismatch")


if __name__ == "__main__":
    unittest.main()
