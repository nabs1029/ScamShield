#!/usr/bin/env python3
"""Unit tests for ScamShield (stdlib unittest)."""

from __future__ import annotations

import unittest

from scamshield import analyze


class ScamShieldTests(unittest.TestCase):
    def test_empty(self):
        r = analyze("")
        self.assertEqual(r.score, 0)
        self.assertEqual(r.verdict, "LIKELY_OK")

    def test_benign_otp_from_bank_style(self):
        # Just mentioning OTP without asking to share can still flag lightly;
        # a normal reminder without urgency/links should stay low.
        r = analyze("Your package will arrive tomorrow between 2-4pm.")
        self.assertLess(r.score, 20)
        self.assertEqual(r.verdict, "LIKELY_OK")

    def test_lottery_scam(self):
        r = analyze(
            "Congratulations! You have won Rs 25,00,000 in the lucky lottery. "
            "Claim your prize now at http://prize-claim.xyz/win"
        )
        self.assertGreaterEqual(r.score, 45)
        self.assertIn(r.verdict, ("SUSPICIOUS", "LIKELY_SCAM"))

    def test_otp_harvest(self):
        r = analyze("URGENT: Your account will be blocked. Reply with your OTP immediately.")
        self.assertGreaterEqual(r.score, 40)
        self.assertTrue(any("OTP" in x or "otp" in x.lower() for x in r.reasons))

    def test_shortener(self):
        r = analyze("Update KYC here: https://bit.ly/fake-kyc-link before it expires today")
        self.assertGreaterEqual(r.score, 40)

    def test_brand_mismatch(self):
        r = analyze(
            "Dear customer, SBI account suspended. Verify at http://sbi-secure-login.xyz/auth"
        )
        self.assertGreaterEqual(r.score, 45)

    def test_upi_collect(self):
        r = analyze("Please pay via upi://pay?pa=scammer@upi&am=5000 collect request waiting")
        self.assertGreaterEqual(r.score, 20)


if __name__ == "__main__":
    unittest.main()
