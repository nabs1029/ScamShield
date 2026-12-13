#!/usr/bin/env python3
"""ScamShield — rule-based scam score for SMS / UPI / WhatsApp messages.

v0.1.0 — early version. Heuristics only; not a guarantee of safety.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import urlparse


URGENCY_WORDS = (
    "urgent",
    "immediately",
    "act now",
    "within 24 hours",
    "within 24 hrs",
    "account will be blocked",
    "account blocked",
    "suspended",
    "last chance",
    "limited time",
    "expire today",
    "expires today",
    "do it now",
    "asap",
)

OTP_PIN_PATTERNS = (
    r"\botp\b",
    r"\bpin\b",
    r"\bcvv\b",
    r"one[- ]time password",
    r"share (your )?otp",
    r"send (your )?otp",
    r"enter (your )?otp",
    r"verify (your )?pin",
    r"atm pin",
    r"netbanking password",
)

UPI_COLLECT_PATTERNS = (
    r"upi://pay",
    r"pay\\?pa=",
    r"collect request",
    r"upi collect",
    r"send money to",
    r"transfer (?:rs\\.?|inr|₹)\\s*\\d+",
    r"pay (?:rs\\.?|inr|₹)\\s*\\d+",
)

LOTTERY_PRIZE_PATTERNS = (
    r"you have won",
    r"congratulations.{0,40}won",
    r"lottery",
    r"lucky winner",
    r"claim your prize",
    r"prize money",
    r"jackpot",
    r"free gift",
    r"won ₹",
    r"won rs",
)

KYC_EXPIRY_PATTERNS = (
    r"kyc (?:is )?expir",
    r"update kyc",
    r"kyc pending",
    r"complete your kyc",
    r"aadhaar (?:is )?link",
    r"pan (?:card )?verif",
)

SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
    "bl.ink",
)

SUSPICIOUS_TLDS = (".xyz", ".top", ".club", ".icu", ".click", ".loan", ".work", ".gq", ".tk", ".ml", ".cf", ".ga")

TRUSTED_BANK_HINTS = (
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "pnbindia.in",
    "unionbankofindia.co.in",
    "bankofbaroda.in",
    "yesbank.in",
    "rbi.org.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "npci.org.in",
)

URL_RE = re.compile(r"https?://[^\s<>"']+|www\.[^\s<>"']+", re.IGNORECASE)


@dataclass
class Finding:
    reason: str
    weight: int


@dataclass
class Result:
    score: int
    verdict: str
    reasons: List[str] = field(default_factory=list)


def _verdict(score: int) -> str:
    if score >= 75:
        return "LIKELY_SCAM"
    if score >= 45:
        return "SUSPICIOUS"
    if score >= 20:
        return "CAUTION"
    return "LIKELY_OK"


def _find_urls(text: str) -> List[str]:
    return URL_RE.findall(text)


def _host(url: str) -> str:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def analyze(message: str) -> Result:
    text = message.strip()
    if not text:
        return Result(score=0, verdict="LIKELY_OK", reasons=["empty message"])

    lower = text.lower()
    findings: List[Finding] = []

    for word in URGENCY_WORDS:
        if word in lower:
            findings.append(Finding(f"urgency language: '{word}'", 12))
            break

    for pat in OTP_PIN_PATTERNS:
        if re.search(pat, lower):
            findings.append(Finding("asks for OTP / PIN / password", 28))
            break

    for pat in UPI_COLLECT_PATTERNS:
        if re.search(pat, lower):
            findings.append(Finding("UPI / payment collect pattern", 22))
            break

    for pat in LOTTERY_PRIZE_PATTERNS:
        if re.search(pat, lower):
            findings.append(Finding("lottery / prize / winner pattern", 25))
            break

    for pat in KYC_EXPIRY_PATTERNS:
        if re.search(pat, lower):
            findings.append(Finding("KYC expiry / update pressure", 18))
            break

    urls = _find_urls(text)
    if urls:
        for url in urls:
            host = _host(url)
            if not host:
                findings.append(Finding(f"malformed link: {url[:60]}", 15))
                continue
            if any(host == s or host.endswith("." + s) for s in SHORTENERS):
                findings.append(Finding(f"URL shortener: {host}", 20))
            if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
                findings.append(Finding(f"suspicious TLD on {host}", 15))
            # Mismatched brand: message mentions a bank but link is not that bank's domain
            for brand_host in TRUSTED_BANK_HINTS:
                brand = brand_host.split(".")[0]
                if brand in lower and brand not in host and not any(
                    h in host for h in TRUSTED_BANK_HINTS
                ):
                    findings.append(
                        Finding(
                            f"brand '{brand}' mentioned but link points to {host}",
                            30,
                        )
                    )
                    break
        if not any(f.reason.startswith("brand ") for f in findings):
            # generic unknown link nudge if no trusted domain
            hosts = [_host(u) for u in urls]
            if hosts and not any(
                any(h == t or h.endswith("." + t) for t in TRUSTED_BANK_HINTS)
                for h in hosts
                if h
            ):
                findings.append(Finding(f"contains link(s): {', '.join(hosts[:3])}", 8))

    # Phone / account harvesting
    if re.search(r"\b(?:account|a/c|ac) (?:number|no\.?|details)\b", lower):
        findings.append(Finding("asks for account number / details", 16))
    if re.search(r"\b(?:share|send|reply with) (?:your )?(?:card|cvv|otp)\b", lower):
        findings.append(Finding("asks to share card / CVV / OTP", 28))

    # Deduplicate by reason text, keep max weight
    by_reason: dict[str, int] = {}
    for f in findings:
        by_reason[f.reason] = max(by_reason.get(f.reason, 0), f.weight)

    score = min(100, sum(by_reason.values()))
    reasons = sorted(by_reason.keys(), key=lambda r: -by_reason[r])
    if not reasons:
        reasons = ["no scam heuristics matched"]

    return Result(score=score, verdict=_verdict(score), reasons=reasons)


def format_result(result: Result, message: str) -> str:
    lines = [
        "ScamShield v0.1.0",
        "-" * 40,
        f"Score   : {result.score}/100",
        f"Verdict : {result.verdict}",
        "Reasons :",
    ]
    for r in result.reasons:
        lines.append(f"  - {r}")
    preview = message.strip().replace("\n", " ")
    if len(preview) > 120:
        preview = preview[:117] + "..."
    lines.append(f"Message : {preview}")
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scamshield",
        description="Score how likely an SMS/UPI/WhatsApp message is a scam.",
    )
    parser.add_argument("message", nargs="?", help="Message text to analyze")
    parser.add_argument(
        "--file",
        "-f",
        help="Read messages from a file (one per line; blank lines skipped)",
    )
    args = parser.parse_args(argv)

    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                lines = [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
        except OSError as exc:
            print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 2
        if not lines:
            print("error: no messages in file", file=sys.stderr)
            return 2
        for i, msg in enumerate(lines, 1):
            if len(lines) > 1:
                print(f"\n=== message {i}/{len(lines)} ===")
            print(format_result(analyze(msg), msg))
        return 0

    if args.message is None:
        parser.print_help()
        return 2

    print(format_result(analyze(args.message), args.message))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
