# ScamShield

**v0.1.0** — early open-source release from [NS Labs](https://nabeel-a.netlify.app).

Rule-based detector that scores how likely an SMS, UPI, or WhatsApp message is a scam. It looks for urgency language, OTP/PIN harvests, UPI collect requests, lottery/prize bait, KYC-expiry pressure, URL shorteners, suspicious TLDs, and brand/domain mismatches.

> Heuristics only. A low score does not mean a message is safe; a high score does not prove fraud. When in doubt, verify through official apps or phone numbers you already trust.

## Requirements

- Python 3.9+ (standard library only — no pip packages)

## Quick start

```bash
python scamshield.py "Congratulations! You have won Rs 10,00,000. Claim at http://win-now.xyz/prize"
```

Example output:

```
ScamShield v0.1.0
----------------------------------------
Score   : 68/100
Verdict : SUSPICIOUS
Reasons :
  - brand 'sbi' mentioned but link points to ...
  - lottery / prize / winner pattern
  - suspicious TLD on ...
Message : ...
```

Batch mode:

```bash
python scamshield.py --file samples/messages.txt
```

## Verdict bands

| Score | Verdict |
|------:|---------|
| 0–19  | LIKELY_OK |
| 20–44 | CAUTION |
| 45–74 | SUSPICIOUS |
| 75–100 | LIKELY_SCAM |

## Tests

```bash
python -m unittest tests.test_scamshield -v
```

## Roadmap

- Learn common Indian SMS templates (banks, couriers) as allow-list patterns
- Optional WhatsApp export (.txt) parser
- Export findings as JSON for dashboards
- Simple browser bookmarklet that posts selected text to a local score endpoint
- Multilingual urgency lexicon (Hindi / Tamil / Malayalam)

## License

MIT © 2026 Nabeel Mohammad A
