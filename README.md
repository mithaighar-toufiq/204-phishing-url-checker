# 204 - Phishing URL Checker (Cybersecurity)

Part of the TOUSI 280 project plan, Cybersecurity series. An offline,
educational tool that inspects a suspicious link as text and explains the
red flags in it. The URL is never opened, fetched or resolved - there are no
network calls at all.

## How to run

Open `index.html` in any browser (double-click it). No server or internet
needed. Paste a link (do not click the real one) or use the built-in samples.

## Features

Heuristic checks, each with points toward a 0-100 risk score and a plain
explanation:

- The @ trick: embedded credentials hide the real host.
- Brand in the subdomain (google.com.evil.example) vs the real registered
  domain, read from the right, with co.in style domains handled.
- Typosquatting and lookalike spellings against a known-brand list (Google,
  PayPal, Amazon, Apple, Microsoft, SBI, HDFC Bank, ICICI Bank, Paytm,
  PhonePe, Flipkart and more), using Levenshtein edit distance plus
  lookalike-letter normalisation (0 for o, 1 for l, rn for m).
- Punycode (xn--) and unicode homograph characters.
- IP-address hosts (including hex and decimal forms), URL shorteners,
  suspicious cheap TLDs, deep subdomain chains, hyphen/digit stuffing,
  excessive length, non-standard ports, percent-encoding tricks, executable
  download links, urgency/bait keywords, and missing HTTPS.
- Good signs are listed too, the link is broken into scheme / host /
  registered domain / subdomain / path / query, and the verdict ranges from
  Low risk to High risk with safe next steps.

## Honest limits

This is a heuristic teaching tool, not an antivirus. It cannot know whether a
domain is newly registered, compromised, or actually malicious, and a
well-made phishing link can score low while a clumsy legitimate link can
score high. A low score never proves a link is safe. For banking and logins,
use the official app or type the address yourself instead of trusting links
from messages.

## Safety

For learning and checking links sent to you only. Never test other people's
systems without their permission, and never enter real credentials on a page
you reached from a suspicious link.

Built by MITHAIGHAR TOUFIQ
