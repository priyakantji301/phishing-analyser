<div align="center">

# 🎣 Phishing Email Analyser

**Drop in a suspicious `.eml`. Get a verdict *and* the receipts.**

![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Safe](https://img.shields.io/badge/Analysis-In--Memory-2ea44f?style=for-the-badge)
![Explainable](https://img.shields.io/badge/Verdicts-Explainable-8A2BE2?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

<!-- <img src="docs/report.png" alt="Web report" width="80%"> -->

</div>

---

Returns a **Low / Medium / High** verdict with the reasons behind it. Runs as a **CLI**, a **web app**, or a **JSON API**. It never visits links, never opens attachments, and never saves your upload.

```text
$ python3 main.py samples/fake/fake1.eml

  VERDICT: 🔴 HIGH RISK (score 130)
   1. Link text says one domain, points to another
   2. Lookalike domain detected
   3. SPF/DKIM/DMARC failed, Reply-To mismatches From
```

## 🕵️ What it checks

| Area | Examples |
|---|---|
| 📨 **Sender** | SPF/DKIM/DMARC results, From vs Reply-To vs Return-Path, brand-impersonating display names |
| 🔗 **Links** | Hidden destinations, lookalikes (`paypa1.com`), raw IPs, shorteners, punycode, plain `http` |
| 📎 **Attachments** | Risky types, macro Office files, double extensions (`invoice.pdf.exe`), SHA-256 hashes |
| ✍️ **Wording** | Urgency, threats, credential requests, reward lures, password boxes |

## 🚀 Quick start

```bash
git clone https://github.com/priyakantji301/phishing-analyser.git
cd phishing-analyser
python3 -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

```bash
python3 main.py samples/fake/fake1.eml                          # CLI
uvicorn app:app --reload                                        # Web app at http://127.0.0.1:8000
curl -s -F "file=@samples/fake/fake1.eml" http://127.0.0.1:8000/api/analyze   # API
```

## 🎯 How scoring works

1. Each of the 4 areas adds **at most 50 points**, so no single area decides alone.
2. **0–29** Low · **30–69** Medium · **70+** High.
3. **Overrides:** a password box or double extension forces **High**. A link mismatch, lookalike domain or brand impersonation forces **at least Medium**.
4. Every point traces back to a finding, and the top 3 reasons are shown first.

Weights are easy to tune in `analyzer/`.

## 🛡️ Safety by design

Links are never visited · attachments are never opened · uploads stay in memory (`.eml` only, 5 MB) · output is auto-escaped · server binds to `127.0.0.1` · `samples/real/` is git-ignored (use a VM for real samples).

## ⚠️ Limitations

- Passing SPF/DKIM/DMARC doesn't prove an email is safe.
- Keyword and brand lists are short and English-only.
- Attachment checks trust filenames; archives aren't inspected.
- Only `<a>` links are checked (no bare URLs, image links or QR codes).
- No login, rate limiting or HTTPS, so run it locally.

## 📄 License

MIT. For educational and defensive use only.

<div align="center">

**Found it useful? Drop a ⭐**

</div>
