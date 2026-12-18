<div align="center">

# 🎣 PHISHING EMAIL ANALYSER

**Upload an email or scan your Gmail inbox. Get a verdict *and* the reasons behind it.**

[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-0D1117?style=for-the-badge&logo=fastapi&logoColor=009688)](https://fastapi.tiangolo.com/)
[![Gmail API](https://img.shields.io/badge/Gmail_API-Inbox_Scan-0D1117?style=for-the-badge&logo=gmail&logoColor=EA4335)](https://developers.google.com/gmail/api)
[![Zero Execution](https://img.shields.io/badge/Analysis-In--Memory_Safe-0D1117?style=for-the-badge&logo=shield&logoColor=22C55E)](#-safety-by-design)
[![Explainable](https://img.shields.io/badge/Verdicts-Explainable-0D1117?style=for-the-badge&logoColor=8A2BE2)](#-how-scoring-works)

[Features](#-two-ways-to-scan) • [Detection](#-what-it-detects) • [Scoring](#-how-scoring-works) • [Get Started](#-get-started) • [Safety](#-safety-by-design)

<!-- 📸 Add a screenshot of the web dashboard here:
<img src="docs/dashboard.png" alt="Dashboard" width="85%">
-->

</div>

---

## ⚡ Two ways to scan

<table>
<tr>
<td width="50%" valign="top">

### 📤 Upload an `.eml`
Drag in a suspicious email and get a **Low / Medium / High** verdict with the top reasons first. Processed in memory, never saved.

</td>
<td width="50%" valign="top">

### 📥 Scan your Gmail inbox
Connect Gmail from the **`/inbox`** page and triage your recent emails in one click, sorted into **Safe**, **Suspicious** and **High Risk**, each with a full explanation.

</td>
</tr>
</table>

Both go through the same analysis engine, so they always agree.

```mermaid
flowchart LR
    A[📤 Uploaded .eml] --> C[🧠 Analysis engine]
    B[📥 Gmail inbox] --> C
    C --> D[🚦 Verdict + reasons]
```

---

## 🕵️ What it detects

| Area | What gets inspected |
|---|---|
| 📨 **Sender & Auth** | SPF / DKIM / DMARC results, `From` vs `Reply-To` vs `Return-Path` mismatches, brand-impersonating display names |
| 🔗 **Links** | Link text hiding the real destination, lookalike domains (`paypa1.com`), raw IPs, URL shorteners, punycode, plain `http://` |
| 📎 **Attachments** | Risky file types, macro-enabled Office files, double extensions (`invoice.pdf.exe`), SHA-256 fingerprints |
| ✍️ **Wording** | Urgency and threats, credential and reward lures, generic greetings, embedded password boxes |

> SPF, DKIM and DMARC aren't re-run. The tool reads the verdicts your mail server already wrote into the `Authentication-Results` header.

---

## 📥 Gmail inbox scan

- 🔐 **OAuth 2.0:** connects locally using your own Google Cloud credentials (`credentials.json`).
- ⚡ **One-click triage:** fetches your recent inbox messages and classifies each one with an explanation.
- 🏠 **Local-first privacy:** OAuth tokens stay on your machine and are excluded from version control.

---

## 🎯 How scoring works

Every check reports findings in one format (`check`, `result`, `points`, `detail`), so the scorer can combine them.

| | Rule |
|:---:|---|
| **1** | **Per-area cap:** each of the 4 areas adds at most **50 points**, so one noisy area can't decide alone |
| **2** | **Thresholds:** `0–29` 🟢 Low · `30–69` 🟠 Medium · `70+` 🔴 High |
| **3** | **Overrides:** a password box or double extension forces 🔴 **High**. A link mismatch, lookalike domain or brand impersonation forces at least 🟠 **Medium** |
| **4** | **Explainable:** the top 3 reasons show first, and every point traces to a specific finding |

Weights and thresholds are easy to tune in `analyzer/scoring.py`.

---

## 🚀 Get started

```bash
git clone https://github.com/priyakantji301/phishing-analyser.git
cd phishing-analyser
python3 -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload
```

Open **http://127.0.0.1:8000** and upload an `.eml`, or head to the inbox page to scan Gmail.

### Connect Gmail (one-time setup)

1. Create a project in the [Google Cloud Console](https://console.cloud.google.com/) and enable the **Gmail API**.
2. Create an **OAuth 2.0 Client ID** and save the downloaded file as `credentials.json` in the project root.
3. Make sure `credentials.json` and `token.json` are listed in `.gitignore` so your secrets never get pushed.
4. Open the dashboard, go to `/inbox`, and connect your account.

---

## 🛡️ Safety by design

- 🚫 **Zero execution:** links are never visited, attachments are never opened.
- 🧠 **In-memory only:** uploaded `.eml` files (5 MB limit) are never written to disk.
- 🧼 **XSS-safe UI:** all values are auto-escaped, and the email's own HTML is never rendered.
- 🔒 **Local-only:** binds to `127.0.0.1` with the interactive API docs disabled.
- 🧪 **Isolated samples:** `samples/real/` is git-ignored. Handle real phishing samples inside a VM.

---

## ⚠️ Limitations

- A pass on SPF/DKIM/DMARC doesn't prove safety, because attackers can set them up on lookalike domains.
- Brand, shortener and phrase lists are hand-curated and English-only.
- Attachment checks use filenames and hashes. Archives (`.zip`, `.rar`) aren't unpacked.
- Only `<a>` links are inspected. Bare text URLs, image links and QR codes aren't.
- Built for local use: no login, rate limiting or HTTPS.

---

<div align="center">

**Found it useful? Drop a ⭐**

*For educational and defensive use only.*

</div>
