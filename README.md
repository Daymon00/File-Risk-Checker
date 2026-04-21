# File Risk Checker

Drag and drop a file and get a quick read on whether it's worth opening. It hashes the file, runs some basic checks on the name & extension, then looks the hash up on VirusTotal. Your file never leaves your machine, only the hash gets sent.
Not a replacement for antivirus. Just a check before opening something sketchy.

---

## Setup

```
pip install requests tkinterdnd2
```

tkinterdnd2 is just for drag & drop but skip it if you want, the Browse button still works.

You will also need a free VirusTotal API key from [virustotal.com](https://www.virustotal.com). Once you get it, drop you can drop it near the top of the file:

```python
VT_API_KEY = "your_key_here"
```

Free tier is limited to 4 lookups per minute. So you might get an error if you do too many.

---

## Running it

```
python file_risk_checker.py
```

---

## What it checks

- Known risky extensions like `.exe`, `.bat`, `.ps1`, `.js` and a few others
- Double extensions like `invoice.pdf.exe`
- Empty files
- Whether VirusTotal has seen the hash before and how many engines on VT has flagged it

---

## Some things to know

A good result doesn't mean the file is safe, it just means nothing obvious came up. If VT has never seen the hash, it'll say so, which is common for new or custom files.
