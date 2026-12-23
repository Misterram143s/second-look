# Second Look

Paste a suspicious email, SMS, WhatsApp message or DM. Second Look tells you which scam pattern it matches, quotes the exact lines that gave it away, and what to do next. Everything runs in the browser tab: nothing you paste is sent anywhere, and there is no server.

Live: (GitHub Pages link added after publish)

## Why

Most scam advice is a list of red flags read after the money is gone. The useful moment is the thirty seconds before someone taps a link, and in that moment people need three things: a plain verdict, the specific lines that triggered it, and the next step. This tool is built for that moment.

## What it does

- **A scam score** from a small Naive Bayes classifier trained on a generated corpus (see `train.py`). The weights ship as `model.json`, so the scoring is inspectable and runs offline.
- **Named tactics with quoted spans**: pressure to act now, asks for a password or OTP, unusual payment routes, claimed authority, secrecy, channel switching, unasked prizes or jobs, and links whose domain does not match the brand.
- **Link findings**: bare IP addresses, cheap domain endings, brand names spelled with digits, hyphen stuffing.
- **What to do next**, scaled to the verdict, including the Indian reporting route (cybercrime.gov.in).

## Honest limits

- The classifier is trained on **synthetic messages generated from templates**. Its held-out accuracy on that corpus is 100 percent, and that number is flattering: templated messages are far easier than real ones. Treat the score as a reading aid, not a verdict.
- Rule-based tactic detection is transparent but literal. A scam written in a way nobody has seen yet can score low.
- Nothing here is legal or financial advice. If money has moved, call the bank first.

## Run it

```
python3 train.py     # rebuilds data/corpus.jsonl and model.json
python3 -m http.server 8000  # then open http://localhost:8000
```

No build step, no dependencies, no keys.

## Files

- `index.html` - the page
- `engine.js` - featurisation, scoring, tactic rules, link findings
- `app.js` - UI wiring
- `train.py` - corpus generator and trainer
- `model.json` - exported weights (trained on 1400 synthetic messages, 900 kept token weights)
- `corpus.jsonl` - the generated corpus

## Disclosure

The code was written by an AI agent under my direction; the design decisions, the honest-limits section and the testing are mine. The corpus is synthetic and labelled as such in the app footer.
