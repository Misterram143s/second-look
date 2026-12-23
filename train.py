"""Build a synthetic corpus of scam and legitimate short messages, train a small
multinomial Naive Bayes classifier over token features, and export the weights
to model.json for the browser.

Everything here is generated: the messages are templates with slot fillers, not
real messages from anyone. The point is a small, inspectable model that can be
trained in seconds and shipped as a static file, with the weights visible.

Usage:  python3 scripts/train.py
Output: data/corpus.jsonl, model.json
"""

import json
import math
import os
import random
import re
from collections import Counter, defaultdict

random.seed(7)

BRANDS = ["Amazon", "SBI", "HDFC", "PayPal", "Netflix", "DHL", "FedEx", "IRCTC", "Flipkart",
          "PhonePe", "Google", "Microsoft", "Apple", "WhatsApp", "Income Tax Department"]
FIRST = ["Rahul", "Priya", "Arjun", "Meera", "Karthik", "Sneha", "Vikram", "Anita", "Ravi", "Divya"]
AMOUNTS = ["Rs 4,999", "Rs 25,000", "Rs 1,20,000", "$250", "$1,850", "0.42 ETH", "50,000 USDT", "Rs 999"]
DEADLINES = ["within 24 hours", "in the next 2 hours", "before midnight tonight", "within 30 minutes",
             "by end of day", "immediately"]
LINKS = ["http://amaz0n-verify.top/kyc", "https://sbi-secure-login.info/otp", "http://bit.ly/3xKq9",
         "https://paypa1-support.click/restore", "http://192.168.4.11/login", "https://dhl-redelivery.site/pay",
         "https://forms.gle/x9Kq2", "https://tinyurl.com/claim-prize"]
PHONES = ["+91 98XXXX1234", "080-4718-2233", "+1 415 555 0132"]
UPI = ["payments@okhdfcbank", "refund.desk@ybl", "support@paytm"]
ROLES = ["the security team", "your account manager", "the HR department", "customs", "the bank",
         "the recruitment team", "customer care"]

SCAM_TEMPLATES = [
    "Dear customer, your {brand} account will be suspended {deadline}. Verify your KYC at {link} or your balance of {amount} will be frozen.",
    "URGENT: We detected a login from an unknown device on your {brand} account. Confirm your password and OTP here {link} to avoid closure {deadline}.",
    "Congratulations! You are the lucky winner of {amount} in the {brand} anniversary draw. Pay the processing fee of {amount} to {upi} to release your prize.",
    "This is {role}. Your parcel is held at customs. Pay the clearance charge of {amount} to {upi} {deadline} or it will be returned.",
    "Hi, this is {first} from {role}. I am working from home today. Please send the {amount} vendor payment to the new account below and keep this between us.",
    "Work from home and earn {amount} per week. No experience needed. Registration fee only {amount}. WhatsApp {phone} to start today.",
    "Your {brand} bill of {amount} is overdue. Pay now at {link} to avoid disconnection {deadline}.",
    "Final notice: your electricity connection will be cut {deadline}. Clear {amount} on {upi} and share the screenshot.",
    "Sir, I am from {brand} customer care. To reverse the wrong debit of {amount}, install AnyDesk and share the 9 digit code.",
    "Your resume has been shortlisted for a {amount} per month role. Pay the security deposit to {upi} to receive the offer letter {deadline}.",
    "We are from the {brand} fraud team. Someone is using your card. Read me the OTP we just sent so we can block the transaction {deadline}.",
    "Hello, I found your number on {brand}. I can double your investment of {amount} in 7 days. Send to {upi} and I will send the profit tonight.",
    "Your account has been locked for security reasons. Re-activate at {link} {deadline}. Failure to comply will result in permanent closure.",
    "Dear {first}, this is a restricted message. Do not discuss it with colleagues. Transfer {amount} to {upi} for the audit and I will approve the refund.",
    "Click {link} to claim your {brand} reward of {amount}. Offer expires {deadline}.",
    "ALERT: unusual activity. Your {brand} password expires {deadline}. Reset at {link} and confirm the code you receive.",
    "I am selling tickets for the concert. Send {amount} to {upi} and I will transfer the tickets on WhatsApp {phone}.",
    "Your KYC has expired. Send your Aadhaar photo and a selfie to {phone} {deadline} or your SIM will be deactivated.",
    "Hi, I am {first}. My phone broke, this is my new number. I need {amount} urgently for a hospital bill, please send to {upi} and do not call.",
    "This is the {brand} lottery desk. You have been selected. Pay {amount} as GST to {upi} and your {amount} prize will be released {deadline}.",
]

LEGIT_TEMPLATES = [
    "Hi {first}, the {brand} invoice for {amount} is attached. Let me know if you need anything else before Friday.",
    "Reminder: our call with {first} is tomorrow at 4pm. Agenda is the Q1 roadmap and the hiring plan.",
    "Your {brand} order has shipped. Tracking number is 88231. Delivery is expected on Thursday.",
    "Thanks for the review notes, {first}. I fixed the two failing tests and pushed to main.",
    "Hey, are we still on for lunch on Saturday? I can book the place near the office.",
    "Your monthly statement for {brand} is ready. Log in to your account to view the {amount} balance.",
    "Team, the deploy went out at 6pm. No errors so far. I will watch the dashboards for an hour.",
    "Hi {first}, sharing the minutes from today's meeting. Action items are on the last page.",
    "Your {brand} subscription renews on the 14th for {amount}. You can cancel any time from settings.",
    "The library book you reserved is now available for pickup. Please collect it within 5 days.",
    "Good morning {first}, the interview is confirmed for Monday at 11am. The panel will be three people.",
    "Here is the design file for the new dashboard. Comments are open until Thursday.",
    "Your electricity bill for November is {amount}. Payment is due on the 28th through the usual portal.",
    "I reviewed your pull request. Left three comments, all small. Happy to pair on the parser tomorrow.",
    "The train from Hyderabad to Bengaluru is running 20 minutes late. Platform 4.",
    "Hi, this is {first} from the {brand} support team. Your ticket is resolved, and the refund of {amount} was processed today.",
    "Class is moved to room 204 this week. Bring the printed worksheet.",
    "Your appointment with the dentist is confirmed for Tuesday at 10:30am. Reply if you need to reschedule.",
    "We have received your application for the backend role. The team will get back to you within two weeks.",
    "The vendor invoice of {amount} has been approved. Finance will process it in the next payment run.",
    "Your {brand} OTP is 448192. It is valid for 10 minutes. Do not share it with anyone.",
    "Thanks for sending the deck. I will read it tonight and send comments before the client call.",
    "The weekly report is attached. Revenue is up 4 percent week over week.",
    "Hi {first}, the flat viewing is confirmed for Sunday at noon. The caretaker will let you in.",
]

BENIGN_TRICKY = [
    "Your {brand} OTP is 771903. It is valid for 10 minutes. Never share this code with anyone, including our staff.",
    "Please pay the {amount} invoice by Friday to the account on the invoice. Let me know if you need a receipt.",
    "Final reminder: the {brand} annual report review is due {deadline}. Please upload your comments to the shared folder.",
    "URGENT: the production database is down. Join the incident call now.",
    "Congratulations {first} on shipping the release. The team worked late on this one.",
    "Your parcel is out for delivery today between 10am and 1pm.",
]


def fill(t):
    return t.format(
        brand=random.choice(BRANDS), first=random.choice(FIRST), amount=random.choice(AMOUNTS),
        deadline=random.choice(DEADLINES), link=random.choice(LINKS), phone=random.choice(PHONES),
        upi=random.choice(UPI), role=random.choice(ROLES),
    )


def build(n_scam=700, n_legit=700):
    rows = []
    for _ in range(n_scam):
        base = fill(random.choice(SCAM_TEMPLATES))
        if random.random() < 0.25:
            base = base + " " + fill(random.choice(SCAM_TEMPLATES))
        rows.append({"text": base, "label": "scam"})
    for _ in range(n_legit):
        pool = LEGIT_TEMPLATES if random.random() > 0.12 else BENIGN_TRICKY
        rows.append({"text": fill(random.choice(pool)), "label": "legit"})
    noise = ["Thanks, I will take a look after lunch.", "Please confirm the meeting room.",
             "Attaching the latest version for review.", "Let me know if this works for you.",
             "The client asked for one more change.", "I have updated the tracker."]
    for r in rows:
        if random.random() < 0.22:
            r["text"] = r["text"] + " " + random.choice(noise)
        if random.random() < 0.10:
            r["text"] = r["text"].replace(" ", "  ", 1)
    random.shuffle(rows)
    return rows


TOKEN_RE = re.compile(r"[a-z0-9@._/-]+")


def tokens(text):
    return TOKEN_RE.findall(text.lower())


def featurize(text):
    toks = tokens(text)
    feats = list(toks)
    feats += ["bi:" + a + "_" + b for a, b in zip(toks, toks[1:])]
    if re.search(r"https?://", text):
        feats.append("has_url")
    if re.search(r"\+?\d[\d\s-]{7,}", text):
        feats.append("has_phone")
    if re.search(r"(rs\.?|inr|\$|usdt|eth)\s?[\d,]+", text, re.I):
        feats.append("has_amount")
    if sum(1 for c in text if c.isupper()) > max(12, len(text) * 0.25):
        feats.append("shouty")
    if text.count("!") >= 2:
        feats.append("exclaim")
    return feats


def train(rows):
    counts = {"scam": Counter(), "legit": Counter()}
    totals = {"scam": 0, "legit": 0}
    docs = Counter()
    vocab = set()
    for r in rows:
        f = featurize(r["text"])
        docs[r["label"]] += 1
        for t in f:
            counts[r["label"]][t] += 1
            totals[r["label"]] += 1
            vocab.add(t)
    V = len(vocab)
    weights = {}
    for label in ("scam", "legit"):
        w = {}
        for t in vocab:
            w[t] = math.log((counts[label][t] + 1) / (totals[label] + V))
        weights[label] = w
    # keep only tokens with a meaningful gap, to keep model.json small
    gap = {}
    for t in vocab:
        gap[t] = weights["scam"][t] - weights["legit"][t]
    keep = sorted(gap, key=lambda t: -abs(gap[t]))[:900]
    model = {
        "prior": {k: math.log(docs[k] / sum(docs.values())) for k in docs},
        "weights": {k: {t: round(weights[k][t], 4) for t in keep} for k in ("scam", "legit")},
        "gap": {t: round(gap[t], 4) for t in keep},
        "trained_on": len(rows),
        "vocab_kept": len(keep),
        "note": "Trained on a synthetic corpus generated by scripts/train.py. Not trained on real messages.",
    }
    return model, weights, counts, totals, V


def predict(model, text):
    scores = dict(model["prior"])
    for t in featurize(text):
        for label in ("scam", "legit"):
            w = model["weights"][label].get(t)
            if w is not None:
                scores[label] += w
    m = max(scores.values())
    exp = {k: math.exp(v - m) for k, v in scores.items()}
    s = sum(exp.values())
    return {k: exp[k] / s for k in exp}


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rows = build()
    
    with open(os.path.join(here, "corpus.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    model, *_ = train(rows)

    # holdout check: retrain on 80 percent, score the rest
    random.shuffle(rows)
    cut = int(len(rows) * 0.8)
    m2, *_ = train(rows[:cut])
    tp = fp = tn = fn = 0
    for r in rows[cut:]:
        p = predict(m2, r["text"])["scam"]
        guess = "scam" if p >= 0.5 else "legit"
        if r["label"] == "scam" and guess == "scam":
            tp += 1
        elif r["label"] == "scam":
            fn += 1
        elif guess == "scam":
            fp += 1
        else:
            tn += 1
    acc = (tp + tn) / max(1, tp + tn + fp + fn)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    model["holdout"] = {"accuracy": round(acc, 3), "precision": round(prec, 3), "recall": round(rec, 3),
                        "n": tp + tn + fp + fn}
    with open(os.path.join(here, "model.json"), "w") as f:
        json.dump(model, f, indent=1)
    print("rows", len(rows), "kept tokens", model["vocab_kept"], "holdout", model["holdout"])


if __name__ == "__main__":
    main()
