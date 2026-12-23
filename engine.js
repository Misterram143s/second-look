// Second Look - scoring and tactic detection. Runs in the browser, no server.
// The model is a multinomial Naive Bayes over token features, trained by
// scripts/train.py on a synthetic corpus and exported to model.json.

const TOKEN_RE = /[a-z0-9@._/-]+/g;

export function featurize(text) {
  const toks = (text.toLowerCase().match(TOKEN_RE) || []);
  const feats = toks.slice();
  for (let i = 0; i < toks.length - 1; i++) feats.push("bi:" + toks[i] + "_" + toks[i + 1]);
  if (/https?:\/\//i.test(text)) feats.push("has_url");
  if (/\+?\d[\d\s-]{7,}/.test(text)) feats.push("has_phone");
  if (/(rs\.?|inr|\$|usdt|eth)\s?[\d,]+/i.test(text)) feats.push("has_amount");
  const upper = (text.match(/[A-Z]/g) || []).length;
  if (upper > Math.max(12, text.length * 0.25)) feats.push("shouty");
  if ((text.match(/!/g) || []).length >= 2) feats.push("exclaim");
  return feats;
}

export function score(model, text) {
  const scores = { scam: model.prior.scam, legit: model.prior.legit };
  const feats = featurize(text);
  const seen = new Set();
  const contributions = [];
  for (const f of feats) {
    const ws = model.weights.scam[f];
    const wl = model.weights.legit[f];
    if (ws === undefined || wl === undefined) continue;
    scores.scam += ws;
    scores.legit += wl;
    if (!seen.has(f)) {
      seen.add(f);
      contributions.push({ token: f.replace(/^bi:/, "").replace("_", " "), gap: +(ws - wl).toFixed(2) });
    }
  }
  const m = Math.max(scores.scam, scores.legit);
  const es = Math.exp(scores.scam - m);
  const el = Math.exp(scores.legit - m);
  const p = es / (es + el);
  contributions.sort((a, b) => Math.abs(b.gap) - Math.abs(a.gap));
  return { p, contributions: contributions.slice(0, 12), features: feats.length };
}

const TACTICS = [
  {
    id: "urgency",
    label: "Pressure to act now",
    why: "Real organisations give you time and a channel you can verify. A deadline measured in minutes is a lever, not a fact.",
    re: /\b(within \d+\s*(hours?|minutes?)|in the next \d+\s*(hours?|minutes?)|before midnight|immediately|last warning|final notice|expires? (today|tonight)|urgent)\b/gi,
  },
  {
    id: "credential",
    label: "Asks for a password, OTP or PIN",
    why: "No bank, employer or platform will ask you to read out a one-time code. The code is the last lock on the door.",
    re: /\b(otp|one[- ]time (code|password)|password|pin\b|cvv|share the code|read me the|9 digit code|confirm your (password|identity)|kyc)\b/gi,
  },
  {
    id: "payment_rail",
    label: "Pushes an unusual payment route",
    why: "Gift cards, crypto, UPI handles and 'new account details' are chosen because they are hard to reverse and hard to trace.",
    re: /\b(gift card|itunes card|steam card|bitcoin|usdt|crypto|upi|@(okhdfcbank|ybl|paytm|oksbi)|western union|new account details|processing fee|clearance charge|security deposit|registration fee|gst)\b/gi,
  },
  {
    id: "impersonation",
    label: "Claims to be an authority",
    why: "A claim of authority is not proof of it. Verify through the number or app you already use, never the one in the message.",
    re: /\b(security team|fraud team|customer care|customs|income tax|police|the bank|hr department|recruitment team|account manager|support team|lottery desk)\b/gi,
  },
  {
    id: "secrecy",
    label: "Asks you to keep it quiet",
    why: "Secrecy protects the sender, not you. Legitimate requests survive a second pair of eyes.",
    re: /\b(do not (tell|discuss|call)|don'?t tell|keep (this|it) (between us|quiet|confidential)|confidential|restricted message|do not share)\b/gi,
  },
  {
    id: "channel_switch",
    label: "Moves you to another channel",
    why: "Switching to WhatsApp, Telegram or a personal number escapes the record and the protections of the original platform.",
    re: /\b(whatsapp me|message me on|telegram|dm me|call this number|new number|install anydesk|teamviewer|screen shar\w+)\b/gi,
  },
  {
    id: "bait",
    label: "A prize, refund or job that arrives unasked",
    why: "Money you did not apply for is bait. The cost always appears later, as a fee, a deposit or a code.",
    re: /\b(you (have )?(won|are the lucky winner)|congratulations|lucky winner|prize|reward|double your|refund of|shortlisted|earn (rs|\$)?\s?[\d,]+ per (week|month)|work from home)\b/gi,
  },
  {
    id: "link",
    label: "A link that is not what it looks like",
    why: "Look at the domain immediately before the first slash. A brand name anywhere else in the URL proves nothing.",
    re: /https?:\/\/[^\s]+/gi,
  },
];

export function tactics(text) {
  const out = [];
  for (const t of TACTICS) {
    const hits = [];
    let m;
    const re = new RegExp(t.re.source, t.re.flags);
    while ((m = re.exec(text)) !== null && hits.length < 4) {
      hits.push(m[0]);
      if (m.index === re.lastIndex) re.lastIndex++;
    }
    if (hits.length) out.push({ id: t.id, label: t.label, why: t.why, hits });
  }
  return out;
}

const SUSPICIOUS_TLDS = [".top", ".click", ".info", ".site", ".xyz", ".live", ".shop", ".link", ".buzz"];

export function linkFindings(text) {
  const urls = text.match(/https?:\/\/[^\s]+/g) || [];
  return urls.map((u) => {
    let host = "";
    try { host = new URL(u).hostname.toLowerCase(); } catch (e) { host = ""; }
    const flags = [];
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) flags.push("a bare IP address instead of a domain");
    if (SUSPICIOUS_TLDS.some((t) => host.endsWith(t))) flags.push("a cheap domain ending (" + host.split(".").pop() + ")");
    if (/[0-9]/.test(host.replace(/\./g, "")) && /(amaz|paypa|sbi|hdfc|netflix|google|micro)/.test(host)) flags.push("a brand name spelled with digits");
    if ((host.match(/-/g) || []).length >= 2) flags.push("several hyphens in the domain");
    return { url: u, host, flags };
  });
}

export function verdict(p) {
  if (p >= 0.75) return { key: "high", label: "Looks like a scam", tone: "bad" };
  if (p >= 0.45) return { key: "medium", label: "Suspicious", tone: "warn" };
  return { key: "low", label: "Nothing obvious", tone: "ok" };
}

export const NEXT_STEPS = {
  high: [
    "Do not reply, and do not use any link, number or account in the message.",
    "Reach the organisation through the app or number you already use, and ask them directly.",
    "If you already sent money, call your bank now. Reversals get harder by the hour.",
    "Report it: cybercrime.gov.in in India, or the platform's own report button.",
  ],
  medium: [
    "Treat every link and number in the message as unverified.",
    "Confirm the request through a second channel you chose yourself.",
    "Check the domain immediately before the first slash in any link.",
  ],
  low: [
    "Nothing here matches a common scam pattern, but a clean score is not a guarantee.",
    "If money or credentials are involved, still confirm through a channel you chose.",
  ],
};
