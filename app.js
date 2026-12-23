import { score, tactics, linkFindings, verdict, NEXT_STEPS } from "./engine.js";

const SAMPLES = [
  {
    name: "Bank KYC",
    text: "Dear customer, your SBI account will be suspended within 24 hours. Verify your KYC at http://sbi-secure-login.info/otp or your balance of Rs 1,20,000 will be frozen. Do not share this with anyone.",
  },
  {
    name: "Job offer",
    text: "Congratulations! Your resume has been shortlisted for a work from home role at Rs 45,000 per month. Pay the security deposit of Rs 2,499 to refund.desk@ybl immediately to receive your offer letter. Message me on WhatsApp +91 98XXXX1234.",
  },
  {
    name: "Boss asks for a transfer",
    text: "Hi, this is Rahul from the finance team. I am in a meeting and cannot talk. Please send the Rs 25,000 vendor payment to the new account details below and keep this between us until the audit is done.",
  },
  {
    name: "Real OTP",
    text: "Your HDFC Bank OTP is 448192. It is valid for 10 minutes. Never share this code with anyone, including our staff.",
  },
  {
    name: "Real invoice",
    text: "Hi Meera, the vendor invoice of Rs 25,000 is attached. Finance will process it in the next payment run. Let me know if you need anything else before Friday.",
  },
];

const $ = (s) => document.querySelector(s);
let MODEL = null;

function esc(s) {
  return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function render(text) {
  const el = $("#result");
  if (!text.trim()) {
    el.innerHTML = '<p class="empty">Nothing analysed yet.</p>';
    return;
  }
  const scored = score(MODEL, text);
  const p = scored.p;
  const contributions = scored.contributions.filter((c) => /^[a-z0-9]+( [a-z0-9]+)?$/.test(c.token)).slice(0, 10);
  const v = verdict(p);
  const tacs = tactics(text);
  const links = linkFindings(text);
  const pct = Math.round(p * 100);

  const tacticHtml = tacs.length
    ? tacs
        .map(
          (t) => `<li><strong>${esc(t.label)}</strong> <q>${esc(t.hits[0])}</q>${
            t.hits.length > 1 ? ` <span class="why">(+${t.hits.length - 1} more)</span>` : ""
          }<div class="why">${esc(t.why)}</div></li>`
        )
        .join("")
    : '<li class="why">No known tactic matched by name. That does not make it safe.</li>';

  const linkHtml = links.length
    ? `<h3>Links</h3><ul class="links">${links
        .map(
          (l) =>
            `<li><code>${esc(l.host || l.url)}</code>${
              l.flags.length ? " - " + esc(l.flags.join(", ")) : " - no obvious problem with the domain"
            }</li>`
        )
        .join("")}</ul>`
    : "";

  const tokenHtml = contributions.length
    ? `<h3>Words that moved the score</h3><div class="tokens">${contributions
        .map((c) => `<span class="tok ${c.gap > 0 ? "up" : "down"}">${esc(c.token)} ${c.gap > 0 ? "+" : ""}${c.gap}</span>`)
        .join("")}</div>`
    : "";

  el.innerHTML = `
    <div class="verdict"><span class="pill ${v.tone}">${v.label}</span><span class="score">scam score ${pct} / 100</span></div>
    <div class="bar"><i style="width:${pct}%"></i></div>
    <h3>What gave it away</h3>
    <ul>${tacticHtml}</ul>
    ${linkHtml}
    ${tokenHtml}
    <h3>What to do</h3>
    <ul>${NEXT_STEPS[v.key].map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
  `;
}

async function boot() {
  const model = await fetch("./model.json").then((r) => r.json());
  MODEL = model;
  const s = $("#samples");
  SAMPLES.forEach((sm) => {
    const b = document.createElement("button");
    b.className = "ghost";
    b.textContent = sm.name;
    b.onclick = () => {
      $("#msg").value = sm.text;
      render(sm.text);
    };
    s.appendChild(b);
  });
  $("#go").onclick = () => render($("#msg").value);
  $("#clear").onclick = () => {
    $("#msg").value = "";
    render("");
  };
  let t = null;
  $("#msg").addEventListener("input", (e) => {
    clearTimeout(t);
    const val = e.target.value;
    t = setTimeout(() => render(val), 350);
  });
  const h = model.holdout || {};
  $("#modelcard").innerHTML = `The score comes from a small Naive Bayes classifier trained here on ${model.trained_on} synthetic messages, kept as ${model.vocab_kept} token weights. Held-out accuracy on that synthetic set: ${Math.round((h.accuracy || 0) * 100)}% (${h.n} messages). Those messages are generated from templates, so that number is flattering: real messages are messier, and this is a reading aid, not a verdict. Nothing you paste leaves the browser. <a href="https://github.com/Misterram143s/second-look">Source</a>`;
  render("");
}

boot();
