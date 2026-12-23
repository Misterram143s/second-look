// Score the hand-written held-out messages with the shipped model.
import fs from "node:fs";
import { score, verdict } from "./engine.js";

const model = JSON.parse(fs.readFileSync(new URL("./model.json", import.meta.url)));
const rows = fs.readFileSync(new URL("./heldout.jsonl", import.meta.url), "utf8").trim().split("\n").map(JSON.parse);
let right = 0;
for (const r of rows) {
  const { p } = score(model, r.text);
  const guess = p >= 0.5 ? "scam" : "legit";
  const ok = guess === r.label;
  if (ok) right++;
  console.log((ok ? "ok  " : "MISS") + "  p=" + p.toFixed(2) + "  want=" + r.label + "  " + r.text.slice(0, 60));
}
console.log("\n" + right + "/" + rows.length + " on hand-written messages");
