import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { lintAll } from "./lint.js";
const norm = (f) => ["S001","S004","S003"].includes(f.id) ? [f.id, f.sev].join(" | ") : [f.id, f.sev, f.rule, f.msg.replace(/['"\s]/g, ""), f.basis].join(" | ");
const py = new URL("../approvals_lint.py", import.meta.url).pathname;
let diffs = 0;
for (const f of readdirSync("edge").sort()) {
  const p = new URL("./edge/" + f, import.meta.url).pathname;
  const text = readFileSync(p, "utf8");
  const js = lintAll([{ path: ".claude/approvals.yml", text }]).findings.map(norm).sort();
  let out; try { out = execFileSync("python3", [py, p, "--format", "json"], { encoding: "utf8" }); } catch (e) { out = e.stdout; }
  const pyF = JSON.parse(out).map(norm).sort();
  const a = js.filter((x) => !pyF.includes(x)), b = pyF.filter((x) => !js.includes(x));
  console.log(`${f.padEnd(12)} js=${js.length} py=${pyF.length} ${a.length || b.length ? "DIFF" : "same"}`);
  a.forEach((x) => console.log("   JS only:", x.slice(0, 200)));
  b.forEach((x) => console.log("   PY only:", x.slice(0, 200)));
  diffs += a.length + b.length;
}
process.exit(diffs ? 1 : 0);
