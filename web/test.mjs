// Parity test: JS port vs Python CLI on the fixtures. Run: node test.mjs
import { readFileSync, readdirSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { lintAll } from "./lint.js";
const dir = new URL(".", import.meta.url).pathname; const pyCli = new URL("../approvals_lint.py", import.meta.url).pathname;
const norm = (f) => [f.id, f.sev, f.rule, f.msg.replace(/\s+/g, " "), f.basis].join(" | ");
let bad = 0;
for (const fx of ["examples/starter.yml", "examples/weak.yml", "examples/good.yml"]) {
  const text = readFileSync(dir + fx, "utf8");
  const js = lintAll([{ path: ".claude/approvals.yml", text }]).findings.map(norm).sort();
  let py;
  try { py = execFileSync("python3", [pyCli, dir + fx, "--format", "json"], { encoding: "utf8" }); }
  catch (e) { py = e.stdout; }
  const pyF = JSON.parse(py).map(norm).sort();
  const onlyJs = js.filter((x) => !pyF.includes(x)), onlyPy = pyF.filter((x) => !js.includes(x));
  console.log(`${fx}: js=${js.length} py=${pyF.length} ${onlyJs.length || onlyPy.length ? "DIFF" : "same"}`);
  onlyJs.forEach((x) => console.log("  JS only:", x.slice(0, 220)));
  onlyPy.forEach((x) => console.log("  PY only:", x.slice(0, 220)));
  bad += onlyJs.length + onlyPy.length;
}
// --- repo mode: Python --repo vs JS fullRepo on the abuse fixture
const walk = (d, rel = "") => readdirSync(d).flatMap((n) => {
  const full = d + "/" + n, r = rel ? rel + "/" + n : n;
  return statSync(full).isDirectory() ? walk(full, r) : [{ path: r, text: readFileSync(full, "utf8") }];
});
const repo = new URL("../abuse_repo", import.meta.url).pathname;
const files = walk(repo);
const normRepo = (f) => [f.id, f.sev, f.file.replace(repo + "/", ""), f.line, f.rule, f.msg.replace(/\s+/g, " "), f.basis].join(" | ");
const loose = /^(S001|S003|S004|D001) /;
const nz = (x) => (loose.test(x) ? x.split(" | ").slice(0, 3).join(" | ") : x);
const jsR = lintAll(files, { fullRepo: true }).findings.map(normRepo).map(nz).sort();
let pyR;
try { pyR = execFileSync("python3", [pyCli, "--repo", repo, "--format", "json"], { encoding: "utf8" }); } catch (e) { pyR = e.stdout; }
const pyRF = JSON.parse(pyR).map(normRepo).map(nz).sort();
const oj = jsR.filter((x) => !pyRF.includes(x)), op = pyRF.filter((x) => !jsR.includes(x));
console.log(`abuse_repo (--repo / fullRepo): js=${jsR.length} py=${pyRF.length} ${oj.length || op.length ? "DIFF" : "same"}`);
oj.forEach((x) => console.log("  JS only:", x.slice(0, 260)));
op.forEach((x) => console.log("  PY only:", x.slice(0, 260)));
bad += oj.length + op.length;
process.exit(bad ? 1 : 0);
