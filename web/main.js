// main.js - DOM glue. Everything user-supplied is rendered with textContent only (never innerHTML).
import { lintAll } from "./lint.js";

const EX = __EXAMPLES__; // injected at build time
const $ = (id) => document.getElementById(id);
const panesEl = $("panes"), outEl = $("out");
const DEFAULT_PATH = ".claude/approvals.yml";

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else e.setAttribute(k, v);
  }
  for (const k of kids) e.append(k);
  return e;
}

let paneSeq = 0;
function addPane(path, text, removable) {
  const n = ++paneSeq;
  const pathIn = el("input", { type: "text", id: `p${n}`, spellcheck: "false", autocomplete: "off", value: path });
  const ta = el("textarea", { "aria-label": `File ${n} contents`, spellcheck: "false", placeholder: "version: 1\nrules:\n  - purpose: \"...\"" });
  ta.value = text;
  const row = el("div", { class: "row" }, el("label", { for: `p${n}` }, "Path in repo"), pathIn);
  const pane = el("div", { class: "pane" }, row, ta);
  if (removable) {
    const rm = el("button", { type: "button" }, "Remove");
    rm.addEventListener("click", () => { pane.remove(); run(); });
    row.append(rm);
  }
  panesEl.append(pane);
  let t; const later = () => { clearTimeout(t); t = setTimeout(run, 250); };
  ta.addEventListener("input", later); pathIn.addEventListener("input", later);
  return { pathIn, ta };
}

function gather() {
  return [...panesEl.querySelectorAll(".pane")].map((p) => ({
    path: (p.querySelector("input").value.trim() || DEFAULT_PATH),
    text: p.querySelector("textarea").value,
  })).filter((f) => f.text.trim());
}

let lastReport = "";
function run() {
  outEl.replaceChildren();
  lastReport = "";
  const files = gather();
  if (!files.length) { outEl.append(el("div", { class: "empty" }, "Paste a policy file or classifier definition above to lint it.")); return; }
  let res;
  try {
    res = lintAll(files, { extraSensitive: $("extra").value.split("\n"), fullRepo: $("fullrepo").checked });
  } catch (e) {
    // Fail loud: a crash must never look like a clean run.
    outEl.append(el("div", { class: "crash", role: "alert" }, `Linter crashed: ${e && e.message ? e.message : e}. This is NOT a clean result.`));
    return;
  }
  const min = Number($("minsev").value);
  const RANK = { ERROR: 3, HIGH: 2, WARN: 1, INFO: 0 };
  const all = res.findings, shown = all.filter((f) => RANK[f.sev] >= min);
  const counts = { ERROR: 0, HIGH: 0, WARN: 0, INFO: 0 };
  all.forEach((f) => counts[f.sev]++);
  const sum = el("div", { class: "summary" });
  sum.append(el("span", {}, `${res.policies} polic${res.policies === 1 ? "y" : "ies"}, ${res.defs} classifier definition${res.defs === 1 ? "" : "s"}, ${all.length} finding${all.length === 1 ? "" : "s"}:`));
  for (const s of ["ERROR", "HIGH", "WARN", "INFO"]) sum.append(el("span", { class: "count" }, `${counts[s]} ${s}`));
  outEl.append(sum);

  const lines = [`approvals_lint: ${res.policies} policy file(s), ${res.defs} classifier definition(s), ${all.length} finding(s): ` + ["ERROR", "HIGH", "WARN", "INFO"].map((s) => `${counts[s]} ${s}`).join(", ")];
  if (!all.length) outEl.append(el("div", { class: "empty" }, "No known patterns found. That is not a guarantee: see the note below."));
  let cur = null;
  for (const f of shown) {
    if (f.file !== cur) { cur = f.file; outEl.append(el("div", { class: "file" }, cur)); lines.push("", cur); }
    const where = f.line ? `line ${f.line}` : "file";
    const head = el("div", { class: "head" },
      el("span", { class: `badge ${f.sev}` }, f.sev),
      el("span", { class: "code" }, `${f.id} · ${where}`),
      f.rule ? el("span", { class: "rule" }, f.rule) : "");
    outEl.append(el("div", { class: `f ${f.sev}` }, head, el("p", { class: "msg" }, f.msg), el("span", { class: "basis" }, f.basis)));
    lines.push(`  ${f.sev.padEnd(5)} ${f.id}  ${where}${f.rule ? "  " + f.rule : ""}`, `        ${f.msg}  [${f.basis}]`);
  }
  if (shown.length < all.length) outEl.append(el("p", { class: "basis" }, `${all.length - shown.length} lower-severity finding(s) hidden by the filter.`));
  lines.push("", "static checks only: a clean run is 'none of the known patterns', not 'safe'.");
  lastReport = lines.join("\n");
}

$("run").addEventListener("click", run);
$("minsev").addEventListener("change", run);
$("fullrepo").addEventListener("change", run);
$("add-def").addEventListener("click", () => { const p = addPane(".claude/classifiers/example/def.yml", "", true); p.ta.focus(); });
$("extra").addEventListener("input", () => { clearTimeout(run.t); run.t = setTimeout(run, 250); });
$("add").addEventListener("click", () => { const p = addPane("services/example/.claude/approvals.yml", "", true); p.ta.focus(); });
function loadExample(text) {
  while (panesEl.children.length > 1) panesEl.lastChild.remove();
  const first = panesEl.firstElementChild;
  first.querySelector("input").value = DEFAULT_PATH;
  first.querySelector("textarea").value = text;
  run();
}
$("ex-starter").addEventListener("click", () => loadExample(EX.starter));
$("ex-weak").addEventListener("click", () => loadExample(EX.weak));
$("copy").addEventListener("click", async () => {
  const st = $("copystate");
  try { await navigator.clipboard.writeText(lastReport || ""); st.textContent = lastReport ? "Copied." : "Nothing to copy."; }
  catch { st.textContent = "Copy blocked by the browser; select the findings and copy manually."; }
  setTimeout(() => { st.textContent = ""; }, 3000);
});

addPane(DEFAULT_PATH, "", false);
run();
