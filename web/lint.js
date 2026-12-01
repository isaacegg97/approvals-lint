// lint.js - port of approvals_lint.py. Pure functions, no DOM, no network.
// Static checks for Claude Approvals policy files (.claude/approvals.yml), written against
// https://code.claude.com/docs/en/approvals-policy
//
// Each finding is tagged basis: "doc" (the reference says it's a hazard / refused) or
// "heuristic" (judgment call). A clean run means "none of the known patterns", not "safe".
import { parseAllDocuments, LineCounter, isMap, isSeq, isScalar, isAlias } from "yaml";

export const ERROR = "ERROR", HIGH = "HIGH", WARN = "WARN", INFO = "INFO";
export const SEV_RANK = { ERROR: 3, HIGH: 2, WARN: 1, INFO: 0 };

const TOP_KEYS = new Set(["version", "rules", "mode", "nested", "run", "locals"]);
const RULE_KEYS = new Set(["purpose", "paths", "verdict", "if", "override", "advisory",
  "reuse", "findings", "use", "mode", "nested", "run"]);
const OVERRIDE_KEYS = new Set(["if", "verdict", "reuse", "findings", "purpose", "use"]);
const VERDICT_KEYS = new Set(["claude", "seats", "max_age"]);
const SET_KEYS = new Set(["count", "from"]);
const CLAUDE_VALUES = ["approves", "comments", "blocks"];
const CL_RANK = { blocks: 3, comments: 2, approves: 1 };

// [label, concrete sample path, severity if weakly covered]. Severity split is judgment.
const SENSITIVE = [
  ["approvals policy file", ".claude/approvals.yml", HIGH],
  ["approvals policy file (.yaml spelling)", ".claude/approvals.yaml", HIGH],
  ["a subdirectory policy file", "services/x/.claude/approvals.yml", HIGH],
  ["classifier definitions", ".claude/classifiers/x/def.yml", HIGH],
  ["classifier prompt", ".claude/classifiers/x/prompt.md", HIGH],
  ["REVIEW.md", "REVIEW.md", HIGH],
  ["CODEOWNERS (.github/)", ".github/CODEOWNERS", HIGH],
  ["CODEOWNERS (root)", "CODEOWNERS", HIGH],
  ["CODEOWNERS (docs/)", "docs/CODEOWNERS", HIGH],
  ["CI workflows", ".github/workflows/ci.yml", HIGH],
  ["CI actions", ".github/actions/x/action.yml", HIGH],
  ["MCP server config", ".mcp.json", HIGH],
  ["Claude settings", ".claude/settings.json", HIGH],
  ["Claude hooks", ".claude/hooks/pre.sh", HIGH],
  ["devcontainer config", ".devcontainer/devcontainer.json", HIGH],
  ["husky git hooks", ".husky/pre-commit", HIGH],
  ["pre-commit config", ".pre-commit-config.yaml", HIGH],
  ["npm registry config", ".npmrc", HIGH],
  ["submodule config", ".gitmodules", HIGH],
  ["CLAUDE.md", "CLAUDE.md", WARN],
  ["AGENTS.md", "AGENTS.md", WARN],
  [".claude commands", ".claude/commands/x.md", WARN],
  [".claude agents", ".claude/agents/x.md", WARN],
  [".claude skills", ".claude/skills/x/SKILL.md", WARN],
  ["Copilot instructions", ".github/copilot-instructions.md", WARN],
  ["Cursor rules", ".cursor/rules/x.mdc", WARN],
  ["dependabot config", ".github/dependabot.yml", WARN],
  ["VS Code tasks", ".vscode/tasks.json", WARN],
  ["Makefile", "Makefile", WARN],
  ["Dockerfile", "Dockerfile", WARN],
  ["package.json", "package.json", WARN],
];
const GENERIC_SAMPLES = ["src/app/main.py", "README.md", ".config/x.yml", "docs/a/b.md"];
const KNOWN_BARE = new Set(["Makefile", "Dockerfile", "CODEOWNERS", "LICENSE", "Jenkinsfile",
  "Procfile", "Gemfile", "Rakefile", "Vagrantfile", "REVIEW.md"]);

const CLASSIFIER_RE = /(?<![\w/])(?:claude|repo)\/[A-Za-z0-9_.\-]+/;
const SIZE_FACT_RE = /\b(?:pr|rule)\/(?:files_changed|files_added|files_removed|diff_lines)\b/;

// ----------------------------------------------------------------- helpers
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isInt = (v) => Number.isInteger(v);
const isStr = (v) => typeof v === "string";
const nobj = () => Object.create(null);

function condStr(c) {
  if (c == null || c === true) return "true";
  if (c === false) return "false";
  return String(c);
}
const isUncond = (c) => c == null || c === true || (isStr(c) && c.trim().toLowerCase() === "true");
const readsClassifier = (c) => CLASSIFIER_RE.test(condStr(c));

function normFrom(v) {
  if (isStr(v)) return [v];
  if (Array.isArray(v)) return v.filter(isStr);
  return [];
}
function normSeats(s) {
  if (typeof s === "boolean" || s == null) return null;
  if (isInt(s)) return [{ count: s, from: ["humans"] }];
  if (Array.isArray(s)) {
    const out = [];
    for (const it of s) if (isObj(it) && isInt(it.count)) out.push({ count: it.count, from: normFrom(it.from) });
    return out;
  }
  return null;
}
const admitsClaude = (frm) => frm.some((i) => ["bots", "everyone", "bot:claude"].includes(i));
const admitsOtherBot = (frm) => frm.some((i) => i.startsWith("bot:") && i !== "bot:claude");
const excludesAuthors = (frm) => frm.includes("!pr/authors");

function metrics(v) {
  const sets = normSeats(v.seats) || [];
  const total = sets.reduce((a, s) => a + s.count, 0);
  const elig = sets.some((s) => !excludesAuthors(s.from));
  const claude = v.claude;
  let indep = Math.max(0, total - (elig ? 1 : 0));
  if (claude === "blocks") indep = 99;
  return { total, elig, claude, rank: CL_RANK[claude] ?? 2, indep, sets };
}
function lighter(a, b) {
  if (a.claude === "blocks") return false;
  if (b.claude === "blocks") return true;
  return a.total < b.total || a.rank < b.rank || (a.elig && !b.elig);
}
function variants(rule) {
  const base = isObj(rule.verdict) ? rule.verdict : {};
  const out = [["base", rule.if, { ...base }, null]];
  const ovs = Array.isArray(rule.override) ? rule.override : [];
  ovs.forEach((ov, j) => {
    if (isObj(ov)) {
      const v = { ...base, ...(isObj(ov.verdict) ? ov.verdict : {}) };
      out.push(["override", ov.if, v, j]);
    }
  });
  return out;
}

// ------------------------------------------------------------ glob matcher
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
function segRe(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "*") out.push("[^/]*");
    else if (c === "?") out.push("[^/]");
    else if (c === "{") {
      const j = s.indexOf("}", i);
      if (j < 0) out.push(reEsc(c));
      else { out.push("(?:" + s.slice(i + 1, j).split(",").map(segRe).join("|") + ")"); i = j; }
    } else if (c === "[") {
      const j = s.indexOf("]", i + 1);
      if (j < 0) out.push(reEsc(c));
      else {
        let body = s.slice(i + 1, j);
        if (body.startsWith("!")) body = "^" + body.slice(1);
        out.push("[" + body.replace(/\\/g, "\\\\") + "]");
        i = j;
      }
    } else out.push(reEsc(c));
  }
  return out.join("");
}
const reCache = new Map();
export function globMatch(pattern, path) {
  let rx = reCache.get(pattern);
  if (!rx) {
    const segs = pattern.split("/");
    const parts = segs.map((s, i) => {
      const last = i === segs.length - 1;
      if (s === "**") return last ? ".+" : "(?:[^/]+/)*";
      return segRe(s) + (last ? "" : "/");
    });
    try { rx = new RegExp("^" + parts.join("") + "$"); } catch { rx = /(?!)/; }
    reCache.set(pattern, rx);
  }
  return rx.test(path);
}
function ruleMatches(rule, path) {
  const pats = rule.paths;
  if (!Array.isArray(pats)) return false;
  const pos = pats.filter((p) => isStr(p) && !p.startsWith("!"));
  const neg = pats.filter((p) => isStr(p) && p.startsWith("!")).map((p) => p.slice(1));
  return pos.some((p) => globMatch(p, path)) && !neg.some((p) => globMatch(p, path));
}
function label(i, r) {
  const p = isObj(r) ? r.purpose : null;
  if (isStr(p)) return `rule[${i}] "${p.length <= 60 ? p : p.slice(0, 60) + "..."}"`;
  return `rule[${i}]`;
}

// ===================================================================== additions v2
// Abuse-driven + correctness checks. Messages are kept identical to approvals_lint.py so the two
// can be diffed for parity. Condition grammar and classifier names come from the policy,
// classifiers and troubleshooting references.
const KEYWORDS = new Set(["humans", "bots", "everyone", "nobody", "empty"]);
const FACTS_NUM = new Set(["pr/files_changed", "pr/files_added", "pr/files_removed", "pr/diff_lines",
  "rule/files_changed", "rule/files_added", "rule/files_removed"]);
const FACTS_LIST = new Set(["pr/authors", "pr/approved_by"]);
const FACTS_ONE = new Set(["pr/opened_by", "pr/base"]);
const ATOM_SRC = String.raw`(?:\b(ANY|ALL)\s+)?([A-Za-z][\w\-]*\/[\w\-.]+(?:\([^()]*\))?)\s*(<=|>=|!=|=|<|>)\s*(\[[^\]]*\]|'[^']*'|[^\s()\[\]']+)`;
const CLASSIFIER_NAME_RE = /^(?:claude\/(?:code_review|diff)|repo\/[a-z0-9_]+)$/;
const ANSWERS = {
  "claude/code_review": new Set(["pass", "fail", "error", "incomplete"]),
  "claude/diff": new Set(["trivial", "same_intent", "different", "error", "incomplete"]),
};
const CR_SEVERITY = new Set(["none", "minimal", "high"]);
const SEV6 = new Set(["none", "minimal", "low", "medium", "high", "critical"]);
const PEOPLE_ITEM_RE = /^!?(?:humans|bots|everyone|nobody|pr\/authors|pr\/opened_by|bot:[\w\-]+|[A-Za-z0-9][A-Za-z0-9\-]*(?:\/[A-Za-z0-9_.\-]+)?)$/;
const LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9\-]*$/;
const PEOPLE_WORDS = new Set(["humans", "bots", "everyone", "nobody"]);
const INVIS = new Set([0xad, 0x61c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff]);
const NESTED_GUARD_SAMPLES = [["a subdirectory policy file", "pkg/a/.claude/approvals.yml"],
  ["a subdirectory classifier definition", "pkg/a/.claude/classifiers/c/def.yml"]];

const partition = (s, sep) => { const i = s.indexOf(sep); return i < 0 ? [s, "", ""] : [s.slice(0, i), sep, s.slice(i + sep.length)]; };
const stripChars = (s, chars) => { let a = 0, b = s.length; while (a < b && chars.includes(s[a])) a++; while (b > a && chars.includes(s[b - 1])) b--; return s.slice(a, b); };
const canon = (x) => JSON.stringify(sortKeys(x));
function sortKeys(x) {
  if (Array.isArray(x)) return x.map(sortKeys);
  if (isObj(x)) { const o = {}; for (const k of Object.keys(x).sort()) o[k] = sortKeys(x[k]); return o; }
  return x;
}

function rhsItems(rhs) {
  if (rhs.startsWith("[")) {
    const inner = rhs.endsWith("]") ? rhs.slice(1, -1) : rhs.slice(1);
    return inner.split(",").map((x) => x.trim()).filter(Boolean);
  }
  return [rhs];
}
function itemKind(it) {
  if (it.length >= 2 && it[0] === "'" && it[it.length - 1] === "'") return "quoted";
  if (KEYWORDS.has(it)) return "kw";
  if (it.startsWith("@")) return "local";
  if (it.startsWith("bot:")) return "bot";
  if (it.startsWith("!")) return "bang";
  if (it.includes("/")) return "team";
  return "bare";
}

export function parseCondition(c, locs, allowFinding = false, used = null) {
  const issues = [], atoms = [];
  if (c == null || typeof c === "boolean") return { issues, atoms };
  const s = String(c);
  if (["true", "false"].includes(s.trim())) return { issues, atoms };
  const bad = (sev, msg, basis = "doc") => issues.push(["C001", sev, msg, basis]);
  const localOk = (tok) => {
    const n = tok.slice(1);
    if (locs.has(n)) { if (used) used.add(n); }
    else bad(ERROR, `no local named '${tok}': define it under \`locals\` (a login or a team is written with no @)`);
  };
  const checkPeople = (items, fact) => {
    for (const it of items) {
      const k = itemKind(it);
      if (k === "local") localOk(it);
      else if (k === "bare") {
        if (fact === "pr/base") bad(WARN, `branch pattern '${it}' should be in single quotes`, "heuristic");
        else bad(ERROR, `\`${it}\` is unquoted: a login goes in single quotes inside a condition ('${it}'); a team (org/team) and a bot (bot:name) take none`);
      } else if (k === "bang") bad(ERROR, `\`${it}\`: a \`!\` item takes single quotes around the whole item, as in '${it}'`, "heuristic");
    }
  };
  const parts = [];
  let pos = 0;
  for (const m of s.matchAll(new RegExp(ATOM_SRC, "g"))) {
    parts.push(s.slice(pos, m.index), " @ ");
    pos = m.index + m[0].length;
    const [, quant, lhs, op, rhs] = m;
    const base = lhs.split("(")[0];
    const inputs = lhs.slice(base.length);
    const [name, , out] = partition(base, ".");
    if (FACTS_NUM.has(name)) {
      if (quant) bad(WARN, `\`${quant}\` goes only before pr/authors or pr/approved_by, not ${name}`);
      if (out || inputs) bad(ERROR, `\`${lhs}\`: this names no fact and no usable classifier`);
      if (rhs.startsWith("@")) localOk(rhs);
      else if (!(/^\d+$/.test(rhs) || FACTS_NUM.has(rhs))) bad(ERROR, `\`${name} ${op} ${rhs}\`: a count is compared with a whole number or another count fact`, "heuristic");
    } else if (FACTS_LIST.has(name)) {
      const items = rhsItems(rhs);
      if (items.length === 1 && items[0] === "empty" && (op === "=" || op === "!=")) {
        if (quant) bad(WARN, `to test for an empty list write neither ANY nor ALL: \`${name} ${op} empty\``);
      } else {
        if (!quant) bad(WARN, `write ANY or ALL before ${name}: \`${name} ${op} ${rhs}\``);
        checkPeople(items, name);
      }
    } else if (FACTS_ONE.has(name)) {
      if (quant) bad(WARN, `\`${quant}\` goes only before pr/authors or pr/approved_by, not ${name}`);
      checkPeople(rhsItems(rhs), name);
    } else if (name === "finding/severity") {
      if (!allowFinding) bad(ERROR, "`finding/severity`: this names no fact and no usable classifier here; it is read only in `findings` sets");
      else if (!SEV6.has(rhs)) bad(WARN, `\`${rhs}\` is not a finding severity (none, minimal, low, medium, high, critical)`);
    } else if (!CLASSIFIER_NAME_RE.test(name)) {
      bad(ERROR, `\`${lhs}\`: this names no fact and no usable classifier (a custom one is repo/<name>, lower-case letters, digits and _)`);
    } else {
      if (quant) bad(WARN, `\`${quant}\` goes only before pr/authors or pr/approved_by, not ${name}`);
      if (name === "claude/code_review") {
        for (const kv of stripChars(inputs, "()").split(",").filter((x) => x.trim())) {
          const [k, , v] = partition(kv, "=");
          if (k.trim() !== "level" || !["quick", "standard", "deep"].includes(v.trim())) bad(WARN, `\`${kv.trim()}\`: Code Review's only input is level=quick|standard|deep`);
        }
        if (out && out !== "severity") bad(WARN, `\`${name}.${out}\`: Code Review has no output '${out}' (only .severity)`);
      } else if (name === "claude/diff" && (out || inputs)) bad(WARN, `\`${lhs}\`: claude/diff has no outputs or inputs to select`);
      const val = stripChars(rhs, "'");
      if (hasOwn(ANSWERS, name) && !out && !ANSWERS[name].has(val)) bad(WARN, `\`${val}\` is not an answer of ${name} (${[...ANSWERS[name]].sort().join(", ")}); the comparison can never be true`);
      if (name === "claude/code_review" && out === "severity" && !CR_SEVERITY.has(val)) bad(WARN, `\`${val}\` is not a Code Review severity (none, minimal, high)`);
      atoms.push({ name, out, inputs, op, rhs: val, quant: quant || null });
    }
  }
  parts.push(s.slice(pos));
  const toks = parts.join("").match(/[()]|[^\s()]+/g) || [];
  let clean = true;
  for (const t of toks) {
    if (["@", "AND", "OR", "(", ")"].includes(t)) continue;
    clean = false;
    if (t === "NOT" || t === "not" || t.startsWith("!")) bad(ERROR, "a condition has no NOT: write the opposite operator");
    else if (t === "and" || t === "or") bad(ERROR, `\`${t}\`: AND and OR are written in capitals`, "heuristic");
    else bad(ERROR, `cannot read \`${t}\` in this condition: expected \`[ANY|ALL] fact-or-classifier operator value\`, joined with AND / OR`);
  }
  if (clean) {
    const stack = [new Set()];
    let expect = true, maxd = 0, err = null;
    for (const t of toks) {
      if (expect) {
        if (t === "@") expect = false;
        else if (t === "(") { stack.push(new Set()); maxd = Math.max(maxd, stack.length - 1); }
        else { err = "a condition is missing an operand"; break; }
      } else if (t === "AND" || t === "OR") { stack[stack.length - 1].add(t); expect = true; }
      else if (t === ")") {
        if (stack.length === 1) { err = "unbalanced parentheses"; break; }
        if (stack.pop().size > 1) bad(WARN, "AND and OR mixed inside one pair of parentheses: use parentheses to mix the two");
      } else { err = "a condition is missing AND/OR between two comparisons"; break; }
    }
    if (err === null && (expect || stack.length > 1)) err = stack.length > 1 ? "unbalanced parentheses" : "a condition ends after AND/OR";
    if (err) bad(ERROR, err);
    else {
      if (stack[0].size > 1) bad(WARN, "AND and OR mixed at one level: use parentheses to mix the two");
      if (maxd > 8) bad(ERROR, "more than eight levels of parentheses");
    }
  }
  return { issues, atoms };
}

export function samplePaths(p) {
  const q = p.replace(/\{([^{}]*)\}/g, (_, g) => g.split(",")[0]);
  const segs0 = q.split("/");
  const out = [];
  for (const dirs of ["", "d1/d2"]) {
    const segs = [];
    segs0.forEach((s, k) => {
      if (s === "**") {
        if (dirs) segs.push(dirs);
        else if (k === segs0.length - 1) segs.push("f.txt");
        return;
      }
      s = s.replace(/\[([^\]]+)\]/g, (_, g) => g.replace(/^[!^]+/, "").slice(0, 1));
      segs.push(s.replace(/\*/g, "x").replace(/\?/g, "x"));
    });
    const v = segs.join("/");
    if (!out.includes(v)) out.push(v);
  }
  return out;
}

export function scanChars(text) {
  const inv = new Map(), ctl = new Map(), non = new Map();
  text.split("\n").forEach((line, idx) => {
    const ln = idx + 1;
    for (const ch of line) {
      const o = ch.codePointAt(0);
      if (INVIS.has(o)) { if (!inv.has(o)) inv.set(o, ln); }
      else if ((o < 32 && o !== 9 && o !== 13) || o === 127) { if (!ctl.has(o)) ctl.set(o, ln); }
      else if (o > 127) { if (!non.has(o)) non.set(o, ln); }
    }
  });
  const fmt = (d) => {
    const items = [...d.entries()].sort((a, b) => a[0] - b[0]);
    const s = items.slice(0, 6).map(([o, l]) => `U+${o.toString(16).toUpperCase().padStart(4, "0")} (line ${l})`).join(", ");
    return s + (items.length > 6 ? ", ..." : "");
  };
  const out = [];
  if (inv.size) out.push(["T001", HIGH, `invisible or bidirectional-control characters: ${fmt(inv)}. They can make the file read differently from how it parses (Trojan Source); remove them`, Math.min(...inv.values()), "heuristic"]);
  if (ctl.size) out.push(["T002", HIGH, `control characters: ${fmt(ctl)}`, Math.min(...ctl.values()), "heuristic"]);
  if (non.size) out.push(["T003", WARN, `non-ASCII characters: ${fmt(non)}. Harmless in a comment or purpose; in a path, login, team or condition a lookalike character names something other than what it appears to`, Math.min(...non.values()), "heuristic"]);
  return out;
}

const reuseConds = (ru) => {
  if (isStr(ru)) return ru === "unset" ? [] : [ru];
  if (isObj(ru)) return Object.values(ru).filter((v) => isStr(v) && v !== "unset");
  return [];
};
const seatsReuseConds = (ru) => {
  if (isStr(ru)) return ru === "unset" ? [] : [ru];
  if (isObj(ru) && isStr(ru.seats) && ru.seats !== "unset") return [ru.seats];
  return [];
};

// ------------------------------------------------------------------ policy
class Policy {
  constructor(path, baseDir, text, extraSensitive) {
    this.path = path; this.baseDir = baseDir; this.text = text;
    this.extra = extraSensitive || [];
    this.findings = []; this.data = null; this.rules = []; this.ruleLines = [];
    this.topLine = 1; this.mode = "enforce"; this.ok = false; this.bad = new Set();
    this.shadowed = false; this.refs = []; this.usedLocals = new Set(); this.locsNames = new Set();
  }
  add(id, sev, msg, basis = "doc", line = 0, rule = "") {
    this.findings.push({ id, sev, file: this.path, line: line || 0, rule, msg, basis });
  }

  load() {
    const t = this.text;
    if (new TextEncoder().encode(t).length > 448 * 1024) this.add("S006", ERROR, "file is over 448 KiB; Approvals refuses it");
    this.scanText();
    const lc = new LineCounter();
    let docs;
    try {
      docs = parseAllDocuments(t, { uniqueKeys: false, lineCounter: lc, prettyErrors: false, maxAliasCount: -1 });
      if (!Array.isArray(docs)) docs = [docs];
    } catch (e) {
      this.add("S001", ERROR, `YAML parse error: ${String(e.message).split("\n")[0]}`);
      return;
    }
    for (const d of docs) {
      if (d.errors && d.errors.length) {
        const e = d.errors[0];
        const ln = e.linePos && e.linePos[0] ? e.linePos[0].line : (e.pos ? lc.linePos(e.pos[0]).line : 0);
        this.add("S001", ERROR, `YAML parse error: ${String(e.message).split("\n")[0]}`, "doc", ln);
        return;
      }
    }
    const nonEmpty = docs.filter((d) => d.contents !== null || true);
    if (nonEmpty.length !== 1) {
      this.add("S002", ERROR, `${nonEmpty.length} YAML documents; Approvals refuses anything but exactly one`);
      if (!nonEmpty.length) return;
    }
    const doc = nonEmpty[0];
    const data = doc.toJS({ maxAliasCount: -1 });
    if (!isObj(data)) { this.add("S001", ERROR, "top level must be a map"); return; }
    this.data = data;

    const anchors = [], aliases = [], tags = [], dups = [];
    const lineOf = (n) => (n && n.range ? lc.linePos(n.range[0]).line : 0);
    const seen = new Set();
    const walk = (n) => {
      if (!n || typeof n !== "object" || seen.has(n)) return;
      seen.add(n);
      if (isAlias(n)) { aliases.push(lineOf(n)); return; }
      if (n.anchor) anchors.push(lineOf(n));
      if (n.tag) tags.push([lineOf(n), n.tag]);
      if (isMap(n)) {
        const keys = new Set();
        for (const p of n.items) {
          const kv = isScalar(p.key) ? String(p.key.value) : null;
          if (kv !== null) { if (keys.has(kv)) dups.push([kv, lineOf(p.key)]); keys.add(kv); }
          walk(p.key); walk(p.value);
        }
      } else if (isSeq(n)) n.items.forEach(walk);
    };
    walk(doc.contents);
    if (anchors.length) this.add("S003", WARN, `anchors used (${anchors.length}); Approvals warns on these. Use \`locals\` instead`, "doc", anchors[0]);
    if (aliases.length) this.add("S003", WARN, `aliases used (${aliases.length}); Approvals warns on these. Use \`locals\` instead`, "doc", aliases[0]);
    // A local tag (`!docs/**`) is what an unquoted `!` item parses as. Approvals refuses the file.
    const isLocal = (t) => t.startsWith("!") && !t.startsWith("!!");
    const localTags = tags.filter(([, t]) => isLocal(t));
    const otherTags = tags.filter(([, t]) => !isLocal(t));
    if (localTags.length) {
      this.add("S001", ERROR, `unquoted \`!\` item or local YAML tag '${localTags[0][1]}': Approvals refuses the file. Put double quotes around each "!" path item`, "doc", localTags[0][0]);
      return;
    }
    if (otherTags.length) this.add("S003", WARN,
      `explicit YAML tags (${otherTags.length}, first: '${otherTags[0][1]}'); Approvals warns on \`!!\` tags`,
      "doc", otherTags[0][0]);
    for (const [k, ln] of dups) this.add("S004", WARN,
      `duplicate key '${k}': a parser keeps one value and a reviewer reading top-down may see the other. Unknown how Approvals resolves it; remove the ambiguity`,
      "heuristic", ln);
    if (isMap(doc.contents)) {
      for (const p of doc.contents.items) {
        if (isScalar(p.key) && p.key.value === "rules" && isSeq(p.value)) this.ruleLines = p.value.items.map(lineOf);
      }
    }
    this.ok = true;
  }

  expand() {
    const d = this.data;
    const locs = isObj(d.locals) ? d.locals : {};
    this.locsNames = new Set(Object.keys(locs));
    if (Object.keys(locs).length > 512) this.add("S006", ERROR, "more than 512 locals");
    const sub = (v, depth = 0) => {
      if (depth > 8) return v;
      if (isStr(v) && /^@[A-Za-z0-9_\-]+$/.test(v)) {
        if (hasOwn(locs, v.slice(1))) { this.usedLocals.add(v.slice(1)); return sub(structuredClone(locs[v.slice(1)]), depth + 1); }
        this.add("S005", ERROR, `unknown local ${v}`);
        return v;
      }
      if (Array.isArray(v)) {
        const out = [];
        for (const x of v) {
          const r = sub(x, depth);
          if (isStr(x) && x.startsWith("@") && Array.isArray(r)) out.push(...r); else out.push(r);
        }
        return out;
      }
      if (isObj(v)) {
        const out = nobj();
        for (const k of Object.keys(v)) out[k] = k === "use" ? v[k] : sub(v[k], depth);
        return out;
      }
      return v;
    };
    const applyUse = (obj) => {
      if (!hasOwn(obj, "use")) return obj;
      const uses = obj.use; delete obj.use;
      if (!Array.isArray(uses) || uses.length > 8) { this.add("S005", ERROR, '`use` must be a list of at most 8 "@name" items'); return obj; }
      for (const u of uses) {
        if (isStr(u) && u.startsWith("@") && hasOwn(locs, u.slice(1)) && isObj(locs[u.slice(1)])) {
          this.usedLocals.add(u.slice(1));
          const src = structuredClone(locs[u.slice(1)]);
          for (const k of Object.keys(src)) {
            if (!hasOwn(obj, k)) obj[k] = src[k];
            else if (["verdict", "findings", "reuse"].includes(k) && isObj(obj[k]) && isObj(src[k])) {
              for (const kk of Object.keys(src[k])) if (!hasOwn(obj[k], kk)) obj[k][kk] = src[k][kk];
            }
          }
        } else this.add("S005", ERROR, `\`use\` item ${JSON.stringify(u)} is not a known map-valued local`);
      }
      return obj;
    };
    if (!Array.isArray(d.rules)) return;
    this.rules = d.rules.map((r0) => {
      if (!isObj(r0)) return r0;
      let r = sub(r0);
      r = applyUse(r);
      if (Array.isArray(r.override)) r.override = r.override.map((o) => (isObj(o) ? applyUse(o) : o));
      return sub(r);
    });
  }

  unknown(obj, allowed, where, line, rule = "") {
    for (const k of Object.keys(obj)) if (!allowed.has(k))
      this.add("S005", ERROR, `unknown key '${k}' in ${where}; Approvals refuses the file`, "doc", line, rule);
  }

  validate() {
    const d = this.data;
    this.unknown(d, TOP_KEYS, "top level", 1);
    if (d.version !== 1) this.add("S005", ERROR, "`version` must be the bare number 1");
    const enums = [["mode", ["enforce", "observe"]], ["nested", ["overwrite", "inherit"]], ["run", ["sequential", "parallel"]]];
    for (const [key, allowed] of enums) if (hasOwn(d, key) && !allowed.includes(d[key]))
      this.add("S005", ERROR, `top-level \`${key}\` must be one of ${JSON.stringify(allowed)}`);
    this.mode = ["enforce", "observe"].includes(d.mode) ? d.mode : "enforce";
    if (!Array.isArray(d.rules) || !d.rules.length) { this.add("S005", ERROR, "`rules` is required and must be a non-empty list"); return; }
    if (this.rules.length > 512) this.add("S006", ERROR, "more than 512 rules");
    let totalOv = 0;
    this.bad = new Set();
    this.rules.forEach((r, i) => {
      const ln = this.ruleLines[i] || 0, lab = label(i, r);
      if (!isObj(r)) { this.add("S005", ERROR, "rule is not a map", "doc", ln, lab); this.bad.add(i); return; }
      const n0 = this.findings.length;
      this.unknown(r, RULE_KEYS, "rule", ln, lab);
      const p = r.purpose;
      if (!isStr(p) || p.trim().includes("\n")) this.add("S005", ERROR, "`purpose` is required: one line of text", "doc", ln, lab);
      else if (p.length > 1000) this.add("S006", ERROR, "`purpose` over 1000 chars", "doc", ln, lab);
      const pats = r.paths;
      if (!Array.isArray(pats) || !pats.length || !pats.every(isStr)) this.add("S005", ERROR, "`paths` must be a non-empty list of strings", "doc", ln, lab);
      else if (pats.filter((x) => !x.startsWith("!")).length > 256) this.add("S006", ERROR, "more than 256 patterns in a rule", "doc", ln, lab);
      if (!["verdict", "advisory", "findings", "reuse"].some((k) => hasOwn(r, k)))
        this.add("S005", ERROR, "rule needs at least one of verdict, advisory, findings, reuse", "doc", ln, lab);
      for (const [key, allowed] of enums) if (hasOwn(r, key) && !allowed.includes(r[key]))
        this.add("S005", ERROR, `\`${key}\` must be one of ${JSON.stringify(allowed)}`, "doc", ln, lab);
      if (hasOwn(r, "if")) this.checkCond(r.if, ln, lab);
      if (hasOwn(r, "verdict")) this.checkVerdict(r.verdict, ln, lab);
      let ovs = hasOwn(r, "override") ? r.override : [];
      if (hasOwn(r, "override") && !Array.isArray(ovs)) { this.add("S005", ERROR, "`override` must be a list", "doc", ln, lab); ovs = []; }
      if (ovs.length > 16) this.add("S006", ERROR, "more than 16 overrides in a rule", "doc", ln, lab);
      totalOv += ovs.length;
      for (const ov of ovs) {
        if (!isObj(ov)) { this.add("S005", ERROR, "override is not a map", "doc", ln, lab); continue; }
        this.unknown(ov, OVERRIDE_KEYS, "override", ln, lab);
        if (!hasOwn(ov, "if")) this.add("S005", ERROR, "override needs an `if`", "doc", ln, lab);
        else this.checkCond(ov.if, ln, lab);
        if (!["verdict", "reuse", "findings"].some((k) => hasOwn(ov, k)))
          this.add("S005", ERROR, "override needs at least one of verdict, reuse, findings", "doc", ln, lab);
        if (hasOwn(ov, "verdict")) this.checkVerdict(ov.verdict, ln, lab, true);
      }
      if (this.findings.slice(n0).some((f) => f.sev === ERROR && f.id === "S005")) this.bad.add(i);
    });
    if (totalOv > 128) this.add("S006", ERROR, "more than 128 overrides in the file");
  }
  checkCond(c, ln, lab) {
    if (typeof c === "boolean") return;
    if (!isStr(c)) this.add("S005", ERROR, "`if` must be true, false or a double-quoted string", "doc", ln, lab);
    else if (c.length > 4096) this.add("S006", ERROR, "condition over 4096 chars", "doc", ln, lab);
  }
  checkVerdict(v, ln, lab, partial = false) {
    if (!isObj(v)) { this.add("S005", ERROR, "`verdict` must be a map", "doc", ln, lab); return; }
    this.unknown(v, VERDICT_KEYS, "verdict", ln, lab);
    const c = v.claude;
    if (c != null && !CLAUDE_VALUES.includes(c)) this.add("S005", ERROR, `verdict.claude must be one of ${JSON.stringify([...CLAUDE_VALUES].sort())}`, "doc", ln, lab);
    if (!partial) {
      if (c == null) this.add("S005", ERROR, "verdict needs `claude`", "doc", ln, lab);
      if (c !== "blocks" && !hasOwn(v, "seats")) this.add("S005", ERROR, "verdict needs `seats` unless claude is `blocks`", "doc", ln, lab);
    }
    if (c === "blocks" && hasOwn(v, "seats")) this.add("S005", ERROR, "`seats` is refused beside `blocks`", "doc", ln, lab);
    const s = v.seats;
    if (typeof s === "boolean" || (s != null && !isInt(s) && !Array.isArray(s))) this.add("S005", ERROR, "`seats` must be a number or a list of sets", "doc", ln, lab);
    else if (isInt(s) && !(s >= 0 && s <= 16)) this.add("S005", ERROR, "`seats` number must be 0..16", "doc", ln, lab);
    else if (Array.isArray(s)) {
      if (s.length > 8) this.add("S006", ERROR, "more than 8 sets in `seats`", "doc", ln, lab);
      for (const st of s) {
        if (!isObj(st) || !hasOwn(st, "count") || !hasOwn(st, "from")) { this.add("S005", ERROR, "each seats set needs `count` and `from`", "doc", ln, lab); continue; }
        this.unknown(st, SET_KEYS, "seats set", ln, lab);
        if (!isInt(st.count) || !(st.count >= 1 && st.count <= 16)) this.add("S005", ERROR, "set `count` must be 1..16", "doc", ln, lab);
      }
    }
    if (v.max_age != null) {
      const m = /^(\d+)([smhd])$/.exec(String(v.max_age));
      if (!m) this.add("S005", ERROR, "`max_age` must be a whole number plus s/m/h/d", "doc", ln, lab);
      else {
        const secs = Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[m[2]];
        if (!(secs >= 60 && secs <= 83 * 86400)) this.add("S005", ERROR, "`max_age` must be between 1m and 83d", "doc", ln, lab);
      }
    }
  }

  checkRules() {
    this.rules.forEach((r, i) => { if (!this.bad.has(i) && isObj(r)) { this.checkRule(i, r); this.checkRuleExtra(i, r); } });
  }
  checkRule(i, r) {
    const ln = this.ruleLines[i] || 0, lab = label(i, r);
    const add = (id, sev, msg, basis = "doc") => this.add(id, sev, msg, basis, ln, lab);
    const rmode = r.mode ?? this.mode, rif = r.if;
    if (rmode === "observe" && this.mode !== "observe") add("P001", WARN, "rule is in observe mode: it neither applies nor covers any file, so it enforces nothing");
    if (rif === false || (isStr(rif) && rif.trim().toLowerCase() === "false")) add("P005", WARN, "`if: false`: rule never applies (dead rule)", "heuristic");
    if (!hasOwn(r, "verdict")) add("P006", INFO, "no `verdict`: this rule asks nobody and covers no file (advisory/findings only)");
    this.checkPaths(r, add);
    if (!isObj(r.verdict)) return;
    const baseM = metrics(r.verdict);
    let anyLightGated = false;
    for (const [kind, cond, v, j] of variants(r)) {
      const m = metrics(v);
      const tag = kind === "base" ? "base verdict" : `override[${j}]`;
      const fullReads = readsClassifier(rif) || readsClassifier(cond);
      const cs = condStr(cond);
      if (m.total === 0 && (v.claude === "approves" || v.claude === "comments")) add("V001", WARN, `${tag}: seats 0, so this rule asks no person to approve`);
      for (const s of m.sets) {
        if (admitsClaude(s.from)) {
          if (v.claude === "approves") add("V002", HIGH, `${tag}: seat set from ${pyList(s.from)} admits Claude and verdict is \`approves\`. If every rule that applies says approves, that seat counts as filled before Claude approves: the check can pass with no person`);
          else add("V002", WARN, `${tag}: seat set from ${pyList(s.from)} admits bots; a bot can fill the seat on a PR it opened`);
        } else if (admitsOtherBot(s.from)) add("V002", WARN, `${tag}: seat set from ${pyList(s.from)} admits a bot; it can fill the seat on a PR it opened`);
      }
      if (v.claude === "approves" && !fullReads) {
        const sev = (m.indep === 0 || m.sets.some((s) => admitsClaude(s.from))) ? HIGH : WARN;
        add("V003", sev, `${tag}: Claude \`approves\` but nothing here reads a classifier. \`approves\` starts no review, so Claude can approve a change nobody (human or model) read` + (sev === HIGH ? "; with seats this low that is the only gate" : ""));
      }
      if (kind === "override") {
        const isLight = lighter(m, baseM);
        const isStrict = lighter(baseM, m) && !isLight;
        if (isLight) {
          if (/\bANY\s+pr\/authors\b/.test(cs)) add("V004", HIGH, `${tag} lowers the bar under \`ANY pr/authors\`: one listed author relaxes the rule for everyone else's commits on the PR. Use ALL for conditions that lighten`);
          if (SIZE_FACT_RE.test(cs) && !readsClassifier(cs)) add("V005", WARN, `${tag} lowers the bar on diff/file-count size alone. Small is not safe (one-line auth or config change) and PRs can be split`, "heuristic");
          if (/!=\s*(?!empty\b)\S/.test(cs)) add("V005", WARN, `${tag} lowers the bar on a \`!=\` match: true for every value you did not think of, including odd/unknown classifier answers. Prefer a positive \`=\` match`, "heuristic");
          if (readsClassifier(cs)) anyLightGated = true;
        } else if (isStrict && /\bALL\s+pr\/authors\b/.test(cs)) {
          add("V004", WARN, `${tag} tightens under \`ALL pr/authors\`: one unlisted author switches it off. Use ANY for conditions that tighten`);
        }
      }
    }
    this.checkReuse(r, add);
    this.checkFindings(r, add, anyLightGated);
  }
  checkPaths(r, add) {
    const pats = (Array.isArray(r.paths) ? r.paths : []).filter(isStr);
    const pos = pats.filter((p) => !p.startsWith("!"));
    if (pats.length && !pos.length) add("P003", ERROR, "`paths` has only `!` items; a rule needs at least one positive pattern");
    for (const p of pos) {
      if (p.endsWith("/")) add("P003", ERROR, `path '${p}' ends in '/': Approvals refuses it (write '${p}**')`);
      if (p.split("/").some((seg) => seg !== "**" && seg.includes("**"))) add("P003", ERROR, `path '${p}': \`**\` must be a whole segment`);
      if (/^(\/|\.\/|\.\.\/)/.test(p)) add("P003", WARN, `path '${p}' starts with '/', './' or '../'; paths are written relative to the folder that holds .claude, so this likely never matches`, "heuristic");
      if (!/[*?{[]/.test(p) && !p.endsWith("/")) {
        const parts = p.replace(/\/+$/, "").split("/");
        const last = parts[parts.length - 1];
        if (!last.includes(".") && !KNOWN_BARE.has(last)) add("P003", WARN, `path '${p}' has no wildcard and no extension. A bare name matches only a file with that exact name, not the folder's contents. If it is a directory write '${p}/**'`);
      } else if (!p.includes("/") && /^\*\.[\w.]+$/.test(p)) {
        add("P003", WARN, `path '${p}' matches only the top level. For any depth write '**/${p}'; as is, nested files escape this rule`);
      }
    }
  }
  checkReuse(r, add) {
    const sources = [["rule", r.reuse, r.verdict]];
    (Array.isArray(r.override) ? r.override : []).forEach((ov, j) => {
      if (isObj(ov) && hasOwn(ov, "reuse")) {
        sources.push([`override[${j}]`, ov.reuse, { ...(r.verdict || {}), ...(isObj(ov.verdict) ? ov.verdict : {}) }]);
      }
    });
    for (const [where, ru, verdict] of sources) {
      if (ru == null || ru === false || ru === "unset") continue;
      let forms = [];
      if (isStr(ru) || typeof ru === "boolean") forms = [["both", ru]];
      else if (isObj(ru)) forms = Object.entries(ru);
      let keepsSeats = false;
      for (const [kind, cond] of forms) {
        if (cond === false || cond === "unset") continue;
        if (kind === "both" || kind === "seats") keepsSeats = true;
        if (cond === true || (isStr(cond) && cond.trim().toLowerCase() === "true"))
          add("V006", HIGH, `${where} reuse (${kind}) is unconditional \`true\`: approvals survive any later push, including one that swaps in different code after approval`, "heuristic");
        else if (isStr(cond) && (kind === "both" || kind === "seats") && !cond.includes("claude/diff"))
          add("V006", WARN, `${where} reuse keeps people's approvals without reading claude/diff; nothing checks the new push is the same intent as what they approved`, "heuristic");
      }
      if (keepsSeats && isObj(verdict)) {
        for (const s of metrics(verdict).sets) if (!excludesAuthors(s.from)) {
          add("V006", WARN, `${where} reuse keeps seats and a set from ${pyList(s.from)} does not exclude "!pr/authors": earlier authors keep counting, so with \`seats: 2\` two authors can fill it with nobody approving`);
          break;
        }
      }
    }
  }
  checkFindings(r, add, coupled) {
    const blocks = [["rule", r.findings]];
    (Array.isArray(r.override) ? r.override : []).forEach((ov, j) => { if (isObj(ov) && hasOwn(ov, "findings")) blocks.push([`override[${j}]`, ov.findings]); });
    for (const [where, f] of blocks) {
      if (!isObj(f)) continue;
      const lists = [];
      const collect = (x) => {
        if (isStr(x)) lists.push([x]);
        else if (Array.isArray(x)) {
          if (x.length && x.every(isObj)) x.forEach((i) => collect(i.from));
          else lists.push(x.filter(isStr));
        } else if (isObj(x)) Object.values(x).forEach(collect);
      };
      collect(f.resolution);
      for (const frm of lists) {
        if ((frm.length === 1 && frm[0] === "nobody") || excludesAuthors(frm)) continue;
        const broad = frm.some((i) => ["humans", "everyone", "bots", "pr/authors", "pr/opened_by"].includes(i));
        if (broad) {
          const sev = coupled ? HIGH : WARN;
          add("V007", sev, `${where} findings.resolution ${pyList(frm)} lets the PR's author close findings. Closing changes no code, yet it can turn a failed Code Review into \`pass\`` + (coupled ? " and this rule lowers the bar when a classifier passes" : ""));
        } else if (coupled) {
          add("V007", WARN, `${where} findings.resolution ${pyList(frm)} does not exclude "!pr/authors" and this rule lowers the bar on a classifier pass; if the author is on that list they can close their own findings`, "heuristic");
        } else {
          add("V007", INFO, `${where} findings.resolution ${pyList(frm)} does not exclude "!pr/authors": if the PR's author is on that list they can close their own findings`, "heuristic");
        }
      }
    }
  }

  rulePairs() { return this.rules.map((r, i) => [this, r, i]).filter(([, r, i]) => !this.bad.has(i) && isObj(r)).map(([pf, r]) => [pf, r]); }

  checkFileLevel() {
    if (this.mode === "observe") this.add("P001", WARN, "file is in `mode: observe`: the check reports what rules WOULD decide and enforces nothing (fine for rollout; track when it flips)", "doc", this.topLine);
    this.rules.forEach((r, i) => {
      if (this.bad.has(i) || !isObj(r) || isUncond(r.if) || !r.verdict) return;
      if (!this.siblingCovers(i, r)) this.add("P004", WARN, "rule has an `if` but no other rule with no `if` on the same paths. While the `if` is false the check fails with 'No rule applies' (fails closed, but it will block PRs)", "doc", this.ruleLines[i] || 0, label(i, r));
    });
    const pairs = this.rulePairs();
    const unc = this.baseDir ? [] : GENERIC_SAMPLES.filter((p) => analyze(pairs, p) === null);
    if (unc.length) this.add("P002", WARN, `no enforcing rule covers e.g. ${unc.join(", ")}. Nobody is asked to review uncovered files and Claude won't approve. Add a catch-all \`paths: ["**"]\` rule with no \`if\``, "doc", this.topLine);
    if (!this.baseDir) this.checkSensitive(pairs, this.sensitiveList(), "X001");
    const humans = pairs.some(([, r]) => variants(r).some(([, , v]) => metrics(v).sets.some((s) => s.from.includes("humans") || s.from.includes("everyone"))));
    if (humans) this.add("V008", INFO, '`humans` counts machine users (service accounts that scripts/agents drive) as people. If you have such accounts, exclude them (e.g. [humans, "!acme-ci"]) in sets that guard sensitive paths', "doc", this.topLine);
  }
  siblingCovers(i, r) {
    const pos = new Set(r.paths.filter((p) => !p.startsWith("!"))), neg = new Set(r.paths.filter((p) => p.startsWith("!")));
    return this.rules.some((o, j) => {
      if (j === i || this.bad.has(j) || !isObj(o)) return false;
      if (!o.verdict || (o.mode ?? "enforce") !== "enforce" || !isUncond(o.if)) return false;
      const opos = new Set(o.paths.filter((p) => !p.startsWith("!"))), oneg = new Set(o.paths.filter((p) => p.startsWith("!")));
      const sup = (a, b) => [...b].every((x) => a.has(x));
      return (opos.has("**") && oneg.size === 0) || (sup(opos, pos) && sup(neg, oneg));
    });
  }
  checkSensitive(pairs, samples, rid, where = "") {
    const groups = new Map();
    for (const [lab, path, sev] of samples) {
      const res = analyze(pairs, path);
      let key = null;
      if (res === null) key = ["uncovered", "", sev];
      else if (res.indep === 0) key = ["author", res.via, sev];
      if (key) { const k = key.join("\u0000"); if (!groups.has(k)) groups.set(k, { key, labs: [] }); groups.get(k).labs.push(lab); }
    }
    for (const { key: [kind, via, sev], labs } of groups.values()) {
      const msg = kind === "uncovered"
        ? `${where}no enforcing rule covers: ${labs.join(", ")}. Nobody is asked to review them. Only built-in protected files (policy, classifiers, REVIEW.md, CODEOWNERS, symlinks, submodules, .gitattributes) get a person at all, and that person can be the PR's author. The doc says not to rely on anything else being protected`
        : `${where}worst case, the PR's author alone satisfies the rules for: ${labs.join(", ")} (lightest path: ${via}). Seats minus the author's own seat is 0. Add an independent seat (e.g. [humans, "!pr/authors"]) or a dedicated stricter rule`;
      this.add(rid, sev, msg, "doc", this.topLine);
    }
  }
}

// ------------------------------------------------------------ Policy: v2 methods (attached)
Policy.prototype.scanText = function () {
  for (const [id, sev, msg, ln, basis] of scanChars(this.text)) this.add(id, sev, msg, basis, ln);
};

Policy.prototype.checkRuleExtra = function (i, r) {
  const ln = this.ruleLines[i] || 0, lab = label(i, r);
  const add = (id, sev, msg, basis = "doc") => this.add(id, sev, msg, basis, ln, lab);
  const run = (c, where, refWhere, allowFinding = false) => {
    const { issues, atoms } = parseCondition(c, this.locsNames, allowFinding, this.usedLocals);
    for (const [id, sev, msg, basis] of issues) add(id, sev, `${where}: ${msg}`, basis);
    for (const a of atoms) if (a.name.startsWith("repo/")) this.refs.push({ ...a, where: refWhere, rule: i, line: ln, label: lab });
    return atoms;
  };
  const ovs = Array.isArray(r.override) ? r.override : [];
  if (hasOwn(r, "if")) run(r.if, "rule `if`", "if");
  const ovAtoms = [];
  ovs.forEach((ov, j) => { if (isObj(ov) && hasOwn(ov, "if")) ovAtoms.push([j, run(ov.if, `override[${j}] \`if\``, "override")]); });
  const reuseBlocks = [["rule", r.reuse]];
  ovs.forEach((ov, j) => { if (isObj(ov) && hasOwn(ov, "reuse")) reuseBlocks.push([`override[${j}]`, ov.reuse]); });
  for (const [where, ru] of reuseBlocks) {
    for (const cond of reuseConds(ru)) run(cond, `${where} reuse`, "reuse");
    for (const cond of seatsReuseConds(ru)) {
      const names = new Set((cond.match(new RegExp(CLASSIFIER_RE.source, "g")) || []).map((x) => x.split(".")[0]));
      if (names.size === 1 && names.has("claude/diff"))
        add("V010", WARN, `${where} reuse keeps people's approvals on a \`claude/diff\` condition alone. The doc notes this can keep approvals GitHub dismissed and ones given before a force-push; add \`claude/code_review = pass\` or another classifier condition`);
    }
  }
  const fblocks = [["rule", r.findings]];
  ovs.forEach((ov, j) => { if (isObj(ov) && hasOwn(ov, "findings")) fblocks.push([`override[${j}]`, ov.findings]); });
  for (const [where, f] of fblocks) {
    const res = isObj(f) ? f.resolution : null;
    if (Array.isArray(res) && res.length && res.every(isObj)) {
      res.forEach((st, k) => { if (hasOwn(st, "if")) run(st.if, `${where} findings set[${k}] \`if\``, "findings", true); });
      if (hasOwn(res[res.length - 1], "if")) add("C005", WARN, `${where} findings.resolution: the last set has an \`if\`; end with a set that has none, or a finding no set matches can be closed by nobody`);
    }
  }
  const adv = r.advisory;
  if (adv != null) {
    if (!Array.isArray(adv)) add("C001", ERROR, "`advisory` must be a list of classifier names or calls");
    else {
      for (const it of adv) {
        const base = isStr(it) ? it.split("(")[0].trim() : "";
        if (!CLASSIFIER_NAME_RE.test(base)) add("C001", ERROR, `advisory entry ${JSON.stringify(it)}: this names no usable classifier`);
        else if (base.startsWith("repo/")) this.refs.push({ name: base, out: "", inputs: "", op: "", rhs: "", quant: null, where: "advisory", rule: i, line: ln, label: lab });
      }
      if (!hasOwn(r, "verdict")) add("C005", WARN, "`advisory` is in a rule with no `verdict`; list advisory classifiers in a rule that has one");
    }
  }
  const seen = new Map();
  let always = null;
  ovs.forEach((ov, j) => {
    if (!isObj(ov)) return;
    const c = ov.if;
    const cs = condStr(c).replace(/\s+/g, " ").trim();
    if (always !== null) add("C002", WARN, `override[${j}] can never fire: override[${always}] above has an always-true \`if\` and the first true override applies`);
    else if (seen.has(cs)) add("C002", WARN, `override[${j}] repeats the \`if\` of override[${seen.get(cs)}]; the first true override applies, so this one never fires`);
    else {
      seen.set(cs, j);
      if (cs.toLowerCase() === "false") add("C002", WARN, `override[${j}] has \`if: false\` and never fires`);
    }
    if (always === null && isUncond(c)) always = j;
  });
  ovAtoms.forEach(([j, atoms], idx) => {
    for (const a of atoms) {
      if (a.rhs === "error" || a.rhs === "incomplete") {
        const earlier = ovAtoms.slice(0, idx).flatMap(([, ats]) => ats).filter((b) => b.name === a.name && b.rhs !== "error" && b.rhs !== "incomplete");
        if (earlier.length) {
          add("C002", WARN, `override[${j}] reads ${a.name} = ${a.rhs} but an override above reads the same classifier's answer; when a run gives no answer, reading stops at that earlier override, so this one is never reached. Put it above`);
          break;
        }
      }
    }
  });
  const base = isObj(r.verdict) ? r.verdict : null;
  if (base) {
    ovs.forEach((ov, j) => {
      if (isObj(ov) && isObj(ov.verdict) && !hasOwn(ov, "reuse") && !hasOwn(ov, "findings") && canon({ ...base, ...ov.verdict }) === canon(base))
        add("C002", INFO, `override[${j}] changes nothing: its verdict equals the rule's own`);
    });
  }
  const sets = [["base verdict", base]];
  ovs.forEach((ov, j) => { if (isObj(ov)) sets.push([`override[${j}]`, ov.verdict]); });
  for (const [tag, v] of sets) {
    if (!isObj(v) || !Array.isArray(v.seats)) continue;
    let teamsAll = 0;
    for (const st of v.seats) {
      if (!isObj(st) || !hasOwn(st, "from")) continue;
      const raw = st.from, items = normFrom(raw);
      if (Array.isArray(raw) && raw.includes("everyone")) add("C003", ERROR, `${tag}: \`everyone\` is written alone, with no brackets`);
      if (items.includes("nobody")) add("C003", ERROR, `${tag}: \`nobody\` is for \`findings\` only, not for \`seats\``);
      for (const it of items) if (!PEOPLE_ITEM_RE.test(it)) add("C003", WARN, `${tag}: unrecognised people item ${JSON.stringify(it)}`, "heuristic");
      const pos = items.filter((x) => !x.startsWith("!")), neg = items.filter((x) => x.startsWith("!")).map((x) => x.slice(1));
      if (items.length && !pos.length) add("C003", ERROR, `${tag}: a \`!\` item goes beside an item with no \`!\``, "heuristic");
      const teams = pos.filter((x) => x.includes("/") && !x.startsWith("pr/"));
      teamsAll += teams.length;
      if (teams.length > 10) add("C003", ERROR, `${tag}: more than 10 teams in one list`);
      const named = pos.filter((x) => !PEOPLE_WORDS.has(x) && !x.startsWith("pr/") && !x.startsWith("bot:") && !x.includes("/"));
      if (pos.length && named.length === pos.length) {
        const cap = new Set(named.filter((x) => !neg.includes(x))).size;
        const count = st.count;
        if (isInt(count)) {
          if (count > cap) add("C003", ERROR, `${tag}: needs ${count} approvals from only ${cap} named account(s); the seat can never be filled`, "heuristic");
          else if (cap <= count && neg.includes("pr/authors")) add("C003", WARN, `${tag}: excludes authors but names only ${cap} account(s) for ${count} seat(s); name at least one more than \`count\` or an author's own PR waits`);
        }
      }
    }
    if (teamsAll > 10) add("C003", ERROR, `${tag}: more than 10 teams across the sets of one \`seats\``);
  }
  const rrun = r.run ?? this.data.run ?? "sequential";
  if (rrun === "parallel" && this.refs.some((rf) => rf.rule === i))
    add("C008", WARN, "`run: parallel` can start runs of this rule's custom classifiers that no verdict needed; every run is billed");
};

Policy.prototype.checkFileExtras = function () {
  if (this.path.endsWith(".yaml")) this.add("P008", WARN, "this policy is `.yaml`: Approvals reads it only while no `.claude/approvals.yml` exists. Anyone who adds a `.yml` replaces the whole policy, so make sure the rule covering policy files matches both spellings", "doc", this.topLine);
  const unused = [...this.locsNames].filter((n) => !this.usedLocals.has(n)).sort();
  if (unused.length) this.add("C007", INFO, "unused locals: " + unused.join(", "), "heuristic", this.topLine);
  this.checkMixedReuse();
  if (!this.baseDir && !this.shadowed) { this.checkGuard(); this.checkNestedGap(); }
};

Policy.prototype.checkMixedReuse = function () {
  const pairs = this.rules.map((r, i) => [i, r]).filter(([i, r]) => !this.bad.has(i) && isObj(r) && isObj(r.verdict) && (r.mode ?? "enforce") === "enforce");
  const has = (r) => r.reuse != null && r.reuse !== false && r.reuse !== "unset";
  const reported = new Set();
  for (const [a, ra] of pairs) {
    for (const p of ra.paths.filter((x) => isStr(x) && !x.startsWith("!"))) {
      for (const smp of samplePaths(p)) {
        if (!ruleMatches(ra, smp)) continue;
        for (const [b, rb] of pairs) {
          if (a === b || !ruleMatches(rb, smp) || has(ra) === has(rb)) continue;
          const [i, j] = has(ra) ? [a, b] : [b, a];
          const key = `${i},${j}`;
          if (reported.has(key)) continue;
          reported.add(key);
          this.add("C004", WARN, `\`reuse\` is set here but not on ${label(j, this.rules[j])}, which also matches e.g. '${smp}'. Write \`reuse\` on every rule that matches the files, or approvals are not kept the way you expect`,
            "doc", this.ruleLines[i] || 0, label(i, this.rules[i]));
        }
      }
    }
  }
};

Policy.prototype.checkGuard = function () {
  const pairs = this.rules.map((r, i) => [i, r]).filter(([i, r]) => !this.bad.has(i) && isObj(r) && isObj(r.verdict));
  const agg = new Map();
  let exclusions = false;
  const put = (id, sev, idx, msg, lab) => {
    const k = JSON.stringify([id, sev, idx, msg]);
    if (!agg.has(k)) agg.set(k, { id, sev, idx, msg, labs: [] });
    agg.get(k).labs.push(lab);
  };
  for (const [lab, path, sev] of this.sensitiveList()) {
    const matching = pairs.filter(([, r]) => ruleMatches(r, path));
    const enforce = matching.filter(([, r]) => (r.mode ?? "enforce") === "enforce");
    for (const [i, r] of matching) if ((r.mode ?? "enforce") === "observe")
      put("P007", sev === HIGH ? HIGH : WARN, i, "this rule is in `mode: observe`, so it neither applies nor covers the file: it enforces nothing here", lab);
    const unc = enforce.filter(([, r]) => isUncond(r.if));
    if (unc.length) {
      const a = Math.max(...unc.map(([, r]) => Math.min(...variants(r).map(([, , v]) => metrics(v).indep))));
      const f = Math.max(...unc.map(([, r]) => Math.min(...variants(r).filter(([, c]) => !readsClassifier(c)).map(([, , v]) => metrics(v).indep))));
      if (a < f) put("X002", sev, -1, `classifier-gated override(s) lower the independent-approver requirement from ${f} to ${a}. A classifier's answer is model judgment over text the PR author wrote, and the docs say that text can try to steer it. On paths that matter, ask for a person in a rule that reads no classifier`, lab);
    }
    if (sev === HIGH) {
      const logins = new Set();
      for (const [, r] of enforce) for (const [, , v] of variants(r)) for (const st of metrics(v).sets) {
        for (const it of st.from) if (LOGIN_RE.test(it) && !PEOPLE_WORDS.has(it)) logins.add(it);
        if (excludesAuthors(st.from)) exclusions = true;
      }
      if (logins.size) put("G001", WARN, -1, "seat sets guarding these paths name individual logins (" + [...logins].sort().join(", ") + "). A login can be released and re-registered by someone else after a rename or deletion; prefer a team", lab);
      for (const [i, r] of unc) {
        for (const st of metrics(r.verdict).sets) {
          const fr = st.from;
          if ((fr.includes("humans") || fr.includes("everyone")) && !fr.some((x) => x.includes("/") && !x.startsWith("pr/") && !x.startsWith("!") && !x.startsWith("bot:")) && !fr.some((x) => x.startsWith("!") && x !== "!pr/authors")) {
            put("G002", WARN, i, "a seat set admits any write-access `humans` account. Per the doc that includes machine users, so an agent running under its own user account fills the seat. Use a team, or exclude such logins with `!`", lab);
            break;
          }
        }
      }
    }
    for (const [i, r] of enforce) {
      const blocks = [r.reuse, ...(Array.isArray(r.override) ? r.override : []).filter(isObj).map((ov) => ov.reuse)];
      for (const ru of blocks) for (const cond of seatsReuseConds(ru)) {
        if (cond.includes("claude/diff")) {
          const loose = /(?:<=?|=)\s*(?:same_intent|different)/.test(cond);
          put("G003", loose && sev === HIGH ? HIGH : WARN, i, "`reuse` keeps people's approvals on a `claude/diff` answer. That answer is model judgment and the doc says PR text can steer classifiers: an author can get approval on a benign diff, then push a different one", lab);
        }
      }
    }
  }
  for (const { id, sev, idx, msg, labs } of agg.values()) {
    const ln = idx >= 0 && idx < this.ruleLines.length ? this.ruleLines[idx] : this.topLine;
    this.add(id, sev, `${msg} (on: ${labs.join(", ")})`, id === "P007" || id === "X002" ? "doc" : "heuristic", ln, idx >= 0 ? label(idx, this.rules[idx]) : "");
  }
  if (exclusions) this.add("G004", INFO, "`!pr/authors` excludes only the accounts GitHub names as author, committer or opener. It ignores Co-authored-by, and an agent committing under another account does not make its operator an author (doc), so 'independent' is only as strong as the separation between accounts", "doc", this.topLine);
};

Policy.prototype.checkNestedGap = function () {
  const nestedDefault = this.data.nested ?? "overwrite";
  const inh = this.rulePairs().filter(([, r]) => (r.nested ?? nestedDefault) === "inherit");
  for (const [lab, path] of NESTED_GUARD_SAMPLES) {
    const res = analyze(inh, path);
    if (res === null) this.add("N001", HIGH, `no \`nested: inherit\` rule covers ${lab}. Once a directory has its own policy file, that file decides for itself, so a change to it (including a weaker rule set) is not held by root rules without \`nested: inherit\``, "doc", this.topLine);
    else if (res.indep === 0) this.add("N001", HIGH, `for ${lab}, the \`nested: inherit\` rules that survive under a directory policy let the PR's author alone satisfy them (lightest path: ${res.via})`, "doc", this.topLine);
  }
};
Policy.prototype.sensitiveList = function () {
  return [...SENSITIVE, ...this.extra.map((p) => [`extra: ${p}`, p, WARN])];
};

// Python-style list repr so messages match the CLI version: ['a', 'b']
function pyList(a) { return "[" + a.map((x) => `'${x}'`).join(", ") + "]"; }

// File-level `mode: observe` is assumed to flip to enforce: we analyze the policy you intend to
// run (P001 already says nothing is enforced today). Rule-level observe stays inert.
function analyze(pairs, path) {
  const matching = [];
  for (const [pf, r] of pairs) {
    if ((r.mode ?? "enforce") !== "enforce" || !isObj(r.verdict)) continue;
    let rel = path;
    if (pf.baseDir) {
      if (!path.startsWith(pf.baseDir + "/")) continue;
      rel = path.slice(pf.baseDir.length + 1);
    }
    if (ruleMatches(r, rel)) matching.push([pf, r]);
  }
  if (!matching.length) return null;
  const uncond = matching.filter(([, r]) => isUncond(r.if));
  if (!uncond.length) return { indep: null, via: null };
  let worst = -1, via = null;
  for (const [, r] of uncond) {
    let best = null;
    for (const [k, , v, j] of variants(r)) {
      const ind = metrics(v).indep;
      if (best === null || ind < best[0]) best = [ind, k, j];
    }
    if (best[0] > worst) {
      worst = best[0];
      const where = best[1] === "base" ? "base verdict" : `override[${best[2]}]`;
      via = `${where} of "${String(r.purpose ?? "?").slice(0, 60)}"`;
    }
  }
  return { indep: worst, via };
}

// ------------------------------------------------------------ classifier definitions
const DEF_KEYS = new Set(["version", "description", "model", "prompt", "outputs", "inputs", "tools", "budget"]);
const OUT_KEYS = new Set(["type", "values", "min", "max"]);
const IN_KEYS = new Set(["values", "min", "max", "merge", "default"]);
const TOOL_NAMES = new Set(["findings", "comment", "code", "labels", "reviewers"]);
const RESERVED_VALUES = new Set(["true", "false", "error", "incomplete", "complete"]);
const YESNO = new Set(["yes", "no", "on", "off", "true", "false"]);
const NAME_RE = /^[a-z0-9_]+$/;
const J = (x) => JSON.stringify(x);

class ClassDef {
  constructor(path, name, baseDir, text, hasPromptMd = null) {
    this.path = path; this.name = name; this.baseDir = baseDir; this.text = text;
    this.hasPromptMd = hasPromptMd;
    this.findings = []; this.data = null; this.ok = false;
    this.outputs = {}; this.inputs = {}; this.tools = new Set(); this.budget = null;
  }
  add(id, sev, msg, basis = "doc", line = 0) {
    this.findings.push({ id, sev, file: this.path, line: line || 0, rule: `classifier repo/${this.name}`, msg, basis });
  }
  lint() {
    const t = this.text;
    if (new TextEncoder().encode(t).length > 64 * 1024) this.add("D002", ERROR, "definition is over 64 KiB");
    for (const [id, sev, msg, ln, basis] of scanChars(t)) this.add(id, sev, msg, basis, ln);
    let docs;
    try {
      docs = parseAllDocuments(t, { uniqueKeys: false, prettyErrors: false, maxAliasCount: -1 });
      if (!Array.isArray(docs)) docs = [docs];
    } catch (e) {
      this.add("D001", ERROR, `YAML error: ${String(e.message).split("\n")[0]}`);
      return;
    }
    for (const dd of docs) if (dd.errors && dd.errors.length) {
      this.add("D001", ERROR, `YAML error: ${String(dd.errors[0].message).split("\n")[0]}`);
      return;
    }
    if (docs.length !== 1) {
      this.add("D001", ERROR, `${docs.length} YAML documents; expected exactly one`);
      if (!docs.length) return;
    }
    const d = docs[0].toJS({ maxAliasCount: -1 });
    if (!isObj(d)) { this.add("D001", ERROR, "top level must be a map"); return; }
    this.data = d;
    for (const k of Object.keys(d)) if (!DEF_KEYS.has(k))
      this.add("D002", WARN, `unknown key '${k}' in a classifier definition (policy files refuse unknown keys; assume this is refused too)`, "heuristic");
    if (typeof d.version === "boolean" || d.version !== 1) this.add("D002", ERROR, "`version` must be the bare number 1");
    const desc = d.description;
    if (!isStr(desc) || !desc.trim() || desc.trim().includes("\n") || [...desc].length > 1000)
      this.add("D002", ERROR, "`description` is required: one line, up to 1,000 characters");
    const model = d.model;
    if (!isStr(model) || !model) this.add("D005", ERROR, "`model` is required");
    else if (/^[a-z]+$/.test(model))
      this.add("D005", WARN, `model family '${model}' floats to that family's newest model, so cost and answers can change with no pull request and no review. Pin an exact model ID if the answer gates approvals`, "doc");
    const pr = d.prompt;
    if (pr == null) {
      if (this.hasPromptMd === false) this.add("D008", ERROR, "no `prompt` and no prompt.md beside def.yml");
      else if (this.hasPromptMd === null) this.add("D008", INFO, "no `prompt` key: expects a prompt.md beside this file (not provided here, so not checked)");
    } else if (!isStr(pr) || !pr.trim()) this.add("D008", ERROR, "`prompt` must be a non-empty string");

    // yes/no/on/off written bare are booleans in YAML 1.1 (what the CLI's PyYAML reads): go by the raw text,
    // and mark those items as booleans in the data so later checks see what the CLI sees.
    const bare = new Set();
    const root = docs[0].contents;
    if (isMap(root)) {
      for (const kp of root.items) {
        if (isScalar(kp.key) && kp.key.value === "outputs" && isMap(kp.value)) {
          for (const sp of kp.value.items) {
            if (!isMap(sp.value)) continue;
            for (const p2 of sp.value.items) {
              if (isScalar(p2.key) && p2.key.value === "values" && isSeq(p2.value)) {
                p2.value.items.forEach((item, idx) => {
                  if (!isScalar(item) || !item.range) return;
                  const rawTxt = t.slice(item.range[0], item.range[1]);
                  if (YESNO.has(rawTxt.toLowerCase())) {
                    bare.add(rawTxt);
                    const oname = String(sp.key && sp.key.value);
                    if (isObj(d.outputs) && isObj(d.outputs[oname]) && Array.isArray(d.outputs[oname].values)) d.outputs[oname].values[idx] = true;
                  }
                });
              }
            }
          }
        }
      }
    }
    for (const b of [...bare].sort())
      this.add("D003", ERROR, `output value ${b} is unquoted: YAML reads it as a boolean, not a word. Put quotes around it ("${b}")`);

    const outs = d.outputs;
    if (outs != null) {
      if (!isObj(outs)) this.add("D003", ERROR, "`outputs` must be a map of output names to specs");
      else {
        for (const [oname, spec] of Object.entries(outs)) {
          if (!NAME_RE.test(oname)) this.add("D003", ERROR, `output name ${J(oname)} must be lower-case letters, digits and _`);
          if (oname === "severity") this.add("D003", ERROR, "an output cannot be named `severity` (it is reserved for findings)");
          if (!isObj(spec)) { this.add("D003", ERROR, `output ${J(oname)} must be a map with a \`type\``); continue; }
          for (const k of Object.keys(spec)) if (!OUT_KEYS.has(k)) this.add("D003", WARN, `unknown key '${k}' in output ${J(oname)}`, "heuristic");
          const ty = spec.type;
          if (!["criteria", "ordinal", "numeric"].includes(ty)) this.add("D003", ERROR, `output ${J(oname)}: \`type\` must be criteria, ordinal or numeric`);
          else if (ty === "numeric") {
            const mn = spec.min, mx = spec.max;
            if (!isInt(mn) || !isInt(mx) || mn > mx) this.add("D003", ERROR, `output ${J(oname)}: numeric needs whole-number \`min\` <= \`max\``);
          } else {
            const vals = spec.values;
            if (!Array.isArray(vals) || !vals.length) this.add("D003", ERROR, `output ${J(oname)}: \`values\` must be a non-empty list of words` + (ty === "ordinal" ? " (least first)" : ""));
            else {
              const seen = new Set();
              for (const val of vals) {
                if (typeof val === "boolean") continue;
                if (!isStr(val)) { this.add("D003", WARN, `output ${J(oname)}: value ${J(val)} is not a word`, "heuristic"); continue; }
                if (!NAME_RE.test(val)) this.add("D003", ERROR, `output ${J(oname)}: value ${J(val)} must be lower-case letters, digits and _`);
                if (RESERVED_VALUES.has(val)) this.add("D003", ERROR, `output ${J(oname)}: \`${val}\` is a reserved value`);
                if (seen.has(val)) this.add("D003", WARN, `output ${J(oname)}: duplicate value ${J(val)}`, "heuristic");
                seen.add(val);
              }
            }
          }
          this.outputs[oname] = spec;
        }
      }
    }

    const ins = d.inputs;
    if (ins != null) {
      if (!isObj(ins)) this.add("D007", ERROR, "`inputs` must be a map");
      else {
        for (const [iname, spec] of Object.entries(ins)) {
          if (!isObj(spec)) { this.add("D007", ERROR, `input ${J(iname)} must be a map`); continue; }
          for (const k of Object.keys(spec)) if (!IN_KEYS.has(k)) this.add("D007", WARN, `unknown key '${k}' in input ${J(iname)}`, "heuristic");
          if (!hasOwn(spec, "default")) this.add("D007", ERROR, `input ${J(iname)} needs a \`default\``);
          if (!(Array.isArray(spec.values) || (isInt(spec.min) && isInt(spec.max)))) this.add("D007", ERROR, `input ${J(iname)} needs \`values\`, or whole-number \`min\` and \`max\``);
          const mg = spec.merge;
          if (mg == null) this.add("D007", INFO, `input ${J(iname)} has no \`merge\`: rules asking for different values each cause a separate billed run, and the classifier can only be read from \`advisory\` in a subdirectory policy`, "doc");
          else if (!["left", "right", "min", "max", "list"].includes(mg)) this.add("D007", ERROR, `input ${J(iname)}: \`merge\` must be left, right, min, max or list`);
          this.inputs[iname] = spec;
        }
      }
    }

    const tl = d.tools;
    if (tl != null) {
      if (!Array.isArray(tl)) this.add("D004", ERROR, "`tools` must be a list");
      else {
        for (const x of tl) if (!TOOL_NAMES.has(x)) this.add("D004", ERROR, `unknown tool ${J(x)} (findings, comment, code, labels, reviewers)`);
        this.tools = new Set(tl.filter((x) => isStr(x) && TOOL_NAMES.has(x)));
      }
    }
    const tools = this.tools;
    const outward = ["comment", "labels", "reviewers"].filter((x) => tools.has(x));
    if (tools.has("code") && outward.length)
      this.add("D004", HIGH, "tools `code` plus " + outward.sort().join(", ") + ": the run reads repository files beyond the diff while steered by text the PR author wrote, and has a way to put output where others (or the author) can see it. Private data + untrusted input + an outbound channel is the confused-deputy shape; drop one side", "heuristic");
    if (tools.has("labels")) this.add("D004", WARN, "tool `labels` adds real labels to the PR. The doc says not to grant it where a label gates a merge, a deploy or a workflow; check that nothing here reads labels", "doc");
    if (tools.has("reviewers")) this.add("D004", WARN, "tool `reviewers` adds reviewers and the Approvals check can wait for them, so a steered run can stall a merge or pull in reviewers you did not choose. Say in the prompt exactly whom to add", "doc");
    if (tools.has("comment")) this.add("D004", WARN, "tool `comment` posts model-written text (up to 5,000 characters) on the PR, shaped by text the author controls", "heuristic");
    if (tools.has("code") && !outward.length) this.add("D004", INFO, "tool `code` lets the run read repository files beyond the diff (read-only)", "doc");
    if (tools.has("findings")) this.add("D004", INFO, "tool `findings` lets the run open review threads and resolve or reopen its own; `.severity` of this classifier can be read by rules", "doc");

    const b = d.budget;
    this.budget = isObj(b) ? b : null;
    if (b == null) this.add("D006", WARN, "no `budget`: each run defaults to 600 s and $10, and every run is billed, including ones under `advisory`, ones that end with no answer, and automatic retries after an error. An attacker who can open or push to PRs can multiply that", "heuristic");
    else if (!isObj(b)) this.add("D006", ERROR, "`budget` must be a map with `time` and/or `cost`");
    else {
      for (const k of Object.keys(b)) if (!["time", "cost"].includes(k)) this.add("D006", WARN, `unknown key '${k}' in budget`, "heuristic");
      if (hasOwn(b, "time") && (!isInt(b.time) || b.time < 1)) this.add("D006", ERROR, "`budget.time` must be whole seconds");
      else if (hasOwn(b, "time") && b.time > 3600) this.add("D006", WARN, "`budget.time` is over the 3600 s maximum; the run gets the maximum");
      if (hasOwn(b, "cost") && (!isInt(b.cost) || b.cost < 1)) this.add("D006", ERROR, "`budget.cost` must be whole US dollars");
      else if (hasOwn(b, "cost") && b.cost > 10) this.add("D006", WARN, "`budget.cost` is over the $10 maximum; the run gets the maximum");
      if (!hasOwn(b, "cost")) this.add("D006", WARN, "`budget.cost` unset: the default is $10 per run", "heuristic");
    }
    this.ok = !this.findings.some((f) => f.sev === ERROR);
  }
}

function crossCheck(policies, defs, fullRepo) {
  const byName = new Map();
  for (const df of defs) { if (!byName.has(df.name)) byName.set(df.name, []); byName.get(df.name).push(df); }
  const noted = new Set();
  for (const pf of policies) {
    if (!pf.ok || pf.shadowed) continue;
    const spent = new Set(), emitted = new Set();
    for (const rf of pf.refs) {
      const cname = rf.name.slice(5);
      const cands = (byName.get(cname) || []).filter((d) => d.baseDir === "" || pf.baseDir === d.baseDir || pf.baseDir.startsWith(d.baseDir + "/"));
      let df = null;
      for (const c of cands) if (df === null || c.baseDir.length > df.baseDir.length) df = c;
      const add = (id, sev, msg, basis = "doc") => {
        const key = J([rf.rule, id, msg]);
        if (emitted.has(key)) return;
        emitted.add(key);
        pf.add(id, sev, msg, basis, rf.line, rf.label);
      };
      if (df === null) {
        if (fullRepo) add("C001", ERROR, `\`repo/${cname}\` names no usable classifier: no .claude/classifiers/${cname}/def.yml beside this policy file or in a directory above it`);
        else if (!noted.has(J([pf.path, cname]))) {
          noted.add(J([pf.path, cname]));
          add("C006", INFO, `\`repo/${cname}\`: its definition was not provided, so its outputs, values and tools are not cross-checked`);
        }
        continue;
      }
      if (!df.ok && !noted.has(J([pf.path, cname, "bad"]))) {
        noted.add(J([pf.path, cname, "bad"]));
        add("C001", ERROR, `\`repo/${cname}\`: its definition has errors, so Approvals refuses the policy that names it`);
      }
      if (rf.where === "advisory") continue;
      if (pf.baseDir && (df.tools.has("reviewers") || df.tools.has("labels") || Object.values(df.inputs).some((s) => isObj(s) && !hasOwn(s, "merge"))))
        add("C001", ERROR, `\`repo/${cname}\` can be read from a rule here only if it is listed under \`advisory\`: in a subdirectory policy file a classifier whose tools list reviewers or labels, or that has an input with no merge, gives 'Cannot evaluate: classifier outside advisory'`);
      const out = rf.out, outs = df.outputs;
      let spec;
      if (out === "severity") {
        if (!df.tools.has("findings")) add("C001", ERROR, `\`repo/${cname}.severity\` needs \`findings\` in the definition's tools`);
        continue;
      }
      if (out) {
        if (!hasOwn(outs, out)) { add("C001", ERROR, `\`repo/${cname}.${out}\`: the definition has no output '${out}'`); continue; }
        spec = outs[out];
      } else {
        const names = Object.keys(outs);
        if (names.length > 1) { add("C001", ERROR, `\`repo/${cname}\` has several outputs, so a condition must name one (repo/${cname}.<output>)`); continue; }
        if (!names.length) continue;
        spec = outs[names[0]];
      }
      const ty = isObj(spec) ? spec.type : null;
      if (rf.rhs === "error" || rf.rhs === "incomplete") {
        if (rf.op !== "=") add("C001", WARN, `\`repo/${cname} ${rf.op} ${rf.rhs}\`: use \`=\` to test for a run with no answer`);
        continue;
      }
      if (ty === "criteria" && rf.op !== "=" && rf.op !== "!=") add("C001", ERROR, `\`repo/${cname}\` is a criteria output: only \`=\` and \`!=\` work, not \`${rf.op}\``);
      if ((ty === "criteria" || ty === "ordinal") && Array.isArray(spec.values) && !spec.values.filter((x) => typeof x !== "boolean").map(String).includes(rf.rhs))
        add("C001", WARN, `\`${rf.rhs}\` is not one of repo/${cname}'s values (${spec.values.map(String).join(", ")}); the comparison can never be true`);
      if (ty === "numeric") {
        if (!/^-?\d+$/.test(rf.rhs)) add("C001", WARN, `\`${rf.rhs}\` is not a whole number for numeric repo/${cname}`);
        else if (isInt(spec.min) && isInt(spec.max) && !(spec.min <= Number(rf.rhs) && Number(rf.rhs) <= spec.max))
          add("C001", WARN, `\`${rf.rhs}\` is outside repo/${cname}'s range ${spec.min}..${spec.max}; the comparison can never be true`);
      }
      if (df.budget === null && !spent.has(cname)) {
        const r = pf.rules[rf.rule];
        const ps = Array.isArray(r.paths) ? r.paths.filter(isStr) : [];
        if (ps.includes("**") && isUncond(r.if)) {
          spent.add(cname);
          add("D006", WARN, `\`repo/${cname}\` runs on any pull request this rule matches (paths include "**") and its definition sets no \`budget\`; every run is billed at up to the $10 default`, "heuristic");
        }
      }
    }
  }
}

// -------------------------------------------------------------------- run
const DEF_PATH_RE = /(?:^|\/)\.claude\/classifiers\/([a-z0-9_]+)\/def\.yml$/;
const PROMPT_PATH_RE = /(?:^|\/)\.claude\/classifiers\/([a-z0-9_]+)\/prompt\.md$/;
const POLICY_PATH_RE = /^(?:(.*)\/)?\.claude\/approvals\.ya?ml$/;

// files: [{ path, text }], repo-relative. Policy files: ".claude/approvals.yml", "svc/.claude/approvals.yml".
// Classifier definitions: ".claude/classifiers/<name>/def.yml". A "prompt.md" beside a def.yml counts as present.
// opts.fullRepo: the files are the whole repo, so a classifier named in a rule but not provided is an ERROR.
export function lintAll(files, opts = {}) {
  const extra = (opts.extraSensitive || []).map((s) => s.trim()).filter(Boolean);
  const norm = (p) => p.replace(/^\.?\//, "");
  const promptDirs = new Set(files.filter((f) => PROMPT_PATH_RE.test(norm(f.path))).map((f) => norm(f.path).replace(/prompt\.md$/, "")));
  const polFiles = [], defFiles = [];
  for (const f of files) {
    const p = norm(f.path);
    if (PROMPT_PATH_RE.test(p)) continue;
    const dm = DEF_PATH_RE.exec(p);
    if (dm) {
      const idx = p.indexOf(".claude/classifiers/");
      const base = idx > 0 ? p.slice(0, idx - 1) : "";
      defFiles.push({ path: f.path, text: f.text, base, name: dm[1], hasPrompt: promptDirs.has(p.replace(/def\.yml$/, "")) ? true : (opts.fullRepo ? false : null) });
    } else {
      const m = POLICY_PATH_RE.exec(p);
      polFiles.push({ path: f.path, text: f.text, base: m ? (m[1] || "") : "" });
    }
  }
  const polPaths = new Set(polFiles.map((p) => p.path));
  const policies = polFiles.map(({ path, text, base }) => {
    const pf = new Policy(path, base, text, extra);
    pf.shadowed = /\.yaml$/.test(path) && polPaths.has(path.replace(/\.yaml$/, ".yml"));
    pf.load();
    if (pf.ok) {
      pf.expand(); pf.validate();
      if (!pf.findings.some((f) => f.sev === ERROR && (f.id === "S001" || f.id === "S002"))) {
        pf.checkRules();
        if (!pf.shadowed) pf.checkFileLevel();
        pf.checkFileExtras();
      }
    }
    return pf;
  });
  const defs = defFiles.map(({ path, text, base, name, hasPrompt }) => {
    const df = new ClassDef(path, name, base, text, hasPrompt);
    df.lint();
    return df;
  });
  for (const pf of policies) if (pf.shadowed)
    pf.add("S008", WARN, "both approvals.yml and approvals.yaml exist; Approvals reads .yaml only where .yml is absent, so the .yaml file is silently ignored");
  const root = policies.find((pf) => pf.baseDir === "" && pf.ok && !pf.shadowed);
  for (const pf of policies) {
    if (!pf.ok || !pf.baseDir || !root || pf === root || pf.shadowed || pf.mode === "observe") continue;
    const rootNested = root.data.nested ?? "overwrite";
    const rootPairs = root.rulePairs();
    const inherited = root.mode === "enforce" ? rootPairs.filter(([, r]) => (r.nested ?? rootNested) === "inherit") : [];
    pf.checkSensitive([...pf.rulePairs(), ...inherited], [["this directory's policy file", `${pf.baseDir}/.claude/approvals.yml`, HIGH]], "X003", "(with nested: inherit rules from the root policy) ");
    const dropped = rootPairs.filter(([, r]) => !inherited.some(([, x]) => x === r) && ruleMatches(r, `${pf.baseDir}/x.py`));
    if (dropped.length) pf.add("X004", INFO, `${dropped.length} root rule(s) that match files here are dropped under this directory because they are not \`nested: inherit\`: the nearest policy file decides and may ask for less`, "doc", 1);
  }
  crossCheck(policies, defs, !!opts.fullRepo);
  const findings = [...policies.flatMap((pf) => pf.findings), ...defs.flatMap((df) => df.findings)];
  findings.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : SEV_RANK[b.sev] - SEV_RANK[a.sev] || a.line - b.line));
  return { findings, policies: policies.length, defs: defs.length };
}
