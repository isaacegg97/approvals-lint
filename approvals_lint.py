#!/usr/bin/env python3
"""
approvals_lint.py - static security linter for Claude Approvals policy files
(.claude/approvals.yml), written against
https://code.claude.com/docs/en/approvals-policy

What it is: low-hanging-fruit checks. It parses the policy, validates the
schema (Approvals refuses files with unknown keys etc.), and flags patterns
that quietly weaken review.

What it is NOT: an evaluator. It does not run classifiers, know who is in a
team, read GitHub branch protection, or model every rule interaction. A clean
run means "none of these known patterns", not "safe".

Also checks classifier definitions (.claude/classifiers/<name>/def.yml), condition grammar,
override order, seat sets, and ways the policy's own permissions can be abused (see ids below).

Each finding is tagged:
  [doc]        the policy reference itself says this is a hazard / is refused
  [heuristic]  my judgment call, tune or ignore

Usage:
  approvals_lint.py .claude/approvals.yml
  approvals_lint.py --repo .                 # root + every subdirectory policy
  approvals_lint.py --repo . --fail-on warn  # stricter CI gate
  approvals_lint.py f.yml --format github    # ::error annotations
  approvals_lint.py f.yml --extra-sensitive infra/prod/main.tf

Exit: 0 ok, 1 findings at/above --fail-on (default: high), 2 usage/IO error.
Needs PyYAML.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys
from dataclasses import dataclass, asdict

try:
    import yaml
except ImportError:
    sys.stderr.write("needs PyYAML: pip install pyyaml\n")
    sys.exit(2)

ERROR, HIGH, WARN, INFO = "ERROR", "HIGH", "WARN", "INFO"
SEV_RANK = {ERROR: 3, HIGH: 2, WARN: 1, INFO: 0}

TOP_KEYS = {"version", "rules", "mode", "nested", "run", "locals"}
RULE_KEYS = {"purpose", "paths", "verdict", "if", "override", "advisory",
             "reuse", "findings", "use", "mode", "nested", "run"}
OVERRIDE_KEYS = {"if", "verdict", "reuse", "findings", "purpose", "use"}
VERDICT_KEYS = {"claude", "seats", "max_age"}
SET_KEYS = {"count", "from"}
CLAUDE_VALUES = {"approves", "comments", "blocks"}
CL_RANK = {"blocks": 3, "comments": 2, "approves": 1}

# (label, concrete sample path, severity if weakly covered)
# HIGH = controls review itself, CI, or executes code on dev machines.
# WARN = prompt-level / agent-config files. Severity split is my judgment.
SENSITIVE = [
    # review machinery: what gets reviewed, and how
    ("approvals policy file", ".claude/approvals.yml", HIGH),
    ("approvals policy file (.yaml spelling)", ".claude/approvals.yaml", HIGH),
    ("a subdirectory policy file", "services/x/.claude/approvals.yml", HIGH),
    ("classifier definitions", ".claude/classifiers/x/def.yml", HIGH),
    ("classifier prompt", ".claude/classifiers/x/prompt.md", HIGH),
    ("REVIEW.md", "REVIEW.md", HIGH),
    ("CODEOWNERS (.github/)", ".github/CODEOWNERS", HIGH),
    ("CODEOWNERS (root)", "CODEOWNERS", HIGH),
    ("CODEOWNERS (docs/)", "docs/CODEOWNERS", HIGH),
    # files that run with the repo's or a developer's privileges
    ("CI workflows", ".github/workflows/ci.yml", HIGH),
    ("CI actions", ".github/actions/x/action.yml", HIGH),
    ("MCP server config", ".mcp.json", HIGH),
    ("Claude settings", ".claude/settings.json", HIGH),
    ("Claude hooks", ".claude/hooks/pre.sh", HIGH),
    ("devcontainer config", ".devcontainer/devcontainer.json", HIGH),
    ("husky git hooks", ".husky/pre-commit", HIGH),
    ("pre-commit config", ".pre-commit-config.yaml", HIGH),
    ("npm registry config", ".npmrc", HIGH),
    ("submodule config", ".gitmodules", HIGH),
    # agent / prompt-level and build config
    ("CLAUDE.md", "CLAUDE.md", WARN),
    ("AGENTS.md", "AGENTS.md", WARN),
    (".claude commands", ".claude/commands/x.md", WARN),
    (".claude agents", ".claude/agents/x.md", WARN),
    (".claude skills", ".claude/skills/x/SKILL.md", WARN),
    ("Copilot instructions", ".github/copilot-instructions.md", WARN),
    ("Cursor rules", ".cursor/rules/x.mdc", WARN),
    ("dependabot config", ".github/dependabot.yml", WARN),
    ("VS Code tasks", ".vscode/tasks.json", WARN),
    ("Makefile", "Makefile", WARN),
    ("Dockerfile", "Dockerfile", WARN),
    ("package.json", "package.json", WARN),
]
GENERIC_SAMPLES = ["src/app/main.py", "README.md", ".config/x.yml", "docs/a/b.md"]
KNOWN_BARE = {"Makefile", "Dockerfile", "CODEOWNERS", "LICENSE", "Jenkinsfile",
              "Procfile", "Gemfile", "Rakefile", "Vagrantfile", "REVIEW.md"}

CLASSIFIER_RE = re.compile(r"(?<![\w/])(?:claude|repo)/[A-Za-z0-9_.\-]+", re.ASCII)
SIZE_FACT_RE = re.compile(r"\b(?:pr|rule)/(?:files_changed|files_added|files_removed|diff_lines)\b", re.ASCII)


# ----------------------------------------------------------------- helpers
@dataclass
class Finding:
    id: str
    sev: str
    file: str
    line: int
    rule: str
    msg: str
    basis: str  # doc | heuristic


def cond_str(c):
    if c is None or c is True:
        return "true"
    if c is False:
        return "false"
    return str(c)


def is_uncond(c):
    return c is None or c is True or (isinstance(c, str) and c.strip().lower() == "true")


def reads_classifier(c):
    return bool(CLASSIFIER_RE.search(cond_str(c)))


def norm_from(v):
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str)]
    return []


def norm_seats(s):
    if isinstance(s, bool) or s is None:
        return None
    if isinstance(s, int):
        return [{"count": s, "from": ["humans"]}]
    if isinstance(s, list):
        out = []
        for it in s:
            if isinstance(it, dict) and isinstance(it.get("count"), int):
                out.append({"count": it["count"], "from": norm_from(it.get("from"))})
        return out
    return None


def admits_claude(frm):
    return any(i in ("bots", "everyone", "bot:claude") for i in frm)


def admits_other_bot(frm):
    return any(i.startswith("bot:") and i != "bot:claude" for i in frm)


def excludes_authors(frm):
    return "!pr/authors" in frm


def metrics(v):
    sets = norm_seats(v.get("seats")) or []
    total = sum(s["count"] for s in sets)
    elig = any(not excludes_authors(s["from"]) for s in sets)
    claude = v.get("claude")
    indep = max(0, total - (1 if elig else 0))
    if claude == "blocks":
        indep = 99
    return {"total": total, "elig": elig, "claude": claude,
            "rank": CL_RANK.get(claude, 2), "indep": indep, "sets": sets}


def lighter(a, b):
    if a["claude"] == "blocks":
        return False
    if b["claude"] == "blocks":
        return True
    return (a["total"] < b["total"] or a["rank"] < b["rank"]
            or (a["elig"] and not b["elig"]))


def variants(rule):
    base = rule.get("verdict") if isinstance(rule.get("verdict"), dict) else {}
    out = [("base", rule.get("if"), dict(base), None)]
    for j, ov in enumerate(rule.get("override") or []):
        if isinstance(ov, dict):
            v = dict(base)
            if isinstance(ov.get("verdict"), dict):
                v.update(ov["verdict"])
            out.append(("override", ov.get("if"), v, j))
    return out


# ------------------------------------------------------------ glob matcher
def _seg_re(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            j = s.find("}", i)
            if j < 0:
                out.append(re.escape(c))
            else:
                out.append("(?:" + "|".join(_seg_re(x) for x in s[i + 1:j].split(",")) + ")")
                i = j
        elif c == "[":
            j = s.find("]", i + 1)
            if j < 0:
                out.append(re.escape(c))
            else:
                body = s[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


_re_cache = {}


def glob_match(pattern, path):
    rx = _re_cache.get(pattern)
    if rx is None:
        segs = pattern.split("/")
        parts = []
        for i, s in enumerate(segs):
            last = i == len(segs) - 1
            if s == "**":
                parts.append(".+" if last else "(?:[^/]+/)*")
            else:
                parts.append(_seg_re(s) + ("" if last else "/"))
        try:
            rx = re.compile("^" + "".join(parts) + "$")
        except re.error:
            rx = re.compile(r"(?!)")
        _re_cache[pattern] = rx
    return bool(rx.match(path))


def rule_matches(rule, path):
    pats = rule.get("paths")
    if not isinstance(pats, list):
        return False
    pos = [p for p in pats if isinstance(p, str) and not p.startswith("!")]
    neg = [p[1:] for p in pats if isinstance(p, str) and p.startswith("!")]
    return any(glob_match(p, path) for p in pos) and not any(glob_match(p, path) for p in neg)


def label(i, r):
    p = r.get("purpose") if isinstance(r, dict) else None
    if isinstance(p, str):
        p = p if len(p) <= 60 else p[:60] + "..."
        return f'rule[{i}] "{p}"'
    return f"rule[{i}]"


# ===================================================================== additions v2
# Abuse-driven + correctness checks. Condition grammar and classifier names come from
# https://code.claude.com/docs/en/approvals-policy , approvals-classifiers , approvals-troubleshooting
KEYWORDS = {"humans", "bots", "everyone", "nobody", "empty"}
FACTS_NUM = {"pr/files_changed", "pr/files_added", "pr/files_removed", "pr/diff_lines",
             "rule/files_changed", "rule/files_added", "rule/files_removed"}
FACTS_LIST = {"pr/authors", "pr/approved_by"}
FACTS_ONE = {"pr/opened_by", "pr/base"}
ATOM_RE = re.compile(r"(?:\b(ANY|ALL)\s+)?([A-Za-z][\w\-]*/[\w\-.]+(?:\([^()]*\))?)\s*(<=|>=|!=|=|<|>)\s*(\[[^\]]*\]|'[^']*'|[^\s()\[\]']+)", re.ASCII)
CLASSIFIER_NAME_RE = re.compile(r"^(?:claude/(?:code_review|diff)|repo/[a-z0-9_]+)$")
ANSWERS = {"claude/code_review": {"pass", "fail", "error", "incomplete"},
           "claude/diff": {"trivial", "same_intent", "different", "error", "incomplete"}}
CR_SEVERITY = {"none", "minimal", "high"}
SEV6 = {"none", "minimal", "low", "medium", "high", "critical"}
PEOPLE_ITEM_RE = re.compile(r"^!?(?:humans|bots|everyone|nobody|pr/authors|pr/opened_by|bot:[\w\-]+|[A-Za-z0-9][A-Za-z0-9\-]*(?:/[A-Za-z0-9_.\-]+)?)$", re.ASCII)
LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]*$")
PEOPLE_WORDS = {"humans", "bots", "everyone", "nobody"}
INVIS = set("­؜᠎​‌‍‎‏‪‫‬‭‮⁠⁡⁢⁣⁤⁦⁧⁨⁩﻿")
NESTED_GUARD_SAMPLES = [("a subdirectory policy file", "pkg/a/.claude/approvals.yml"),
                        ("a subdirectory classifier definition", "pkg/a/.claude/classifiers/c/def.yml")]


def rhs_items(rhs):
    if rhs.startswith("["):
        inner = rhs[1:-1] if rhs.endswith("]") else rhs[1:]
        return [x.strip() for x in inner.split(",") if x.strip()]
    return [rhs]


def item_kind(it):
    if len(it) >= 2 and it[0] == "'" and it[-1] == "'":
        return "quoted"
    if it in KEYWORDS:
        return "kw"
    if it.startswith("@"):
        return "local"
    if it.startswith("bot:"):
        return "bot"
    if it.startswith("!"):
        return "bang"
    if "/" in it:
        return "team"
    return "bare"


def parse_condition(c, locs, allow_finding=False, used=None):
    """Validate a condition string. Returns (issues, atoms); issue = (id, sev, msg, basis)."""
    issues, atoms = [], []
    if c is None or isinstance(c, bool):
        return issues, atoms
    s = str(c)
    if s.strip() in ("true", "false"):
        return issues, atoms

    def bad(sev, msg, basis="doc"):
        issues.append(("C001", sev, msg, basis))

    def local_ok(tok):
        n = tok[1:]
        if n in locs:
            if used is not None:
                used.add(n)
        else:
            bad(ERROR, f"no local named '{tok}': define it under `locals` (a login or a team is written with no @)")

    def check_people(items, fact):
        for it in items:
            k = item_kind(it)
            if k == "local":
                local_ok(it)
            elif k == "bare":
                if fact == "pr/base":
                    bad(WARN, f"branch pattern '{it}' should be in single quotes", "heuristic")
                else:
                    bad(ERROR, f"`{it}` is unquoted: a login goes in single quotes inside a condition ('{it}'); a team (org/team) and a bot (bot:name) take none")
            elif k == "bang":
                bad(ERROR, f"`{it}`: a `!` item takes single quotes around the whole item, as in '{it}'", "heuristic")

    parts, pos = [], 0
    for m in ATOM_RE.finditer(s):
        parts.append(s[pos:m.start()])
        parts.append(" @ ")
        pos = m.end()
        quant, lhs, op, rhs = m.group(1), m.group(2), m.group(3), m.group(4)
        base = lhs.split("(")[0]
        inputs = lhs[len(base):]
        name, _, out = base.partition(".")
        if name in FACTS_NUM:
            if quant:
                bad(WARN, f"`{quant}` goes only before pr/authors or pr/approved_by, not {name}")
            if out or inputs:
                bad(ERROR, f"`{lhs}`: this names no fact and no usable classifier")
            if rhs.startswith("@"):
                local_ok(rhs)
            elif not (re.fullmatch(r"\d+", rhs) or rhs in FACTS_NUM):
                bad(ERROR, f"`{name} {op} {rhs}`: a count is compared with a whole number or another count fact", "heuristic")
        elif name in FACTS_LIST:
            items = rhs_items(rhs)
            if items == ["empty"] and op in ("=", "!="):
                if quant:
                    bad(WARN, f"to test for an empty list write neither ANY nor ALL: `{name} {op} empty`")
            else:
                if not quant:
                    bad(WARN, f"write ANY or ALL before {name}: `{name} {op} {rhs}`")
                check_people(items, name)
        elif name in FACTS_ONE:
            if quant:
                bad(WARN, f"`{quant}` goes only before pr/authors or pr/approved_by, not {name}")
            check_people(rhs_items(rhs), name)
        elif name == "finding/severity":
            if not allow_finding:
                bad(ERROR, "`finding/severity`: this names no fact and no usable classifier here; it is read only in `findings` sets")
            elif rhs not in SEV6:
                bad(WARN, f"`{rhs}` is not a finding severity (none, minimal, low, medium, high, critical)")
        elif not CLASSIFIER_NAME_RE.match(name):
            bad(ERROR, f"`{lhs}`: this names no fact and no usable classifier (a custom one is repo/<name>, lower-case letters, digits and _)")
        else:
            if quant:
                bad(WARN, f"`{quant}` goes only before pr/authors or pr/approved_by, not {name}")
            if name == "claude/code_review":
                for kv in [x for x in inputs.strip("()").split(",") if x.strip()]:
                    k, _, v = kv.partition("=")
                    if k.strip() != "level" or v.strip() not in ("quick", "standard", "deep"):
                        bad(WARN, f"`{kv.strip()}`: Code Review's only input is level=quick|standard|deep")
                if out and out != "severity":
                    bad(WARN, f"`{name}.{out}`: Code Review has no output '{out}' (only .severity)")
            elif name == "claude/diff" and (out or inputs):
                bad(WARN, f"`{lhs}`: claude/diff has no outputs or inputs to select")
            val = rhs.strip("'")
            if name in ANSWERS and not out and val not in ANSWERS[name]:
                bad(WARN, f"`{val}` is not an answer of {name} ({', '.join(sorted(ANSWERS[name]))}); the comparison can never be true")
            if name == "claude/code_review" and out == "severity" and val not in CR_SEVERITY:
                bad(WARN, f"`{val}` is not a Code Review severity (none, minimal, high)")
            atoms.append({"name": name, "out": out, "inputs": inputs, "op": op, "rhs": val, "quant": quant})
    parts.append(s[pos:])
    toks = re.findall(r"[()]|[^\s()]+", "".join(parts))
    clean = True
    for t in toks:
        if t in ("@", "AND", "OR", "(", ")"):
            continue
        clean = False
        if t in ("NOT", "not") or t.startswith("!"):
            bad(ERROR, "a condition has no NOT: write the opposite operator")
        elif t in ("and", "or"):
            bad(ERROR, f"`{t}`: AND and OR are written in capitals", "heuristic")
        else:
            bad(ERROR, f"cannot read `{t}` in this condition: expected `[ANY|ALL] fact-or-classifier operator value`, joined with AND / OR")
    if clean:
        stack, expect, maxd = [set()], True, 0
        err = None
        for t in toks:
            if expect:
                if t == "@":
                    expect = False
                elif t == "(":
                    stack.append(set())
                    maxd = max(maxd, len(stack) - 1)
                else:
                    err = "a condition is missing an operand"
                    break
            else:
                if t in ("AND", "OR"):
                    stack[-1].add(t)
                    expect = True
                elif t == ")":
                    if len(stack) == 1:
                        err = "unbalanced parentheses"
                        break
                    if len(stack.pop()) > 1:
                        bad(WARN, "AND and OR mixed inside one pair of parentheses: use parentheses to mix the two")
                else:
                    err = "a condition is missing AND/OR between two comparisons"
                    break
        if err is None and (expect or len(stack) > 1):
            err = "unbalanced parentheses" if len(stack) > 1 else "a condition ends after AND/OR"
        if err:
            bad(ERROR, err)
        else:
            if len(stack[0]) > 1:
                bad(WARN, "AND and OR mixed at one level: use parentheses to mix the two")
            if maxd > 8:
                bad(ERROR, "more than eight levels of parentheses")
    return issues, atoms


def sample_paths(p):
    q = re.sub(r"\{([^{}]*)\}", lambda m: m.group(1).split(",")[0], p)
    segs0 = q.split("/")
    out = []
    for dirs in ("", "d1/d2"):
        segs = []
        for k, s in enumerate(segs0):
            if s == "**":
                if dirs:
                    segs.append(dirs)
                elif k == len(segs0) - 1:
                    segs.append("f.txt")
                continue
            s = re.sub(r"\[([^\]]+)\]", lambda m: m.group(1).lstrip("!^")[:1], s)
            segs.append(s.replace("*", "x").replace("?", "x"))
        v = "/".join(segs)
        if v not in out:
            out.append(v)
    return out


def scan_chars(text):
    """Trojan-Source style and lookalike hazards. Returns [(id, sev, msg, line, basis)]."""
    inv, ctl, non = {}, {}, {}
    for ln, line in enumerate(text.split("\n"), 1):
        for ch in line:
            o = ord(ch)
            if ch in INVIS:
                inv.setdefault(o, ln)
            elif (o < 32 and ch not in "\t\r") or o == 127:
                ctl.setdefault(o, ln)
            elif o > 127:
                non.setdefault(o, ln)

    def fmt(d):
        items = sorted(d.items())
        s = ", ".join(f"U+{o:04X} (line {l})" for o, l in items[:6])
        return s + (", ..." if len(items) > 6 else "")
    out = []
    if inv:
        out.append(("T001", HIGH, f"invisible or bidirectional-control characters: {fmt(inv)}. They can make the file read differently from how it parses (Trojan Source); remove them", min(inv.values()), "heuristic"))
    if ctl:
        out.append(("T002", HIGH, f"control characters: {fmt(ctl)}", min(ctl.values()), "heuristic"))
    if non:
        out.append(("T003", WARN, f"non-ASCII characters: {fmt(non)}. Harmless in a comment or purpose; in a path, login, team or condition a lookalike character names something other than what it appears to", min(non.values()), "heuristic"))
    return out


def reuse_conds(ru):
    if isinstance(ru, str):
        return [] if ru == "unset" else [ru]
    if isinstance(ru, dict):
        return [v for v in ru.values() if isinstance(v, str) and v != "unset"]
    return []


def seats_reuse_conds(ru):
    if isinstance(ru, str):
        return [] if ru == "unset" else [ru]
    if isinstance(ru, dict) and isinstance(ru.get("seats"), str) and ru["seats"] != "unset":
        return [ru["seats"]]
    return []


def canon(x):
    return json.dumps(x, sort_keys=True)


# ------------------------------------------------------------------ policy
class Policy:
    def __init__(self, path, base_dir, text):
        self.path, self.base_dir, self.text = path, base_dir, text
        self.findings = []
        self.data = None
        self.rules = []
        self.rule_lines = []
        self.top_line = 1
        self.mode = "enforce"
        self.ok = False
        self.bad = set()
        self.shadowed = False
        self.refs = []
        self.used_locals = set()
        self.locs_names = set()

    def add(self, id_, sev, msg, basis="doc", line=None, rule=""):
        self.findings.append(Finding(id_, sev, self.path, line or 0, rule, msg, basis))

    # ---- parse
    def load(self):
        t = self.text
        if len(t.encode()) > 448 * 1024:
            self.add("S006", ERROR, "file is over 448 KiB; Approvals refuses it")
        self.scan_text()
        anchors, aliases, tags = [], [], []
        try:
            for ev in yaml.parse(t, Loader=yaml.SafeLoader):
                if isinstance(ev, yaml.AliasEvent):
                    aliases.append(ev.start_mark.line + 1)
                elif isinstance(ev, (yaml.ScalarEvent, yaml.SequenceStartEvent, yaml.MappingStartEvent)):
                    if ev.anchor:
                        anchors.append(ev.start_mark.line + 1)
                    if ev.tag:
                        tags.append((ev.start_mark.line + 1, ev.tag))
        except yaml.YAMLError as e:
            self.add("S001", ERROR, f"YAML parse error: {str(e).splitlines()[0]}",
                     line=getattr(getattr(e, "problem_mark", None), "line", -1) + 1)
            return
        if anchors:
            self.add("S003", WARN, f"anchors used ({len(anchors)}); Approvals warns on these. Use `locals` instead",
                     line=anchors[0])
        if aliases:
            self.add("S003", WARN, f"aliases used ({len(aliases)}); Approvals warns on these. Use `locals` instead",
                     line=aliases[0])
        if tags:
            self.add("S003", WARN,
                     f"explicit YAML tags ({len(tags)}, first: {tags[0][1]!r}). Often an unquoted `!` item "
                     "(must be double-quoted) or a `!!` tag; Approvals refuses the first and warns on the second",
                     line=tags[0][0])
        try:
            nodes = list(yaml.compose_all(t, Loader=yaml.SafeLoader))
            docs = list(yaml.safe_load_all(t))
        except yaml.YAMLError as e:
            self.add("S001", ERROR, f"YAML error: {str(e).splitlines()[0]}")
            return
        if len(docs) != 1:
            self.add("S002", ERROR, f"{len(docs)} YAML documents; Approvals refuses anything but exactly one")
            if not docs:
                return
        if not isinstance(docs[0], dict):
            self.add("S001", ERROR, "top level must be a map")
            return
        self.data = docs[0]
        root = nodes[0]
        dups, seen = [], set()

        def walk(n):
            if id(n) in seen:
                return
            seen.add(id(n))
            if isinstance(n, yaml.MappingNode):
                keys = set()
                for k, v in n.value:
                    kv = getattr(k, "value", None)
                    if kv in keys:
                        dups.append((kv, k.start_mark.line + 1))
                    keys.add(kv)
                    walk(v)
            elif isinstance(n, yaml.SequenceNode):
                for x in n.value:
                    walk(x)
        walk(root)
        for k, ln in dups:
            self.add("S004", WARN,
                     f"duplicate key '{k}': PyYAML keeps the last one, a reviewer reading top-down sees the first. "
                     "Unknown how Approvals resolves it; remove the ambiguity", "heuristic", line=ln)
        if isinstance(root, yaml.MappingNode):
            for k, v in root.value:
                if getattr(k, "value", None) == "rules" and isinstance(v, yaml.SequenceNode):
                    self.rule_lines = [x.start_mark.line + 1 for x in v.value]
        self.ok = True

    # ---- locals / use
    def expand(self):
        d = self.data
        locs = d.get("locals") if isinstance(d.get("locals"), dict) else {}
        self.locs_names = set(locs)
        if len(locs) > 512:
            self.add("S006", ERROR, "more than 512 locals")

        def sub(v, depth=0):
            if depth > 8:
                return v
            if isinstance(v, str) and re.fullmatch(r"@[A-Za-z0-9_\-]+", v):
                if v[1:] in locs:
                    self.used_locals.add(v[1:])
                    return sub(copy.deepcopy(locs[v[1:]]), depth + 1)
                self.add("S005", ERROR, f"unknown local {v}")
                return v
            if isinstance(v, list):
                out = []
                for x in v:
                    r = sub(x, depth)
                    if isinstance(x, str) and x.startswith("@") and isinstance(r, list):
                        out.extend(r)
                    else:
                        out.append(r)
                return out
            if isinstance(v, dict):
                return {k: (x if k == "use" else sub(x, depth)) for k, x in v.items()}
            return v

        def apply_use(obj):
            uses = obj.pop("use", None)
            if uses is None:
                return obj
            if not isinstance(uses, list) or len(uses) > 8:
                self.add("S005", ERROR, "`use` must be a list of at most 8 \"@name\" items")
                return obj
            for u in uses:
                if isinstance(u, str) and u.startswith("@") and isinstance(locs.get(u[1:]), dict):
                    self.used_locals.add(u[1:])
                    for k, val in copy.deepcopy(locs[u[1:]]).items():
                        if k not in obj:
                            obj[k] = val
                        elif k in ("verdict", "findings", "reuse") and isinstance(obj[k], dict) and isinstance(val, dict):
                            for kk, vv in val.items():
                                obj[k].setdefault(kk, vv)
                else:
                    self.add("S005", ERROR, f"`use` item {u!r} is not a known map-valued local")
            return obj

        rules = d.get("rules")
        if not isinstance(rules, list):
            return
        out = []
        for r in rules:
            if not isinstance(r, dict):
                out.append(r)
                continue
            r = sub(r)
            r = apply_use(r)
            if isinstance(r.get("override"), list):
                r["override"] = [apply_use(o) if isinstance(o, dict) else o for o in r["override"]]
            out.append(sub(r))
        self.rules = out
        self.data = dict(d)

    # ---- schema
    def unknown(self, obj, allowed, where, line, rule=""):
        for k in obj:
            if k not in allowed:
                self.add("S005", ERROR, f"unknown key '{k}' in {where}; Approvals refuses the file",
                         line=line, rule=rule)

    def validate(self):
        d = self.data
        self.unknown(d, TOP_KEYS, "top level", 1)
        v = d.get("version")
        if v != 1 or isinstance(v, bool):
            self.add("S005", ERROR, "`version` must be the bare number 1")
        for key, allowed in (("mode", {"enforce", "observe"}), ("nested", {"overwrite", "inherit"}),
                             ("run", {"sequential", "parallel"})):
            if key in d and d[key] not in allowed:
                self.add("S005", ERROR, f"top-level `{key}` must be one of {sorted(allowed)}")
        self.mode = d.get("mode", "enforce") if d.get("mode") in ("enforce", "observe") else "enforce"
        if not isinstance(d.get("rules"), list) or not d.get("rules"):
            self.add("S005", ERROR, "`rules` is required and must be a non-empty list")
            return
        if len(self.rules) > 512:
            self.add("S006", ERROR, "more than 512 rules")
        total_ov = 0
        self.bad = set()
        for i, r in enumerate(self.rules):
            ln = self.rule_lines[i] if i < len(self.rule_lines) else 0
            lab = label(i, r)
            if not isinstance(r, dict):
                self.add("S005", ERROR, "rule is not a map", line=ln, rule=lab)
                self.bad.add(i)
                continue
            n0 = len(self.findings)
            self.unknown(r, RULE_KEYS, "rule", ln, lab)
            p = r.get("purpose")
            if not isinstance(p, str) or "\n" in p.strip():
                self.add("S005", ERROR, "`purpose` is required: one line of text", line=ln, rule=lab)
            elif len(p) > 1000:
                self.add("S006", ERROR, "`purpose` over 1000 chars", line=ln, rule=lab)
            pats = r.get("paths")
            if not isinstance(pats, list) or not pats or not all(isinstance(x, str) for x in pats):
                self.add("S005", ERROR, "`paths` must be a non-empty list of strings", line=ln, rule=lab)
            elif len([x for x in pats if not x.startswith("!")]) > 256:
                self.add("S006", ERROR, "more than 256 patterns in a rule", line=ln, rule=lab)
            if not any(k in r for k in ("verdict", "advisory", "findings", "reuse")):
                self.add("S005", ERROR, "rule needs at least one of verdict, advisory, findings, reuse", line=ln, rule=lab)
            for key, allowed in (("mode", {"enforce", "observe"}), ("nested", {"overwrite", "inherit"}),
                                 ("run", {"sequential", "parallel"})):
                if key in r and r[key] not in allowed:
                    self.add("S005", ERROR, f"`{key}` must be one of {sorted(allowed)}", line=ln, rule=lab)
            if "if" in r:
                self.check_cond(r["if"], ln, lab)
            if "verdict" in r:
                self.check_verdict(r["verdict"], ln, lab)
            ovs = r.get("override", [])
            if "override" in r and not isinstance(ovs, list):
                self.add("S005", ERROR, "`override` must be a list", line=ln, rule=lab)
                ovs = []
            if len(ovs) > 16:
                self.add("S006", ERROR, "more than 16 overrides in a rule", line=ln, rule=lab)
            total_ov += len(ovs)
            for ov in ovs:
                if not isinstance(ov, dict):
                    self.add("S005", ERROR, "override is not a map", line=ln, rule=lab)
                    continue
                self.unknown(ov, OVERRIDE_KEYS, "override", ln, lab)
                if "if" not in ov:
                    self.add("S005", ERROR, "override needs an `if`", line=ln, rule=lab)
                else:
                    self.check_cond(ov["if"], ln, lab)
                if not any(k in ov for k in ("verdict", "reuse", "findings")):
                    self.add("S005", ERROR, "override needs at least one of verdict, reuse, findings", line=ln, rule=lab)
                if "verdict" in ov:
                    self.check_verdict(ov["verdict"], ln, lab, partial=True)
            if len(self.findings) > n0 and any(f.sev == ERROR and f.id == "S005" for f in self.findings[n0:]):
                self.bad.add(i)
        if total_ov > 128:
            self.add("S006", ERROR, "more than 128 overrides in the file")

    def check_cond(self, c, ln, lab):
        if isinstance(c, bool):
            return
        if not isinstance(c, str):
            self.add("S005", ERROR, "`if` must be true, false or a double-quoted string", line=ln, rule=lab)
        elif len(c) > 4096:
            self.add("S006", ERROR, "condition over 4096 chars", line=ln, rule=lab)

    def check_verdict(self, v, ln, lab, partial=False):
        if not isinstance(v, dict):
            self.add("S005", ERROR, "`verdict` must be a map", line=ln, rule=lab)
            return
        self.unknown(v, VERDICT_KEYS, "verdict", ln)
        c = v.get("claude")
        if c is not None and c not in CLAUDE_VALUES:
            self.add("S005", ERROR, f"verdict.claude must be one of {sorted(CLAUDE_VALUES)}", line=ln, rule=lab)
        if not partial:
            if c is None:
                self.add("S005", ERROR, "verdict needs `claude`", line=ln, rule=lab)
            if c != "blocks" and "seats" not in v:
                self.add("S005", ERROR, "verdict needs `seats` unless claude is `blocks`", line=ln, rule=lab)
        if c == "blocks" and "seats" in v:
            self.add("S005", ERROR, "`seats` is refused beside `blocks`", line=ln, rule=lab)
        s = v.get("seats")
        if isinstance(s, bool) or (s is not None and not isinstance(s, (int, list))):
            self.add("S005", ERROR, "`seats` must be a number or a list of sets", line=ln, rule=lab)
        elif isinstance(s, int) and not 0 <= s <= 16:
            self.add("S005", ERROR, "`seats` number must be 0..16", line=ln, rule=lab)
        elif isinstance(s, list):
            if len(s) > 8:
                self.add("S006", ERROR, "more than 8 sets in `seats`", line=ln, rule=lab)
            for st in s:
                if not isinstance(st, dict) or "count" not in st or "from" not in st:
                    self.add("S005", ERROR, "each seats set needs `count` and `from`", line=ln, rule=lab)
                    continue
                self.unknown(st, SET_KEYS, "seats set", ln)
                if not isinstance(st["count"], int) or isinstance(st["count"], bool) or not 1 <= st["count"] <= 16:
                    self.add("S005", ERROR, "set `count` must be 1..16", line=ln, rule=lab)
        ma = v.get("max_age")
        if ma is not None:
            m = re.fullmatch(r"(\d+)([smhd])", str(ma))
            if not m:
                self.add("S005", ERROR, "`max_age` must be a whole number plus s/m/h/d", line=ln, rule=lab)
            else:
                secs = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
                if not 60 <= secs <= 83 * 86400:
                    self.add("S005", ERROR, "`max_age` must be between 1m and 83d", line=ln, rule=lab)

    # ---- semantic checks, per rule
    def check_rules(self):
        for i, r in enumerate(self.rules):
            if i in self.bad or not isinstance(r, dict):
                continue
            self.check_rule(i, r)
            self.check_rule_extra(i, r)

    def check_rule(self, i, r):
        ln = self.rule_lines[i] if i < len(self.rule_lines) else 0
        lab = label(i, r)
        add = lambda id_, sev, msg, basis="doc": self.add(id_, sev, msg, basis, ln, lab)
        rmode = r.get("mode", self.mode)
        rif = r.get("if")

        if rmode == "observe" and self.mode != "observe":
            add("P001", WARN, "rule is in observe mode: it neither applies nor covers any file, so it enforces nothing")
        if rif is False or (isinstance(rif, str) and rif.strip().lower() == "false"):
            add("P005", WARN, "`if: false`: rule never applies (dead rule)", "heuristic")
        if "verdict" not in r:
            add("P006", INFO, "no `verdict`: this rule asks nobody and covers no file (advisory/findings only)")
        self.check_paths(r, add)

        if "verdict" not in r or not isinstance(r["verdict"], dict):
            return
        base_m = metrics(r["verdict"])
        any_lightening_gated = False
        for kind, cond, v, j in variants(r):
            m = metrics(v)
            tag = "base verdict" if kind == "base" else f"override[{j}]"
            full_reads = reads_classifier(rif) or reads_classifier(cond)
            cs = cond_str(cond)

            if m["total"] == 0 and v.get("claude") in ("approves", "comments"):
                add("V001", WARN, f"{tag}: seats 0, so this rule asks no person to approve")

            for s in m["sets"]:
                if admits_claude(s["from"]):
                    if v.get("claude") == "approves":
                        add("V002", HIGH,
                            f"{tag}: seat set from {s['from']} admits Claude and verdict is `approves`. If every rule "
                            "that applies says approves, that seat counts as filled before Claude approves: the check "
                            "can pass with no person")
                    else:
                        add("V002", WARN,
                            f"{tag}: seat set from {s['from']} admits bots; a bot can fill the seat on a PR it opened")
                elif admits_other_bot(s["from"]):
                    add("V002", WARN,
                        f"{tag}: seat set from {s['from']} admits a bot; it can fill the seat on a PR it opened")

            if v.get("claude") == "approves" and not full_reads:
                sev = HIGH if (m["indep"] == 0 or any(admits_claude(s["from"]) for s in m["sets"])) else WARN
                add("V003", sev,
                    f"{tag}: Claude `approves` but nothing here reads a classifier. `approves` starts no review, so "
                    "Claude can approve a change nobody (human or model) read"
                    + ("; with seats this low that is the only gate" if sev == HIGH else ""))

            if kind == "override":
                is_light = lighter(m, base_m)
                is_strict = lighter(base_m, m) and not is_light
                if is_light:
                    if re.search(r"\bANY\s+pr/authors\b", cs):
                        add("V004", HIGH,
                            f"{tag} lowers the bar under `ANY pr/authors`: one listed author relaxes the rule for "
                            "everyone else's commits on the PR. Use ALL for conditions that lighten")
                    if SIZE_FACT_RE.search(cs) and not reads_classifier(cs):
                        add("V005", WARN,
                            f"{tag} lowers the bar on diff/file-count size alone. Small is not safe (one-line auth or "
                            "config change) and PRs can be split", "heuristic")
                    if re.search(r"!=\s*(?!empty\b)\S", cs):
                        add("V005", WARN,
                            f"{tag} lowers the bar on a `!=` match: true for every value you did not think of, "
                            "including odd/unknown classifier answers. Prefer a positive `=` match", "heuristic")
                    if reads_classifier(cs):
                        any_lightening_gated = True
                elif is_strict and re.search(r"\bALL\s+pr/authors\b", cs):
                    add("V004", WARN,
                        f"{tag} tightens under `ALL pr/authors`: one unlisted author switches it off. "
                        "Use ANY for conditions that tighten")

        self.check_reuse(r, add)
        self.check_findings(r, add, any_lightening_gated)

    def check_paths(self, r, add):
        pats = [p for p in r.get("paths", []) if isinstance(p, str)]
        pos = [p for p in pats if not p.startswith("!")]
        if pats and not pos:
            add("P003", ERROR, "`paths` has only `!` items; a rule needs at least one positive pattern")
        for p in pos:
            if p.endswith("/"):
                add("P003", ERROR, f"path '{p}' ends in '/': Approvals refuses it (write '{p}**')")
            if any(seg != "**" and "**" in seg for seg in p.split("/")):
                add("P003", ERROR, f"path '{p}': `**` must be a whole segment")
            if p.startswith(("/", "./", "../")):
                add("P003", WARN,
                    f"path '{p}' starts with '/', './' or '../'; paths are written relative to the folder that holds "
                    ".claude, so this likely never matches", "heuristic")
            if not re.search(r"[*?{\[]", p) and not p.endswith("/"):
                last = p.rstrip("/").split("/")[-1]
                if "." not in last and last not in KNOWN_BARE:
                    add("P003", WARN,
                        f"path '{p}' has no wildcard and no extension. A bare name matches only a file with that exact "
                        f"name, not the folder's contents. If it is a directory write '{p}/**'")
            elif "/" not in p and re.fullmatch(r"\*\.[\w.]+", p):
                add("P003", WARN,
                    f"path '{p}' matches only the top level. For any depth write '**/{p}'; as is, nested files escape this rule")

    def check_reuse(self, r, add):
        sources = [("rule", r.get("reuse"), r.get("verdict"), r.get("if"))]
        for j, ov in enumerate(r.get("override") or []):
            if isinstance(ov, dict) and "reuse" in ov:
                v = dict(r.get("verdict") or {})
                if isinstance(ov.get("verdict"), dict):
                    v.update(ov["verdict"])
                sources.append((f"override[{j}]", ov["reuse"], v, ov.get("if")))
        for where, ru, verdict, _ in sources:
            if ru is None or ru is False or ru == "unset":
                continue
            forms = []
            if isinstance(ru, (str, bool)):
                forms = [("both", ru)]
            elif isinstance(ru, dict):
                forms = list(ru.items())
            keeps_seats = False
            for kind, cond in forms:
                if cond is False or cond == "unset":
                    continue
                if kind in ("both", "seats"):
                    keeps_seats = True
                if cond is True or (isinstance(cond, str) and cond.strip().lower() == "true"):
                    add("V006", HIGH,
                        f"{where} reuse ({kind}) is unconditional `true`: approvals survive any later push, "
                        "including one that swaps in different code after approval", "heuristic")
                elif isinstance(cond, str) and kind in ("both", "seats") and "claude/diff" not in cond:
                    add("V006", WARN,
                        f"{where} reuse keeps people's approvals without reading claude/diff; nothing checks the new "
                        "push is the same intent as what they approved", "heuristic")
            if keeps_seats and isinstance(verdict, dict):
                for s in metrics(verdict)["sets"]:
                    if not excludes_authors(s["from"]):
                        add("V006", WARN,
                            f"{where} reuse keeps seats and a set from {s['from']} does not exclude \"!pr/authors\": "
                            "earlier authors keep counting, so with `seats: 2` two authors can fill it with nobody approving")
                        break

    def check_findings(self, r, add, coupled_gate):
        blocks = [("rule", r.get("findings"))]
        for j, ov in enumerate(r.get("override") or []):
            if isinstance(ov, dict) and "findings" in ov:
                blocks.append((f"override[{j}]", ov["findings"]))
        for where, f in blocks:
            if not isinstance(f, dict):
                continue
            lists = []

            def collect(x):
                if isinstance(x, str):
                    lists.append([x])
                elif isinstance(x, list):
                    if x and all(isinstance(i, dict) for i in x):
                        for i in x:
                            collect(i.get("from"))
                    else:
                        lists.append([i for i in x if isinstance(i, str)])
                elif isinstance(x, dict):
                    for i in x.values():
                        collect(i)
            collect(f.get("resolution"))
            for frm in lists:
                if frm == ["nobody"] or excludes_authors(frm):
                    continue
                broad = any(i in ("humans", "everyone", "bots", "pr/authors", "pr/opened_by") for i in frm)
                if broad:
                    sev = HIGH if coupled_gate else WARN
                    add("V007", sev,
                        f"{where} findings.resolution {frm} lets the PR's author close findings. Closing changes no "
                        "code, yet it can turn a failed Code Review into `pass`"
                        + (" and this rule lowers the bar when a classifier passes" if coupled_gate else ""))
                elif coupled_gate:
                    add("V007", WARN,
                        f"{where} findings.resolution {frm} does not exclude \"!pr/authors\" and this rule lowers the "
                        "bar on a classifier pass; if the author is on that list they can close their own findings",
                        "heuristic")
                else:
                    add("V007", INFO,
                        f"{where} findings.resolution {frm} does not exclude \"!pr/authors\": if the PR's author is on that list they can close their own findings",
                        "heuristic")

    # ---- whole-file checks
    def rule_pairs(self):
        return [(self, r) for i, r in enumerate(self.rules) if i not in self.bad and isinstance(r, dict)]

    def check_file_level(self):
        if self.mode == "observe":
            self.add("P001", WARN,
                     "file is in `mode: observe`: the check reports what rules WOULD decide and enforces nothing "
                     "(fine for rollout; track when it flips)", line=self.top_line)
        # `if` rules need an unconditional sibling
        for i, r in enumerate(self.rules):
            if i in self.bad or not isinstance(r, dict) or is_uncond(r.get("if")) or not r.get("verdict"):
                continue
            if not self.sibling_covers(i, r):
                ln = self.rule_lines[i] if i < len(self.rule_lines) else 0
                self.add("P004", WARN,
                         "rule has an `if` but no other rule with no `if` on the same paths. While the `if` is false "
                         "the check fails with 'No rule applies' (fails closed, but it will block PRs)",
                         line=ln, rule=label(i, r))
        # generic coverage
        unc = [] if self.base_dir else [p for p in GENERIC_SAMPLES if self.analyze(self.rule_pairs(), p) is None]
        if unc:
            self.add("P002", WARN,
                     "no enforcing rule covers e.g. " + ", ".join(unc) + ". Nobody is asked to review uncovered files "
                     "and Claude won't approve. Add a catch-all `paths: [\"**\"]` rule with no `if`",
                     line=self.top_line)
        # sensitive paths
        if not self.base_dir:
            self.check_sensitive(self.rule_pairs(), self.sensitive_list(), "X001")
        # humans note
        if any(m for _, r in self.rule_pairs()
               for _, _, v, _ in variants(r)
               for m in [s for s in metrics(v)["sets"] if "humans" in s["from"] or "everyone" in s["from"]]):
            self.add("V008", INFO,
                     "`humans` counts machine users (service accounts that scripts/agents drive) as people. If you have "
                     "such accounts, exclude them (e.g. [humans, \"!acme-ci\"]) in sets that guard sensitive paths",
                     line=self.top_line)

    def sibling_covers(self, i, r):
        pos = {p for p in r["paths"] if not p.startswith("!")}
        neg = {p for p in r["paths"] if p.startswith("!")}
        for j, o in enumerate(self.rules):
            if j == i or j in self.bad or not isinstance(o, dict):
                continue
            if not o.get("verdict") or o.get("mode", "enforce") != "enforce" or not is_uncond(o.get("if")):
                continue
            opos = {p for p in o["paths"] if not p.startswith("!")}
            oneg = {p for p in o["paths"] if p.startswith("!")}
            if ("**" in opos and not oneg) or (opos >= pos and oneg <= neg):
                return True
        return False

    def sensitive_list(self):
        return SENSITIVE + [(f"extra: {p}", p, WARN) for p in EXTRA_SENSITIVE]

    @staticmethod
    def analyze(pairs, path):
        matching = []
        for pf, r in pairs:
            # file-level `mode: observe` is assumed to flip to enforce: we analyze the policy you
            # intend to run (P001 already says nothing is enforced today). Rule-level observe stays inert.
            if r.get("mode", "enforce") != "enforce" or not isinstance(r.get("verdict"), dict):
                continue
            if pf.base_dir:
                if not path.startswith(pf.base_dir + "/"):
                    continue
                rel = path[len(pf.base_dir) + 1:]
            else:
                rel = path
            if rule_matches(r, rel):
                matching.append((pf, r))
        if not matching:
            return None
        uncond = [(pf, r) for pf, r in matching if is_uncond(r.get("if"))]
        if not uncond:
            return {"indep": None, "via": None}
        worst, via = -1, None
        for pf, r in uncond:
            lightest = min(((metrics(v)["indep"], k, j) for k, _, v, j in variants(r)), key=lambda x: x[0])
            if lightest[0] > worst:
                worst = lightest[0]
                where = "base verdict" if lightest[1] == "base" else f"override[{lightest[2]}]"
                via = f"{where} of {label(r.get('_i', '?'), r) if '_i' in r else '"' + str(r.get('purpose', '?'))[:60] + '"'}"
        return {"indep": worst, "via": via}

    def check_sensitive(self, pairs, samples, rid, where=""):
        groups = {}
        for lab, path, sev in samples:
            res = self.analyze(pairs, path)
            if res is None:
                groups.setdefault(("uncovered", None, sev), []).append(lab)
            elif res["indep"] == 0:
                groups.setdefault(("author", res["via"], sev), []).append(lab)
        for (kind, via, sev), labs in groups.items():
            if kind == "uncovered":
                msg = (f"{where}no enforcing rule covers: {', '.join(labs)}. Nobody is asked to review them. Only "
                       "built-in protected files (policy, classifiers, REVIEW.md, CODEOWNERS, symlinks, submodules, "
                       ".gitattributes) get a person at all, and that person can be the PR's author. The doc says not "
                       "to rely on anything else being protected")
            else:
                msg = (f"{where}worst case, the PR's author alone satisfies the rules for: {', '.join(labs)} "
                       f"(lightest path: {via}). Seats minus the author's own seat is 0. Add an independent seat "
                       "(e.g. [humans, \"!pr/authors\"]) or a dedicated stricter rule")
            self.add(rid, sev, msg, line=self.top_line)


# ------------------------------------------------------------ Policy: v2 methods (attached)
def _scan_text(self):
    for id_, sev, msg, ln, basis in scan_chars(self.text):
        self.add(id_, sev, msg, basis, line=ln)


def _check_rule_extra(self, i, r):
    ln = self.rule_lines[i] if i < len(self.rule_lines) else 0
    lab = label(i, r)

    def add(id_, sev, msg, basis="doc"):
        self.add(id_, sev, msg, basis, ln, lab)

    def run(c, where, ref_where, allow_finding=False):
        issues, atoms = parse_condition(c, self.locs_names, allow_finding, self.used_locals)
        for id_, sev, msg, basis in issues:
            add(id_, sev, f"{where}: {msg}", basis)
        for a in atoms:
            if a["name"].startswith("repo/"):
                self.refs.append({**a, "where": ref_where, "rule": i, "line": ln, "label": lab})
        return atoms

    ovs = r.get("override") if isinstance(r.get("override"), list) else []
    if "if" in r:
        run(r["if"], "rule `if`", "if")
    ov_atoms = []
    for j, ov in enumerate(ovs):
        if isinstance(ov, dict) and "if" in ov:
            ov_atoms.append((j, run(ov["if"], f"override[{j}] `if`", "override")))
    reuse_blocks = [("rule", r.get("reuse"))] + [(f"override[{j}]", ov.get("reuse")) for j, ov in enumerate(ovs) if isinstance(ov, dict) and "reuse" in ov]
    for where, ru in reuse_blocks:
        for cond in reuse_conds(ru):
            run(cond, f"{where} reuse", "reuse")
        for cond in seats_reuse_conds(ru):
            names = {x.split(".")[0] for x in CLASSIFIER_RE.findall(cond)}
            if names == {"claude/diff"}:
                add("V010", WARN, f"{where} reuse keeps people's approvals on a `claude/diff` condition alone. The doc notes this can keep approvals GitHub dismissed and ones given before a force-push; add `claude/code_review = pass` or another classifier condition")
    fblocks = [("rule", r.get("findings"))] + [(f"override[{j}]", ov.get("findings")) for j, ov in enumerate(ovs) if isinstance(ov, dict) and "findings" in ov]
    for where, f in fblocks:
        res = f.get("resolution") if isinstance(f, dict) else None
        if isinstance(res, list) and res and all(isinstance(x, dict) for x in res):
            for k, st in enumerate(res):
                if "if" in st:
                    run(st["if"], f"{where} findings set[{k}] `if`", "findings", True)
            if "if" in res[-1]:
                add("C005", WARN, f"{where} findings.resolution: the last set has an `if`; end with a set that has none, or a finding no set matches can be closed by nobody")

    adv = r.get("advisory")
    if adv is not None:
        if not isinstance(adv, list):
            add("C001", ERROR, "`advisory` must be a list of classifier names or calls")
        else:
            for it in adv:
                base = str(it).split("(")[0].strip() if isinstance(it, str) else ""
                if not CLASSIFIER_NAME_RE.match(base):
                    add("C001", ERROR, f"advisory entry {json.dumps(it)}: this names no usable classifier")
                elif base.startswith("repo/"):
                    self.refs.append({"name": base, "out": "", "inputs": "", "op": "", "rhs": "", "quant": None,
                                      "where": "advisory", "rule": i, "line": ln, "label": lab})
            if "verdict" not in r:
                add("C005", WARN, "`advisory` is in a rule with no `verdict`; list advisory classifiers in a rule that has one")

    # overrides: first true override applies
    seen, always = {}, None
    for j, ov in enumerate(ovs):
        if not isinstance(ov, dict):
            continue
        c = ov.get("if")
        cs = re.sub(r"\s+", " ", cond_str(c)).strip()
        if always is not None:
            add("C002", WARN, f"override[{j}] can never fire: override[{always}] above has an always-true `if` and the first true override applies")
        elif cs in seen:
            add("C002", WARN, f"override[{j}] repeats the `if` of override[{seen[cs]}]; the first true override applies, so this one never fires")
        else:
            seen[cs] = j
            if cs.lower() == "false":
                add("C002", WARN, f"override[{j}] has `if: false` and never fires")
        if always is None and is_uncond(c):
            always = j
    for idx, (j, atoms) in enumerate(ov_atoms):
        for a in atoms:
            if a["rhs"] in ("error", "incomplete"):
                earlier = [b for _, ats in ov_atoms[:idx] for b in ats if b["name"] == a["name"] and b["rhs"] not in ("error", "incomplete")]
                if earlier:
                    add("C002", WARN, f"override[{j}] reads {a['name']} = {a['rhs']} but an override above reads the same classifier's answer; when a run gives no answer, reading stops at that earlier override, so this one is never reached. Put it above")
                    break
    base = r.get("verdict") if isinstance(r.get("verdict"), dict) else None
    if base is not None:
        for j, ov in enumerate(ovs):
            if isinstance(ov, dict) and isinstance(ov.get("verdict"), dict) and "reuse" not in ov and "findings" not in ov:
                if canon({**base, **ov["verdict"]}) == canon(base):
                    add("C002", INFO, f"override[{j}] changes nothing: its verdict equals the rule's own")

    # seat sets
    sets_total_teams = {}
    for tag, v in [("base verdict", base)] + [(f"override[{j}]", ov.get("verdict")) for j, ov in enumerate(ovs) if isinstance(ov, dict)]:
        if not isinstance(v, dict) or not isinstance(v.get("seats"), list):
            continue
        teams_all = 0
        for st in v["seats"]:
            if not isinstance(st, dict) or "from" not in st:
                continue
            raw = st["from"]
            items = norm_from(raw)
            if isinstance(raw, list) and "everyone" in raw:
                add("C003", ERROR, f"{tag}: `everyone` is written alone, with no brackets")
            if "nobody" in items:
                add("C003", ERROR, f"{tag}: `nobody` is for `findings` only, not for `seats`")
            for it in items:
                if not PEOPLE_ITEM_RE.match(it):
                    add("C003", WARN, f"{tag}: unrecognised people item {json.dumps(it)}", "heuristic")
            pos = [x for x in items if not x.startswith("!")]
            neg = [x[1:] for x in items if x.startswith("!")]
            if items and not pos:
                add("C003", ERROR, f"{tag}: a `!` item goes beside an item with no `!`", "heuristic")
            teams = [x for x in pos if "/" in x and not x.startswith("pr/")]
            teams_all += len(teams)
            if len(teams) > 10:
                add("C003", ERROR, f"{tag}: more than 10 teams in one list")
            named = [x for x in pos if x not in PEOPLE_WORDS and not x.startswith(("pr/", "bot:")) and "/" not in x]
            if pos and len(named) == len(pos):
                cap = len({x for x in named if x not in neg})
                count = st.get("count")
                if isinstance(count, int) and not isinstance(count, bool):
                    if count > cap:
                        add("C003", ERROR, f"{tag}: needs {count} approvals from only {cap} named account(s); the seat can never be filled", "heuristic")
                    elif cap <= count and "pr/authors" in neg:
                        add("C003", WARN, f"{tag}: excludes authors but names only {cap} account(s) for {count} seat(s); name at least one more than `count` or an author's own PR waits")
        if teams_all > 10:
            add("C003", ERROR, f"{tag}: more than 10 teams across the sets of one `seats`")

    rrun = r.get("run", self.data.get("run", "sequential"))
    if rrun == "parallel" and any(rf["rule"] == i for rf in self.refs):
        add("C008", WARN, "`run: parallel` can start runs of this rule's custom classifiers that no verdict needed; every run is billed")


def _check_file_extras(self):
    if self.path.endswith(".yaml"):
        self.add("P008", WARN, "this policy is `.yaml`: Approvals reads it only while no `.claude/approvals.yml` exists. Anyone who adds a `.yml` replaces the whole policy, so make sure the rule covering policy files matches both spellings", "doc", self.top_line)
    unused = sorted(self.locs_names - self.used_locals)
    if unused:
        self.add("C007", INFO, "unused locals: " + ", ".join(unused), "heuristic", self.top_line)
    self.check_mixed_reuse()
    if not self.base_dir and not self.shadowed:
        self.check_guard()
        self.check_nested_gap()


def _check_mixed_reuse(self):
    pairs = [(i, r) for i, r in enumerate(self.rules) if i not in self.bad and isinstance(r, dict)
             and isinstance(r.get("verdict"), dict) and r.get("mode", "enforce") == "enforce"]

    def has(r):
        ru = r.get("reuse")
        return ru is not None and ru is not False and ru != "unset"
    reported = set()
    for a, ra in pairs:
        for p in [x for x in ra["paths"] if isinstance(x, str) and not x.startswith("!")]:
            for smp in sample_paths(p):
                if not rule_matches(ra, smp):
                    continue
                for b, rb in pairs:
                    if a == b or not rule_matches(rb, smp) or has(ra) == has(rb):
                        continue
                    i, j = (a, b) if has(ra) else (b, a)
                    if (i, j) in reported:
                        continue
                    reported.add((i, j))
                    self.add("C004", WARN,
                             f"`reuse` is set here but not on {label(j, self.rules[j])}, which also matches e.g. '{smp}'. Write `reuse` on every rule that matches the files, or approvals are not kept the way you expect",
                             "doc", self.rule_lines[i] if i < len(self.rule_lines) else 0, label(i, self.rules[i]))


def _check_guard(self):
    pairs = [(i, r) for i, r in enumerate(self.rules) if i not in self.bad and isinstance(r, dict) and isinstance(r.get("verdict"), dict)]
    agg = {}
    exclusions = [False]

    def put(id_, sev, idx, msg, lab):
        agg.setdefault((id_, sev, idx, msg), []).append(lab)
    for lab, path, sev in self.sensitive_list():
        matching = [(i, r) for i, r in pairs if rule_matches(r, path)]
        enforce = [(i, r) for i, r in matching if r.get("mode", "enforce") == "enforce"]
        for i, r in matching:
            if r.get("mode", "enforce") == "observe":
                put("P007", HIGH if sev == HIGH else WARN, i, "this rule is in `mode: observe`, so it neither applies nor covers the file: it enforces nothing here", lab)
        unc = [(i, r) for i, r in enforce if is_uncond(r.get("if"))]
        if unc:
            a_ = max(min(metrics(v)["indep"] for _, _, v, _ in variants(r)) for _, r in unc)
            f_ = max(min(metrics(v)["indep"] for _, c, v, _ in variants(r) if not reads_classifier(c)) for _, r in unc)
            if a_ < f_:
                put("X002", sev, -1, f"classifier-gated override(s) lower the independent-approver requirement from {f_} to {a_}. A classifier's answer is model judgment over text the PR author wrote, and the docs say that text can try to steer it. On paths that matter, ask for a person in a rule that reads no classifier", lab)
        if sev == HIGH:
            logins = set()
            for i, r in enforce:
                for _, _, v, _ in variants(r):
                    for st in metrics(v)["sets"]:
                        for it in st["from"]:
                            if LOGIN_RE.match(it) and it not in PEOPLE_WORDS:
                                logins.add(it)
                        if excludes_authors(st["from"]):
                            exclusions[0] = True
            if logins:
                put("G001", WARN, -1, "seat sets guarding these paths name individual logins (" + ", ".join(sorted(logins)) + "). A login can be released and re-registered by someone else after a rename or deletion; prefer a team", lab)
            for i, r in unc:
                for st in metrics(r["verdict"])["sets"]:
                    fr = st["from"]
                    if ("humans" in fr or "everyone" in fr) and not any("/" in x and not x.startswith(("pr/", "!", "bot:")) for x in fr) and not any(x.startswith("!") and x != "!pr/authors" for x in fr):
                        put("G002", WARN, i, "a seat set admits any write-access `humans` account. Per the doc that includes machine users, so an agent running under its own user account fills the seat. Use a team, or exclude such logins with `!`", lab)
                        break
        for i, r in enforce:
            blocks = [r.get("reuse")] + [ov.get("reuse") for ov in (r.get("override") if isinstance(r.get("override"), list) else []) if isinstance(ov, dict)]
            for ru in blocks:
                for cond in seats_reuse_conds(ru):
                    if "claude/diff" in cond:
                        loose = re.search(r"(?:<=?|=)\s*(?:same_intent|different)", cond) is not None
                        put("G003", HIGH if (loose and sev == HIGH) else WARN, i, "`reuse` keeps people's approvals on a `claude/diff` answer. That answer is model judgment and the doc says PR text can steer classifiers: an author can get approval on a benign diff, then push a different one", lab)
    for (id_, sev, idx, msg), labs in agg.items():
        ln = self.rule_lines[idx] if 0 <= idx < len(self.rule_lines) else self.top_line
        self.add(id_, sev, f"{msg} (on: {', '.join(labs)})", "doc" if id_ in ("P007", "X002") else "heuristic", ln, label(idx, self.rules[idx]) if idx >= 0 else "")
    if exclusions[0]:
        self.add("G004", INFO, "`!pr/authors` excludes only the accounts GitHub names as author, committer or opener. It ignores Co-authored-by, and an agent committing under another account does not make its operator an author (doc), so 'independent' is only as strong as the separation between accounts", "doc", self.top_line)


def _check_nested_gap(self):
    nested_default = self.data.get("nested", "overwrite")
    inh = [(self, r) for _, r in self.rule_pairs() if r.get("nested", nested_default) == "inherit"]
    for lab, path in NESTED_GUARD_SAMPLES:
        res = Policy.analyze(inh, path)
        if res is None:
            self.add("N001", HIGH, f"no `nested: inherit` rule covers {lab}. Once a directory has its own policy file, that file decides for itself, so a change to it (including a weaker rule set) is not held by root rules without `nested: inherit`", "doc", self.top_line)
        elif res["indep"] == 0:
            self.add("N001", HIGH, f"for {lab}, the `nested: inherit` rules that survive under a directory policy let the PR's author alone satisfy them (lightest path: {res['via']})", "doc", self.top_line)


for _n, _f in [("scan_text", _scan_text), ("check_rule_extra", _check_rule_extra), ("check_file_extras", _check_file_extras),
               ("check_mixed_reuse", _check_mixed_reuse), ("check_guard", _check_guard), ("check_nested_gap", _check_nested_gap)]:
    setattr(Policy, _n, _f)


EXTRA_SENSITIVE = []


# ------------------------------------------------------------ classifier definitions
DEF_KEYS = {"version", "description", "model", "prompt", "outputs", "inputs", "tools", "budget"}
OUT_KEYS = {"type", "values", "min", "max"}
IN_KEYS = {"values", "min", "max", "merge", "default"}
TOOL_NAMES = {"findings", "comment", "code", "labels", "reviewers"}
RESERVED_VALUES = {"true", "false", "error", "incomplete", "complete"}
YESNO = {"yes", "no", "on", "off", "true", "false"}
NAME_RE = re.compile(r"^[a-z0-9_]+$")


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


class ClassDef:
    def __init__(self, path, name, base_dir, text, has_prompt_md=None):
        self.path, self.name, self.base_dir, self.text = path, name, base_dir, text
        self.has_prompt_md = has_prompt_md
        self.findings, self.data, self.ok = [], None, False
        self.outputs, self.inputs, self.tools, self.budget = {}, {}, set(), None

    def add(self, id_, sev, msg, basis="doc", line=0):
        self.findings.append(Finding(id_, sev, self.path, line or 0, f"classifier repo/{self.name}", msg, basis))

    def lint(self):
        t = self.text
        if len(t.encode()) > 64 * 1024:
            self.add("D002", ERROR, "definition is over 64 KiB")
        for id_, sev, msg, ln, basis in scan_chars(t):
            self.add(id_, sev, msg, basis, ln)
        try:
            docs = list(yaml.safe_load_all(t))
            nodes = list(yaml.compose_all(t))
        except yaml.YAMLError as e:
            self.add("D001", ERROR, f"YAML error: {str(e).splitlines()[0]}")
            return
        if len(docs) != 1:
            self.add("D001", ERROR, f"{len(docs)} YAML documents; expected exactly one")
            if not docs:
                return
        d = docs[0]
        if not isinstance(d, dict):
            self.add("D001", ERROR, "top level must be a map")
            return
        self.data = d
        for k in d:
            if k not in DEF_KEYS:
                self.add("D002", WARN, f"unknown key '{k}' in a classifier definition (policy files refuse unknown keys; assume this is refused too)", "heuristic")
        v = d.get("version")
        if isinstance(v, bool) or v != 1:
            self.add("D002", ERROR, "`version` must be the bare number 1")
        desc = d.get("description")
        if not isinstance(desc, str) or not desc.strip() or "\n" in desc.strip() or len(desc) > 1000:
            self.add("D002", ERROR, "`description` is required: one line, up to 1,000 characters")
        model = d.get("model")
        if not isinstance(model, str) or not model:
            self.add("D005", ERROR, "`model` is required")
        elif re.fullmatch(r"[a-z]+", model):
            self.add("D005", WARN, f"model family '{model}' floats to that family's newest model, so cost and answers can change with no pull request and no review. Pin an exact model ID if the answer gates approvals", "doc")
        pr = d.get("prompt")
        if pr is None:
            if self.has_prompt_md is False:
                self.add("D008", ERROR, "no `prompt` and no prompt.md beside def.yml")
            elif self.has_prompt_md is None:
                self.add("D008", INFO, "no `prompt` key: expects a prompt.md beside this file (not provided here, so not checked)")
        elif not isinstance(pr, str) or not pr.strip():
            self.add("D008", ERROR, "`prompt` must be a non-empty string")

        # yes/no/on/off written bare turn into booleans
        bare = set()

        def raw(n):
            return t[n.start_mark.index:n.end_mark.index]
        root = nodes[0] if nodes else None
        if isinstance(root, yaml.MappingNode):
            for k, vn in root.value:
                if getattr(k, "value", None) == "outputs" and isinstance(vn, yaml.MappingNode):
                    for _, spec in vn.value:
                        if isinstance(spec, yaml.MappingNode):
                            for k2, v2 in spec.value:
                                if getattr(k2, "value", None) == "values" and isinstance(v2, yaml.SequenceNode):
                                    for item in v2.value:
                                        if isinstance(item, yaml.ScalarNode) and raw(item).lower() in YESNO:
                                            bare.add(raw(item))
        for b in sorted(bare):
            self.add("D003", ERROR, f"output value {b} is unquoted: YAML reads it as a boolean, not a word. Put quotes around it (\"{b}\")")

        outs = d.get("outputs")
        if outs is not None:
            if not isinstance(outs, dict):
                self.add("D003", ERROR, "`outputs` must be a map of output names to specs")
            else:
                for oname, spec in outs.items():
                    if not isinstance(oname, str) or not NAME_RE.match(oname):
                        self.add("D003", ERROR, f"output name {json.dumps(oname)} must be lower-case letters, digits and _")
                    if oname == "severity":
                        self.add("D003", ERROR, "an output cannot be named `severity` (it is reserved for findings)")
                    if not isinstance(spec, dict):
                        self.add("D003", ERROR, f"output {json.dumps(oname)} must be a map with a `type`")
                        continue
                    for k in spec:
                        if k not in OUT_KEYS:
                            self.add("D003", WARN, f"unknown key '{k}' in output {json.dumps(oname)}", "heuristic")
                    ty = spec.get("type")
                    if ty not in ("criteria", "ordinal", "numeric"):
                        self.add("D003", ERROR, f"output {json.dumps(oname)}: `type` must be criteria, ordinal or numeric")
                    elif ty == "numeric":
                        mn, mx = spec.get("min"), spec.get("max")
                        if not is_int(mn) or not is_int(mx) or mn > mx:
                            self.add("D003", ERROR, f"output {json.dumps(oname)}: numeric needs whole-number `min` <= `max`")
                    else:
                        vals = spec.get("values")
                        if not isinstance(vals, list) or not vals:
                            self.add("D003", ERROR, f"output {json.dumps(oname)}: `values` must be a non-empty list of words" + (" (least first)" if ty == "ordinal" else ""))
                        else:
                            seen = set()
                            for val in vals:
                                if isinstance(val, bool):
                                    continue
                                if not isinstance(val, str):
                                    self.add("D003", WARN, f"output {json.dumps(oname)}: value {json.dumps(val)} is not a word", "heuristic")
                                    continue
                                if not NAME_RE.match(val):
                                    self.add("D003", ERROR, f"output {json.dumps(oname)}: value {json.dumps(val)} must be lower-case letters, digits and _")
                                if val in RESERVED_VALUES:
                                    self.add("D003", ERROR, f"output {json.dumps(oname)}: `{val}` is a reserved value")
                                if val in seen:
                                    self.add("D003", WARN, f"output {json.dumps(oname)}: duplicate value {json.dumps(val)}", "heuristic")
                                seen.add(val)
                    if isinstance(oname, str):
                        self.outputs[oname] = spec

        ins = d.get("inputs")
        if ins is not None:
            if not isinstance(ins, dict):
                self.add("D007", ERROR, "`inputs` must be a map")
            else:
                for iname, spec in ins.items():
                    if not isinstance(spec, dict):
                        self.add("D007", ERROR, f"input {json.dumps(iname)} must be a map")
                        continue
                    for k in spec:
                        if k not in IN_KEYS:
                            self.add("D007", WARN, f"unknown key '{k}' in input {json.dumps(iname)}", "heuristic")
                    if "default" not in spec:
                        self.add("D007", ERROR, f"input {json.dumps(iname)} needs a `default`")
                    if not (isinstance(spec.get("values"), list) or (is_int(spec.get("min")) and is_int(spec.get("max")))):
                        self.add("D007", ERROR, f"input {json.dumps(iname)} needs `values`, or whole-number `min` and `max`")
                    mg = spec.get("merge")
                    if mg is None:
                        self.add("D007", INFO, f"input {json.dumps(iname)} has no `merge`: rules asking for different values each cause a separate billed run, and the classifier can only be read from `advisory` in a subdirectory policy", "doc")
                    elif mg not in ("left", "right", "min", "max", "list"):
                        self.add("D007", ERROR, f"input {json.dumps(iname)}: `merge` must be left, right, min, max or list")
                    if isinstance(iname, str):
                        self.inputs[iname] = spec

        tl = d.get("tools")
        if tl is not None:
            if not isinstance(tl, list):
                self.add("D004", ERROR, "`tools` must be a list")
            else:
                for x in tl:
                    if x not in TOOL_NAMES:
                        self.add("D004", ERROR, f"unknown tool {json.dumps(x)} (findings, comment, code, labels, reviewers)")
                self.tools = {x for x in tl if isinstance(x, str) and x in TOOL_NAMES}
        tools = self.tools
        if "code" in tools and tools & {"comment", "labels", "reviewers"}:
            self.add("D004", HIGH, "tools `code` plus " + ", ".join(sorted(tools & {'comment', 'labels', 'reviewers'})) + ": the run reads repository files beyond the diff while steered by text the PR author wrote, and has a way to put output where others (or the author) can see it. Private data + untrusted input + an outbound channel is the confused-deputy shape; drop one side", "heuristic")
        if "labels" in tools:
            self.add("D004", WARN, "tool `labels` adds real labels to the PR. The doc says not to grant it where a label gates a merge, a deploy or a workflow; check that nothing here reads labels", "doc")
        if "reviewers" in tools:
            self.add("D004", WARN, "tool `reviewers` adds reviewers and the Approvals check can wait for them, so a steered run can stall a merge or pull in reviewers you did not choose. Say in the prompt exactly whom to add", "doc")
        if "comment" in tools:
            self.add("D004", WARN, "tool `comment` posts model-written text (up to 5,000 characters) on the PR, shaped by text the author controls", "heuristic")
        if "code" in tools and not tools & {"comment", "labels", "reviewers"}:
            self.add("D004", INFO, "tool `code` lets the run read repository files beyond the diff (read-only)", "doc")
        if "findings" in tools:
            self.add("D004", INFO, "tool `findings` lets the run open review threads and resolve or reopen its own; `.severity` of this classifier can be read by rules", "doc")

        b = d.get("budget")
        self.budget = b if isinstance(b, dict) else None
        if b is None:
            self.add("D006", WARN, "no `budget`: each run defaults to 600 s and $10, and every run is billed, including ones under `advisory`, ones that end with no answer, and automatic retries after an error. An attacker who can open or push to PRs can multiply that", "heuristic")
        elif not isinstance(b, dict):
            self.add("D006", ERROR, "`budget` must be a map with `time` and/or `cost`")
        else:
            for k in b:
                if k not in ("time", "cost"):
                    self.add("D006", WARN, f"unknown key '{k}' in budget", "heuristic")
            if "time" in b and (not is_int(b["time"]) or b["time"] < 1):
                self.add("D006", ERROR, "`budget.time` must be whole seconds")
            elif "time" in b and b["time"] > 3600:
                self.add("D006", WARN, "`budget.time` is over the 3600 s maximum; the run gets the maximum")
            if "cost" in b and (not is_int(b["cost"]) or b["cost"] < 1):
                self.add("D006", ERROR, "`budget.cost` must be whole US dollars")
            elif "cost" in b and b["cost"] > 10:
                self.add("D006", WARN, "`budget.cost` is over the $10 maximum; the run gets the maximum")
            if "cost" not in b:
                self.add("D006", WARN, "`budget.cost` unset: the default is $10 per run", "heuristic")
        self.ok = not any(f.sev == ERROR for f in self.findings)


def cross_check(policies, defs, full_repo):
    by_name = {}
    for df in defs:
        by_name.setdefault(df.name, []).append(df)
    noted = set()
    for pf in policies:
        if not pf.ok or pf.shadowed:
            continue
        spent, emitted = set(), set()
        for rf in pf.refs:
            cname = rf["name"][5:]
            cands = [d for d in by_name.get(cname, []) if d.base_dir == "" or pf.base_dir == d.base_dir or pf.base_dir.startswith(d.base_dir + "/")]
            df = max(cands, key=lambda d: len(d.base_dir)) if cands else None

            def add(id_, sev, msg, basis="doc"):
                key = (rf["rule"], id_, msg)
                if key in emitted:
                    return
                emitted.add(key)
                pf.add(id_, sev, msg, basis, rf["line"], rf["label"])
            if df is None:
                if full_repo:
                    add("C001", ERROR, f"`repo/{cname}` names no usable classifier: no .claude/classifiers/{cname}/def.yml beside this policy file or in a directory above it")
                elif (pf.path, cname) not in noted:
                    noted.add((pf.path, cname))
                    add("C006", INFO, f"`repo/{cname}`: its definition was not provided, so its outputs, values and tools are not cross-checked")
                continue
            if not df.ok and (pf.path, cname, "bad") not in noted:
                noted.add((pf.path, cname, "bad"))
                add("C001", ERROR, f"`repo/{cname}`: its definition has errors, so Approvals refuses the policy that names it")
            if rf["where"] == "advisory":
                continue
            if pf.base_dir and (df.tools & {"reviewers", "labels"} or any("merge" not in s for s in df.inputs.values() if isinstance(s, dict))):
                add("C001", ERROR, f"`repo/{cname}` can be read from a rule here only if it is listed under `advisory`: in a subdirectory policy file a classifier whose tools list reviewers or labels, or that has an input with no merge, gives 'Cannot evaluate: classifier outside advisory'")
            out = rf["out"]
            outs = df.outputs
            if out == "severity":
                if "findings" not in df.tools:
                    add("C001", ERROR, f"`repo/{cname}.severity` needs `findings` in the definition's tools")
                continue
            if out:
                if out not in outs:
                    add("C001", ERROR, f"`repo/{cname}.{out}`: the definition has no output '{out}'")
                    continue
                spec = outs[out]
            else:
                if len(outs) > 1:
                    add("C001", ERROR, f"`repo/{cname}` has several outputs, so a condition must name one (repo/{cname}.<output>)")
                    continue
                if not outs:
                    continue
                spec = next(iter(outs.values()))
            ty = spec.get("type") if isinstance(spec, dict) else None
            if rf["rhs"] in ("error", "incomplete"):
                if rf["op"] != "=":
                    add("C001", WARN, f"`repo/{cname} {rf['op']} {rf['rhs']}`: use `=` to test for a run with no answer")
                continue
            if ty == "criteria" and rf["op"] not in ("=", "!="):
                add("C001", ERROR, f"`repo/{cname}` is a criteria output: only `=` and `!=` work, not `{rf['op']}`")
            if ty in ("criteria", "ordinal") and isinstance(spec.get("values"), list) and rf["rhs"] not in [str(x) for x in spec["values"] if not isinstance(x, bool)]:
                add("C001", WARN, f"`{rf['rhs']}` is not one of repo/{cname}'s values ({', '.join(str(x) for x in spec['values'])}); the comparison can never be true")
            if ty == "numeric":
                if not re.fullmatch(r"-?\d+", rf["rhs"]):
                    add("C001", WARN, f"`{rf['rhs']}` is not a whole number for numeric repo/{cname}")
                elif is_int(spec.get("min")) and is_int(spec.get("max")) and not spec["min"] <= int(rf["rhs"]) <= spec["max"]:
                    add("C001", WARN, f"`{rf['rhs']}` is outside repo/{cname}'s range {spec['min']}..{spec['max']}; the comparison can never be true")
            if df.budget is None and cname not in spent:
                r = pf.rules[rf["rule"]]
                if "**" in [p for p in r.get("paths", []) if isinstance(p, str)] and is_uncond(r.get("if")):
                    spent.add(cname)
                    add("D006", WARN, f"`repo/{cname}` runs on any pull request this rule matches (paths include \"**\") and its definition sets no `budget`; every run is billed at up to the $10 default", "heuristic")


# -------------------------------------------------------------------- run
DEF_PATH_RE = re.compile(r"(?:^|/)\.claude/classifiers/([a-z0-9_]+)/def\.yml$")


def find_files(repo):
    pols, defs = [], []
    for dp, dns, fns in os.walk(repo):
        dns[:] = [d for d in dns if d not in (".git", "node_modules", ".venv", "vendor")]
        if os.path.basename(dp) != ".claude":
            continue
        base = os.path.relpath(os.path.dirname(dp), repo).replace(os.sep, "/")
        base = "" if base == "." else base
        for fn in ("approvals.yml", "approvals.yaml"):
            if fn in fns:
                pols.append((os.path.join(dp, fn), base))
        cdir = os.path.join(dp, "classifiers")
        if os.path.isdir(cdir):
            for nm in sorted(os.listdir(cdir)):
                dfp = os.path.join(cdir, nm, "def.yml")
                if os.path.isfile(dfp):
                    defs.append((dfp, base, nm, os.path.isfile(os.path.join(cdir, nm, "prompt.md"))))
    return sorted(pols), sorted(defs)


def lint_policy(path, base_dir, shadowed=False):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    pf = Policy(path, base_dir, text)
    pf.shadowed = shadowed
    pf.load()
    if pf.ok:
        pf.expand()
        pf.validate()
        if not any(f.sev == ERROR and f.id in ("S001", "S002") for f in pf.findings):
            pf.check_rules()
            if not pf.shadowed:
                pf.check_file_level()
            pf.check_file_extras()
    return pf


def lint_def(path, base_dir, name, has_prompt):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    df = ClassDef(path, name, base_dir, text, has_prompt)
    df.lint()
    return df


def main():
    ap = argparse.ArgumentParser(description="Static security + correctness linter for Claude Approvals policy files and classifier definitions")
    ap.add_argument("files", nargs="*", help="policy file(s) and/or classifier def.yml file(s)")
    ap.add_argument("--repo", help="repo root: lint every policy file and classifier definition; missing definitions become errors")
    ap.add_argument("--fail-on", choices=["error", "high", "warn", "never"], default="high")
    ap.add_argument("--format", choices=["text", "json", "github"], default="text")
    ap.add_argument("--extra-sensitive", action="append", default=[], metavar="PATH",
                    help="concrete sample path that must need an independent reviewer (repeatable)")
    ap.add_argument("--min-severity", choices=["info", "warn", "high", "error"], default="info")
    a = ap.parse_args()
    EXTRA_SENSITIVE.extend(a.extra_sensitive)

    pol_targets, def_targets = [], []
    if a.repo:
        root = os.path.abspath(a.repo)
        pol_targets, def_targets = find_files(root)
    for f in a.files:
        m = DEF_PATH_RE.search(f.replace(os.sep, "/"))
        if m:
            def_targets.append((f, "", m.group(1), None))
        else:
            pol_targets.append((f, ""))
    if not pol_targets and not def_targets:
        ap.error("no policy files found / given")

    policies, defs = [], []
    paths = {p for p, _ in pol_targets}
    for p, base in pol_targets:
        try:
            policies.append(lint_policy(p, base, p.endswith(".yaml") and p[:-5] + ".yml" in paths))
        except OSError as e:
            sys.stderr.write(f"{p}: {e}\n")
            sys.exit(2)
    for p, base, nm, has_prompt in def_targets:
        try:
            defs.append(lint_def(p, base, nm, has_prompt))
        except OSError as e:
            sys.stderr.write(f"{p}: {e}\n")
            sys.exit(2)

    for pf in policies:
        if pf.shadowed:
            pf.add("S008", WARN, "both approvals.yml and approvals.yaml exist; Approvals reads .yaml only where .yml is absent, so the .yaml file is silently ignored")

    root_pf = next((pf for pf in policies if pf.base_dir == "" and pf.ok and not pf.shadowed), None)
    for pf in policies:
        if not pf.ok or not pf.base_dir or root_pf is None or pf is root_pf or pf.shadowed or pf.mode == "observe":
            continue
        root_nested = root_pf.data.get("nested", "overwrite")
        inherited = [(root_pf, r) for _, r in root_pf.rule_pairs() if r.get("nested", root_nested) == "inherit" and root_pf.mode == "enforce"]
        pairs = pf.rule_pairs() + inherited
        own = f"{pf.base_dir}/.claude/approvals.yml"
        pf.check_sensitive(pairs, [("this directory's policy file", own, HIGH)], "X003",
                           where="(with nested: inherit rules from the root policy) ")
        dropped = [r for _, r in root_pf.rule_pairs()
                   if r not in [x for _, x in inherited] and rule_matches(r, f"{pf.base_dir}/x.py")]
        if dropped:
            pf.add("X004", INFO,
                   f"{len(dropped)} root rule(s) that match files here are dropped under this directory because they "
                   "are not `nested: inherit`: the nearest policy file decides and may ask for less", "doc", 1)
    cross_check(policies, defs, bool(a.repo))

    findings = [f for pf in policies for f in pf.findings] + [f for df in defs for f in df.findings]
    minr = {"info": 0, "warn": 1, "high": 2, "error": 3}[a.min_severity]
    shown = sorted((f for f in findings if SEV_RANK[f.sev] >= minr),
                   key=lambda f: (f.file, -SEV_RANK[f.sev], f.line))

    if a.format == "json":
        print(json.dumps([asdict(f) for f in shown], indent=2))
    elif a.format == "github":
        for f in shown:
            lvl = "error" if f.sev in (ERROR, HIGH) else ("warning" if f.sev == WARN else "notice")
            print(f"::{lvl} file={f.file},line={max(f.line, 1)},title=approvals_lint {f.id} {f.sev}::{f.rule + ': ' if f.rule else ''}{f.msg}")
    else:
        counts = {s: sum(1 for f in findings if f.sev == s) for s in (ERROR, HIGH, WARN, INFO)}
        print(f"approvals_lint: {len(policies)} policy file(s), {len(defs)} classifier definition(s), {len(findings)} finding(s): "
              + ", ".join(f"{n} {s}" for s, n in counts.items()))
        cur = None
        for f in shown:
            if f.file != cur:
                cur = f.file
                print(f"\n{cur}")
            where = f"line {f.line}" if f.line else "file"
            print(f"  {f.sev:<5} {f.id}  {where}" + (f"  {f.rule}" if f.rule else ""))
            print(f"        {f.msg}  [{f.basis}]")
        print("\nstatic checks only: classifier answers, team membership and GitHub branch protection are not "
              "evaluated. A clean run is 'none of the known patterns', not 'safe'.")

    gate = {"error": 3, "high": 2, "warn": 1, "never": 99}[a.fail_on]
    sys.exit(1 if any(SEV_RANK[f.sev] >= gate for f in findings) else 0)


if __name__ == "__main__":
    main()
