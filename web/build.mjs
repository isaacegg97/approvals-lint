// build.mjs - bundles main.js + lint.js + the `yaml` package into ONE self-contained index.html.
// The CSP is hash-based: only this exact inline script and style block can run. No network at all.
import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");
const examples = { starter: read("./examples/starter.yml"), weak: read("./examples/weak.yml") };

const out = await build({
  entryPoints: [new URL("./main.js", import.meta.url).pathname],
  bundle: true, write: false, format: "iife", platform: "browser", target: "es2022",
  minify: false, legalComments: "none", charset: "utf8", logLevel: "warning",
  define: { __EXAMPLES__: JSON.stringify(examples) },
});
let code = out.outputFiles[0].text;
if (/<!--/.test(code)) throw new Error("bundle contains '<!--' which is unsafe inside an inline script");
code = code.replace(/<\/script/gi, "<\\/script");

const template = read("./template.html");
const style = /<style>([\s\S]*?)<\/style>/.exec(template)[1];
const sha = (s) => "'sha256-" + createHash("sha256").update(s, "utf8").digest("base64") + "'";
// Script content is exactly what sits between the tags: "\n" + code + "\n".
const scriptText = "\n" + code + "\n";
const csp = [
  "default-src 'none'",
  `script-src ${sha(scriptText)}`,
  `style-src ${sha(style)}`,
  "base-uri 'none'", "form-action 'none'",
].join("; ");

const html = template.replace("__CSP__", csp).replace("__SCRIPT__", () => code);
if (html.includes("__SCRIPT__") || html.includes("__CSP__")) throw new Error("template placeholder left in output");
writeFileSync(new URL("./index.html", import.meta.url), html);
console.log(`index.html: ${(html.length / 1024).toFixed(0)} KiB`);
console.log("CSP:", csp);
