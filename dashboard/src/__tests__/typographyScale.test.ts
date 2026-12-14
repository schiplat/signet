// The typography-scale gate.
//
// One size per role, nothing below 11px, one spelling per size — review let a
// dashboard drift to 19 distinct sizes once, so this is enforced by a test,
// not by people. The scanner walks src/**/*.{vue,ts,css} and fails listing
// file:line for every font size outside the scale:
//
//   allowed: text-xs  text-sm  text-base  text-lg  text-xl  text-[11px]
//   everything else (text-[Npx], text-2xl+, style="font-size", fontSize:
//   options) is a violation — never add a step, move the scale.
//
// Self-test samples live at the bottom of this file: every rule must first be
// proven to fail on known-bad input, inside this same file (rule 3 of the
// migration checklist). The samples are string literals, never markup, and
// style.css carries `@source not "./__tests__"` so Tailwind never turns them
// into real CSS (pitfall 3).
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

type Finding = { file: string; line: number; text: string };

const ROOT = join(__dirname, "..");
const ALLOWED_BRACKET = new Set(["11"]);

function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (full.includes("__tests__")) continue;
    const st = statSync(full);
    if (st.isDirectory()) yield* walk(full);
    else if (/\.(vue|ts|css)$/.test(name)) yield full;
  }
}

/**
 * One line of text in, list of offending size tokens out. Line-based, like
 * the codebase is written: a violation must carry its size on one line.
 */
export function violationsIn(line: string): string[] {
  const found: string[] = [];
  // Named steps: text-2xl/3xl/… are outside the scale; xs..xl are fine.
  const named = line.match(/\btext-(2xl|3xl|4xl|5xl)\b/g);
  if (named) found.push(...named);
  // Bracket steps: only 11px exists.
  for (const m of line.matchAll(/text-\[(\d+(?:\.\d+)?)px\]/g)) {
    if (!ALLOWED_BRACKET.has(m[1])) found.push(m[0]);
  }
  // Inline styles and chart/editor options, px only — a unitless number is
  // not a font size (the false positive that bit the first gate version).
  for (const m of line.matchAll(/font-size:\s*(\d+(?:\.\d+)?)px/gi)) {
    if (m[1] !== "11") found.push(`font-size:${m[1]}px`);
  }
  for (const m of line.matchAll(/fontSize:\s*"?(\d+(?:\.\d+)?)px"?/g)) {
    if (m[1] !== "11") found.push(`fontSize:${m[1]}px`);
  }
  // Uppercase is the label role: always 11px. An element that both declares
  // `uppercase` and carries another size on the same line is a violation.
  if (/\buppercase\b/.test(line)) {
    for (const m of line.matchAll(/\btext-(xs|sm|base|lg|xl|\[\d+(?:\.\d+)?px\])\b/g)) {
      if (m[0] !== "text-[11px]") found.push(`uppercase+${m[0]}`);
    }
  }
  return found;
}

function scanTree(): Finding[] {
  const findings: Finding[] = [];
  for (const file of walk(ROOT)) {
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, i) => {
      // A line carrying the permit marker is a reviewed exception; the
      // permit list below pins each one so stale permits fail loudly.
      if (line.includes("type-scale:ok")) return;
      for (const token of violationsIn(line)) {
        findings.push({ file: file.replace(`${ROOT}/`, ""), line: i + 1, text: token });
      }
    });
  }
  return findings;
}

// Reviewed permits: exact, enumerated, asserted to still exist (rule 5 —
// adding a third means editing this list on purpose). `type-scale:ok` on the
// line has the same effect and is the preferred form; this array is for
// exceptions where the marker would not fit the line.
const PERMITS: { file: string; token: string }[] = [
  // (none today — the tree is on the scale. A real exception lands here with
  // its reason, and the test below fails if the line stops carrying it.)
];

describe("typography scale gate", () => {
  it("fails on every known-bad sample (the gate can fail)", () => {
    const samples: [string, string[]][] = [
      ['<p class="text-[10px]">dense</p>', ["text-[10px]"]],
      ['<p class="text-[12px]">hint</p>', ["text-[12px]"]], // spelling: text-xs
      ['<p class="text-[13px]">body</p>', ["text-[13px]"]], // intermediate step
      ['<h3 class="text-[15px] font-semibold">…</h3>', ["text-[15px]"]],
      ['<p class="text-2xl">24</p>', ["text-2xl"]],
      ['<p style="font-size: 14px">x</p>', ["font-size:14px"]],
      ['chart({ fontSize: "12px" })', ["fontSize:12px"]],
      // uppercase is the 11px label role — any other size beside it fails
      ['<th class="uppercase text-xs">h</th>', ["uppercase+text-xs"]],
      ['<span class="uppercase text-[12px]">c</span>', ["text-[12px]"]],
    ];
    for (const [sample, expected] of samples) {
      expect(violationsIn(sample)).toEqual(expected);
    }
  });

  it("does not fire on legal sizes and unitless numbers (false positives)", () => {
    const legal = [
      '<p class="text-xs">hint</p>',
      '<p class="text-sm">body</p>',
      '<th class="px-5 py-2.5 text-[11px] font-medium uppercase">h</th>',
      '<p class="text-lg">18</p>',
      'chart({ fontSize: 12 })', // unitless — not a font-size declaration
      'canvas.font = "12px monospace"', // not matched without a JS shape
    ];
    for (const line of legal) {
      expect(violationsIn(line)).toEqual([]);
    }
  });

  it("keeps every permit pinned (a stale permit fails)", () => {
    for (const permit of PERMITS) {
      const lines = readFileSync(join(ROOT, permit.file), "utf8").split("\n");
      expect(
        lines.some((l) => l.includes(permit.token)),
        `permit ${permit.file} no longer contains ${permit.token}`,
      ).toBe(true);
    }
  });

  it("passes the real tree", () => {
    const findings = scanTree();
    expect(
      findings.map((f) => `${f.file}:${f.line} ${f.text}`),
    ).toEqual([]);
  });
});
