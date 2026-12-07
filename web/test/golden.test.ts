// Golden pages: every visual change to the site shows as a diff in review. Each fixture is built
// from a pinned commit of this repository (so the goldens move with web/ or the pinned cb, never
// with new results on main), cb feed (the pinned one, on PATH) writes the data at test time, and
// web/ writes the pages over it. The files web/ owns, bar assets/ (whose source is web/assets/,
// already in review), are compared with web/test/golden/<name>/. The inputs are never committed.
//
//   node --test web/test/golden.test.ts                         compare
//   WEB_GOLDEN_UPDATE=1 node --test web/test/golden.test.ts     rewrite the goldens (an intended change)
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { owned } from "../src/site.ts";
import { checkLinks, structureProblems, walkHtml } from "./links.ts";

/** The commit every fixture is built from: main when the site was last redesigned. */
const PIN = "ae70c186516fb3d504d7b5a185205db4749ea8e2";
const AT = "2026-12-07T00:00:00Z";
const BASE = "https://improve.blue";
const REPO = new URL("../../", import.meta.url).pathname;
const GOLDEN = new URL("./golden/", import.meta.url).pathname;
const UPDATE = process.env["WEB_GOLDEN_UPDATE"] === "1";
const HAS_CB = spawnSync("cb", ["--version"], { encoding: "utf8" }).status === 0;
const skip = HAS_CB ? false : "cb is not on PATH (scripts/get-cb.sh, then PATH=\"$PWD/.cb/bin:$PATH\")";

function run(cmd: string, args: string[], cwd: string): string {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8" });
  assert.equal(r.status, 0, `${cmd} ${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
}

/** The files under `dir` as relative paths, sorted. */
function files(dir: string): string[] {
  const out: string[] = [];
  const walk = (rel: string): void => {
    for (const n of readdirSync(join(dir, rel === "" ? "." : rel))) {
      const r = rel === "" ? n : `${rel}/${n}`;
      if (statSync(join(dir, r)).isDirectory()) walk(r);
      else out.push(r);
    }
  };
  if (existsSync(dir)) walk("");
  return out.sort();
}

/** What web/ owns in `site`, bar assets/: [path, bytes]. */
function ownedFiles(site: string): Map<string, Buffer> {
  const data = JSON.parse(readFileSync(join(site, "challenges.json"), "utf8"));
  const mine = owned(data).filter((o) => o !== "assets/");
  const out = new Map<string, Buffer>();
  for (const f of files(site)) {
    if (mine.some((o) => (o.endsWith("/") ? f.startsWith(o) : f === o))) out.set(f, readFileSync(join(site, f)));
  }
  return out;
}

const built = new Map<string, string>();
function build(name: string): string {
  const have = built.get(name);
  if (have !== undefined) return have;
  const work = mkdtempSync(join(tmpdir(), `web-golden-${name}-`));
  const repo = join(work, "repo");
  const site = join(work, "site");
  run("bash", [join(REPO, "scripts/dev/web-fixture.sh"), "--from", PIN, name, repo], REPO);
  run("cb", ["feed", "--root", join(repo, "challenges"), "--out", site, "--base-url", BASE, "--at", AT], repo);
  run("node", [join(REPO, "web/build.ts"), "--data", site, "--site-toml", join(repo, "site.toml"), "--base-url", BASE], REPO);
  built.set(name, site);
  return site;
}

for (const name of ["repo", "hostile", "edge", "private"]) {
  test(`golden pages: ${name}`, { skip }, () => {
    const site = build(name);
    const got = ownedFiles(site);
    const dir = join(GOLDEN, name);
    if (UPDATE) {
      rmSync(dir, { recursive: true, force: true });
      for (const [f, b] of got) {
        mkdirSync(dirname(join(dir, f)), { recursive: true });
        writeFileSync(join(dir, f), b);
      }
    } else {
      assert.deepEqual([...got.keys()], files(dir), `the files differ from web/test/golden/${name}/`);
      for (const [f, b] of got) {
        const want = readFileSync(join(dir, f));
        if (!b.equals(want)) assert.equal(b.toString("utf8"), want.toString("utf8"), `${name}/${f}`);
      }
    }
  });

  test(`links and structure: ${name}`, { skip }, () => {
    const site = build(name);
    assert.deepEqual(checkLinks(site, BASE), []);
    for (const rel of walkHtml(site)) {
      assert.deepEqual(structureProblems(readFileSync(join(site, rel), "utf8")), [], rel);
    }
    if (name === "hostile") {
      const pages = walkHtml(site).map((rel) => readFileSync(join(site, rel), "utf8"));
      for (const t of pages) {
        assert.doesNotMatch(t, /<script\b(?![^>]*\bsrc=)/i, "a raw <script> that is not a src one");
        // The needles appear only as escaped text (`&lt;img src=x onerror=...`): no real tag has the handler.
        assert.doesNotMatch(t, /<[A-Za-z][^<>]*\son[a-z]+=/, "a tag with an event handler attribute");
        assert.doesNotMatch(t, /<img src=x|<svg onload/);
      }
      assert.ok(pages.some((t) => t.includes("&lt;/script&gt;")), "no page shows the escaped needle");
    }
  });
}
