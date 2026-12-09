import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { run } from "../src/run.ts";

const BASELINE = "known.json";

function hit(name: string, advisory: string, version = "1.0.0") {
  return {
    ecosystem: "npm",
    name,
    version,
    advisory,
    cve: null,
    url: `/advisories/${advisory}.md`,
    severity: "high",
    status: "reviewed",
    epss: null,
    fixVersions: [],
    advice: "No fix is named.",
  };
}

/** Scans a project whose lockfile the server answers with these findings. */
async function scan(
  args: string[],
  affected: object[],
  files: Record<string, string> = {},
) {
  const dir = await mkdtemp(join(tmpdir(), "cantina-intel-baseline-"));
  await writeFile(join(dir, "package-lock.json"), "{}");
  for (const [name, text] of Object.entries(files)) {
    await writeFile(join(dir, name), text);
  }
  const out: string[] = [];
  const err: string[] = [];
  const code = await run(["scan", ...args], {
    cwd: dir,
    env: {},
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    fetch: async () =>
      Response.json({
        checked: { npm: 3 },
        affectedPackages: affected.length,
        affected,
        unclear: [],
        unsupported: {},
        unreadable: 0,
      }),
  });
  return { code, dir, out: out.join("\n"), err: err.join("\n") };
}

function baseline(...known: [name: string, advisory: string][]): string {
  return JSON.stringify({
    version: 1,
    known: known.map(([name, advisory]) => ({ ecosystem: "npm", name, advisory })),
  });
}

test("--write-baseline keeps each finding once, in a stable order, and exits 0", async () => {
  const { code, dir, out } = await scan(
    ["--write-baseline", BASELINE],
    [
      hit("vite", "GHSA-2222-2222-2222"),
      hit("lodash", "GHSA-1111-1111-1111"),
      hit("vite", "GHSA-2222-2222-2222", "2.0.0"),
    ],
  );

  assert.equal(code, 0);
  assert.equal(out, `Wrote 2 known findings to ${BASELINE}`);
  assert.deepEqual(JSON.parse(await readFile(join(dir, BASELINE), "utf8")), {
    version: 1,
    known: [
      { ecosystem: "npm", name: "lodash", advisory: "GHSA-1111-1111-1111" },
      { ecosystem: "npm", name: "vite", advisory: "GHSA-2222-2222-2222" },
    ],
  });
});

test("--baseline passes a scan that finds only what is already known", async () => {
  const { code, out } = await scan(
    ["--baseline", BASELINE],
    [hit("lodash", "GHSA-1111-1111-1111")],
    { [BASELINE]: baseline(["lodash", "GHSA-1111-1111-1111"]) },
  );

  assert.equal(code, 0);
  assert.match(out, /3 packages checked, 0 affected/);
  assert.match(out, /1 finding already in the baseline is not shown/);
  assert.doesNotMatch(out, /GHSA-1111-1111-1111/);
  assert.doesNotMatch(out, /No package is affected/);
});

test("--baseline fails on a finding the baseline does not hold, and shows only it", async () => {
  const { code, out } = await scan(
    ["--baseline", BASELINE],
    [hit("lodash", "GHSA-1111-1111-1111"), hit("vite", "GHSA-2222-2222-2222")],
    { [BASELINE]: baseline(["lodash", "GHSA-1111-1111-1111"]) },
  );

  assert.equal(code, 1);
  assert.match(out, /GHSA-2222-2222-2222/);
  assert.doesNotMatch(out, /GHSA-1111-1111-1111/);
});

test("a known advisory stays known at another version of the package", async () => {
  const { code } = await scan(
    ["--baseline", BASELINE],
    [hit("lodash", "GHSA-1111-1111-1111", "1.0.1")],
    { [BASELINE]: baseline(["lodash", "GHSA-1111-1111-1111"]) },
  );

  assert.equal(code, 0);
});

test("--baseline exits 2 without its file, and says how to write it", async () => {
  const { code, err } = await scan(["--baseline", BASELINE], []);

  assert.equal(code, 2);
  assert.match(err, /No baseline at /);
  assert.match(err, /--write-baseline/);
});

test("--baseline exits 2 on a file that is not a baseline", async () => {
  for (const text of ["not json", '{"version":2,"known":[]}', '{"version":1,"known":[{}]}']) {
    const { code, err } = await scan(["--baseline", BASELINE], [], {
      [BASELINE]: text,
    });

    assert.equal(code, 2);
    assert.match(err, /is not a baseline/);
  }
});
