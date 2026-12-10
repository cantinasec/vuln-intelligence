import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { run } from "../src/run.ts";

const ORIGIN = "https://intel.test";
const LOCKFILE = '{"lockfileVersion":3,"packages":{}}';

const lodash = {
  ecosystem: "npm",
  name: "lodash",
  version: "4.17.20",
  advisory: "GHSA-35jh-r3h4-6jhm",
  cve: "CVE-2021-23337",
  url: "/advisories/GHSA-35jh-r3h4-6jhm.md",
  severity: "high",
  status: "reviewed",
  epss: 0.2,
  fixVersions: ["4.17.21"],
  advice: "Upgrade to 4.17.21.",
};

function projectCheck(affected: object[] = []) {
  return {
    checked: { npm: 2 },
    affectedPackages: affected.length,
    affected,
    unclear: [],
    unsupported: {},
    unreadable: 0,
  };
}

type Call = { url: string; init: RequestInit };

type Answer = { status?: number; body: unknown };

/**
 * Runs the CLI against a server that gives one answer to every request, or
 * the answer a function picks for each address.
 */
async function cli(
  argv: string[],
  answers: Answer | ((url: string) => Answer) = { body: projectCheck() },
  cwd = tmpdir(),
) {
  const calls: Call[] = [];
  const out: string[] = [];
  const err: string[] = [];
  const code = await run(argv, {
    cwd,
    env: { CANTINA_INTEL_URL: ORIGIN },
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    fetch: async (url, init = {}) => {
      calls.push({ url: String(url), init });
      const answer = typeof answers === "function" ? answers(String(url)) : answers;
      const body =
        typeof answer.body === "string"
          ? answer.body
          : JSON.stringify(answer.body);
      return new Response(body, { status: answer.status ?? 200 });
    },
  });
  return { code, calls, out: out.join("\n"), err: err.join("\n") };
}

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "cantina-intel-"));
  for (const [name, text] of Object.entries(files)) {
    await writeFile(join(dir, name), text);
  }
  return dir;
}

test("scan posts the directory's lockfile gzipped and lists what is affected", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });

  const { code, calls, out } = await cli(
    ["scan"],
    { body: projectCheck([lodash]) },
    dir,
  );

  assert.equal(code, 1);
  assert.equal(calls.length, 1);
  const [call] = calls;
  assert.equal(call?.url, `${ORIGIN}/check`);
  assert.equal(call?.init.method, "POST");
  const headers = new Headers(call?.init.headers);
  assert.equal(headers.get("accept"), "application/json");
  assert.equal(headers.get("content-encoding"), "gzip");
  assert.equal(
    gunzipSync(call?.init.body as Uint8Array).toString("utf8"),
    LOCKFILE,
  );
  assert.match(out, /package-lock\.json: 2 packages checked, 1 affected/);
  assert.match(out, /lodash 4\.17\.20 \(npm\)/);
  assert.match(
    out,
    /high\s+GHSA-35jh-r3h4-6jhm\s+reviewed\s+Upgrade to 4\.17\.21\./,
  );
  assert.match(out, new RegExp(`${ORIGIN}/advisories/<id>\\.md`));
});

test("scan exits 0 when nothing is affected, without calling it safe", async () => {
  const dir = await project({ "pnpm-lock.yaml": "lockfileVersion: '9.0'" });

  const { code, out } = await cli(["scan", dir]);

  assert.equal(code, 0);
  assert.match(out, /pnpm-lock\.yaml: 2 packages checked, 0 affected/);
  assert.match(out, /That does not mean they are safe/);
});

test("scan takes the lockfile beside a package.json", async () => {
  const dir = await project({
    "package.json": "{}",
    "yarn.lock": "# yarn lockfile v1",
  });

  const { code, calls, out } = await cli([
    "scan",
    join(dir, "package.json"),
  ]);

  assert.equal(code, 0);
  assert.equal(calls.length, 1);
  assert.match(out, /yarn\.lock: /);
});

test("scan says how to get a lockfile when a directory has none", async () => {
  const dir = await project({ "package.json": "{}" });

  const { code, calls, err } = await cli(["scan", dir]);

  assert.equal(code, 2);
  assert.equal(calls.length, 0);
  assert.match(err, /No lockfile in /);
  assert.match(err, /package-lock\.json/);
});

test("scan checks every lockfile of a directory", async () => {
  const dir = await project({
    "package-lock.json": LOCKFILE,
    "Cargo.lock": "version = 3",
  });

  const { calls, out } = await cli(["scan", dir]);

  assert.equal(calls.length, 2);
  assert.match(out, /package-lock\.json: /);
  assert.match(out, /Cargo\.lock: /);
});

test("--json prints each file's answer as the server gave it", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });

  const { code, out } = await cli(
    ["scan", dir, "--json"],
    { body: projectCheck([lodash]) },
  );

  assert.equal(code, 1);
  assert.deepEqual(JSON.parse(out), [
    { file: join(dir, "package-lock.json"), ...projectCheck([lodash]) },
  ]);
});

test("--min-severity leaves lower advisories out of the list and the exit code", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });
  const medium = { ...lodash, advisory: "GHSA-29mw-wpgm-hmr9", severity: "medium" };

  const critical = await cli(
    ["scan", dir, "--min-severity", "critical"],
    { body: projectCheck([lodash, medium]) },
  );
  const high = await cli(
    ["scan", dir, "--min-severity", "high"],
    { body: projectCheck([lodash, medium]) },
  );

  assert.equal(critical.code, 0);
  assert.match(critical.out, /2 advisories below critical are not shown/);
  assert.equal(high.code, 1);
  assert.match(high.out, /GHSA-35jh-r3h4-6jhm/);
  assert.doesNotMatch(high.out, /GHSA-29mw-wpgm-hmr9/);
  assert.match(high.out, /1 advisory below high is not shown/);
});

test("an advisory of unknown severity passes every threshold", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });

  const { code } = await cli(
    ["scan", dir, "--min-severity", "critical"],
    { body: projectCheck([{ ...lodash, severity: "unknown" }]) },
  );

  assert.equal(code, 1);
});

test("a malicious package passes every threshold, however it is rated", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });
  const malware = {
    ...lodash,
    advisory: "GHSA-58g2-rgrr-6q9r",
    severity: "high",
    status: "malware",
    fixVersions: [],
    advice: "GitHub lists this package as malware. Do not install it.",
  };

  const { code, out } = await cli(
    ["scan", dir, "--min-severity", "critical"],
    { body: projectCheck([malware, lodash]) },
  );

  assert.equal(code, 1);
  assert.match(out, /high\s+GHSA-58g2-rgrr-6q9r\s+malware\s+GitHub lists/);
  assert.match(out, /1 advisory below critical is not shown/);
});

test("scan reports what the server could not judge", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });

  const { code, out } = await cli(["scan", dir], {
    body: {
      ...projectCheck(),
      unclear: [
        {
          ecosystem: "npm",
          name: "vite",
          version: "8.3.1",
          advisory: "GHSA-p4f5-76q4-ffq7",
        },
      ],
      unsupported: { pub: 12 },
      unreadable: 3,
    },
  });

  assert.equal(code, 0);
  assert.match(out, /vite 8\.3\.1 \(npm\)\s+GHSA-p4f5-76q4-ffq7/);
  assert.match(out, /12 packages of pub/);
  assert.match(out, /3 entries/);
});

test("scan passes the server's refusal on and exits 2", async () => {
  const dir = await project({ "package-lock.json": "nonsense" });

  const { code, err } = await cli(["scan", dir], {
    status: 400,
    body: { error: "Not a lockfile we read", help: "Send the text of one." },
  });

  assert.equal(code, 2);
  assert.match(err, /Not a lockfile we read\. Send the text of one\./);
});

test("scan says so when it is rate limited", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });

  const { code, err } = await cli(["scan", dir], { status: 429, body: "" });

  assert.equal(code, 2);
  assert.match(err, /rate limit/i);
});

test("check asks about one version, keeping a scoped name's slash", async () => {
  const { code, calls, out } = await cli(
    ["check", "npm", "@sveltejs/kit", "2.0.9"],
    {
      body: {
        ecosystem: "npm",
        name: "@sveltejs/kit",
        version: "2.0.9",
        affected: [{ ...lodash, publisherWarning: "Not linked to its repo." }],
        unclear: [],
      },
    },
  );

  assert.equal(code, 1);
  assert.equal(calls[0]?.url, `${ORIGIN}/check/npm/%40sveltejs/kit/2.0.9.json`);
  assert.match(out, /@sveltejs\/kit 2\.0\.9 \(npm\)/);
  assert.match(out, /GHSA-35jh-r3h4-6jhm/);
  assert.match(out, /Not linked to its repo\./);
});

test("check exits 0 for a version no advisory affects", async () => {
  const { code, out } = await cli(["check", "npm", "left-pad", "1.3.0"], {
    body: {
      ecosystem: "npm",
      name: "left-pad",
      version: "1.3.0",
      affected: [],
      unclear: [],
    },
  });

  assert.equal(code, 0);
  assert.match(out, /No advisory known to Cantina Intel affects it/);
});

test("check lists the most urgent advisory first: malicious, exploited, then severe, then likely", async () => {
  const advisory = (id: string, severity: string, status: string, epss: number | null) => ({
    ...lodash,
    advisory: id,
    severity,
    status,
    epss,
    publisherWarning: null,
  });
  const { out } = await cli(["check", "npm", "lodash", "4.17.20"], {
    body: {
      ecosystem: "npm",
      name: "lodash",
      version: "4.17.20",
      affected: [
        advisory("GHSA-low", "low", "reviewed", 0.9),
        advisory("GHSA-high-unlikely", "high", "reviewed", 0.01),
        advisory("GHSA-medium-exploited", "medium", "exploited", null),
        advisory("GHSA-low-malware", "low", "malware", null),
        advisory("GHSA-high-likely", "high", "reviewed", 0.3),
        advisory("GHSA-high-unscored", "high", "maintainer-published", null),
        advisory("GHSA-critical", "critical", "reviewed", 0.02),
      ],
      unclear: [],
    },
  });

  const order = [...out.matchAll(/GHSA-[a-z-]+/g)].map(([id]) => id);
  assert.deepEqual(order, [
    "GHSA-low-malware",
    "GHSA-medium-exploited",
    "GHSA-critical",
    "GHSA-high-likely",
    "GHSA-high-unlikely",
    "GHSA-high-unscored",
    "GHSA-low",
  ]);
});

const cleanVersion = (name: string) => ({
  body: { ecosystem: "npm", name, version: "1.0.0", affected: [], unclear: [] },
});

test("check says one clean version is not necessarily safe, in the singular", async () => {
  const { out } = await cli(["check", "npm", "left-pad", "1.0.0"], cleanVersion("left-pad"));

  assert.match(out, /That does not mean it is safe\./);
  assert.doesNotMatch(out, /they are safe/);
});

test("check asks whether any advisory names a clean package, and hints at its spelling when none does", async () => {
  const { code, calls, out } = await cli(["check", "npm", "lodahs", "1.0.0"], (url) =>
    url.includes("/packages/")
      ? { body: "# npm: lodahs\n\nNo advisory in this feed names this package.\n" }
      : cleanVersion("lodahs"),
  );

  assert.equal(code, 0);
  assert.equal(calls[1]?.url, `${ORIGIN}/packages/npm/lodahs.md`);
  assert.match(out, /No advisory names lodahs at any version\. If you expected one, check the name is spelled/);
});

test("check gives no spelling hint for a package advisories name, or when the server cannot say", async () => {
  const named = await cli(["check", "npm", "lodash", "4.18.1"], (url) =>
    url.includes("/packages/")
      ? { body: "# npm: lodash\n\n| Advisory | Severity |\n| --- | --- |\n| [GHSA-35jh-r3h4-6jhm] | high |\n" }
      : cleanVersion("lodash"),
  );
  assert.equal(named.code, 0);
  assert.doesNotMatch(named.out, /at any version/);

  const failing = await cli(["check", "npm", "lodash", "4.18.1"], (url) =>
    url.includes("/packages/") ? { status: 500, body: "oops" } : cleanVersion("lodash"),
  );
  assert.equal(failing.code, 0);
  assert.doesNotMatch(failing.out, /at any version/);
  assert.match(failing.out, /No advisory known to Cantina Intel affects it/);
});

test("check --json prints the server's answer and asks nothing more", async () => {
  const { code, calls, out } = await cli(["check", "npm", "left-pad", "1.0.0", "--json"], cleanVersion("left-pad"));

  assert.equal(code, 0);
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(out), cleanVersion("left-pad").body);
});

test("check exits 2 for what the server does not know", async () => {
  const { code, err } = await cli(["check", "cobol", "x", "1.0.0"], {
    status: 404,
    body: "# Not found\n",
  });

  assert.equal(code, 2);
  assert.match(err, /cobol/);
});

test("a wrong command, option or severity prints the usage and exits 2", async () => {
  const command = await cli(["frobnicate"]);
  const option = await cli(["scan", "--nope"]);
  const severity = await cli(["scan", "--min-severity", "scary"]);

  for (const { code, err } of [command, option, severity]) {
    assert.equal(code, 2);
    assert.match(err, /Usage:/);
  }
});

test("--help prints the usage and exits 0", async () => {
  const { code, out } = await cli(["--help"]);

  assert.equal(code, 0);
  assert.match(out, /Usage:/);
  assert.match(out, /cantina-intel scan/);
});

test("a server that cannot be reached exits 2", async () => {
  const dir = await project({ "package-lock.json": LOCKFILE });
  const err: string[] = [];

  const code = await run(["scan", dir], {
    cwd: dir,
    env: {},
    stdout: () => {},
    stderr: (text) => err.push(text),
    fetch: async () => {
      throw new TypeError("fetch failed");
    },
  });

  assert.equal(code, 2);
  assert.match(err.join("\n"), /Could not reach https:\/\/intel\.cantina\.security/);
});

test("advisory prints the server's page for an id", async () => {
  const { code, calls, out } = await cli(["advisory", "GHSA-35jh-r3h4-6jhm"], {
    body: "# GHSA-35jh-r3h4-6jhm\n\nCommand injection in lodash\n",
  });

  assert.equal(code, 0);
  assert.equal(calls[0]?.url, `${ORIGIN}/advisories/GHSA-35jh-r3h4-6jhm.md`);
  assert.equal(out, "# GHSA-35jh-r3h4-6jhm\n\nCommand injection in lodash");
});

test("advisory --json prints the OSV record", async () => {
  const osv = { id: "GHSA-35jh-r3h4-6jhm", affected: [] };

  const { code, calls, out } = await cli(
    ["advisory", "GHSA-35jh-r3h4-6jhm", "--json"],
    { body: osv },
  );

  assert.equal(code, 0);
  assert.equal(calls[0]?.url, `${ORIGIN}/advisories/GHSA-35jh-r3h4-6jhm.json`);
  assert.deepEqual(JSON.parse(out), osv);
});

test("advisory exits 2 for an id the server does not have", async () => {
  const { code, err } = await cli(["advisory", "GHSA-aaaa-bbbb-cccc"], {
    status: 404,
    body: "# Not found\n",
  });

  assert.equal(code, 2);
  assert.match(err, /no advisory GHSA-aaaa-bbbb-cccc/);
});

test("package prints the page of a scoped name", async () => {
  const { code, calls, out } = await cli(["package", "npm", "@sveltejs/kit"], {
    body: "# npm: @sveltejs/kit\n",
  });

  assert.equal(code, 0);
  assert.equal(calls[0]?.url, `${ORIGIN}/packages/npm/%40sveltejs/kit.md`);
  assert.equal(out, "# npm: @sveltejs/kit");
});

test("package says --json is not served, and asks nothing", async () => {
  const { code, calls, err } = await cli(["package", "npm", "vite", "--json"]);

  assert.equal(code, 2);
  assert.equal(calls.length, 0);
  assert.match(err, /markdown only/);
});

test("advisory and package print their usage without their arguments", async () => {
  const advisory = await cli(["advisory"]);
  const named = await cli(["package", "npm"]);

  for (const { code, err } of [advisory, named]) {
    assert.equal(code, 2);
    assert.match(err, /Usage: cantina-intel/);
  }
});
