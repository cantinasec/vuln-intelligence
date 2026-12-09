import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { run } from "../src/run.ts";

const ORIGIN = "https://intel.test";
const WORKFLOW = ".github/workflows/cantina-intel-watch.yml";
const SKILL = [
  "# Watch a project with Cantina Intel",
  "",
  "```yaml",
  "name: Cantina Intel watch",
  "jobs:",
  "  check:",
  "    env:",
  "      LOCKFILE: package-lock.json",
  "      TITLE: Vulnerable dependencies (Cantina Intel)",
  "```",
  "",
  "4. Commit it on a new branch.",
].join("\n");

/** A repository with these files; a name ending in `/` is a directory. */
async function repository(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "cantina-intel-init-"));
  await mkdir(join(root, ".git"));
  for (const [name, text] of Object.entries(files)) {
    await mkdir(join(root, name, ".."), { recursive: true });
    await writeFile(join(root, name), text);
  }
  return root;
}

async function init(cwd: string, args: string[] = [], skill = SKILL) {
  const urls: string[] = [];
  const out: string[] = [];
  const err: string[] = [];
  const code = await run(["init", ...args], {
    cwd,
    env: { CANTINA_INTEL_URL: ORIGIN },
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    fetch: async (url) => {
      urls.push(String(url));
      return new Response(skill);
    },
  });
  return { code, urls, out: out.join("\n"), err: err.join("\n") };
}

test("init writes the skill's workflow, set to the repository's lockfile", async () => {
  const root = await repository({ "pnpm-lock.yaml": "lockfileVersion: '9.0'" });

  const { code, urls, out } = await init(root);

  assert.equal(code, 0);
  assert.deepEqual(urls, [
    `${ORIGIN}/.well-known/agent-skills/cantina-intel-watch/SKILL.md`,
  ]);
  assert.equal(
    await readFile(join(root, WORKFLOW), "utf8"),
    [
      "name: Cantina Intel watch",
      "jobs:",
      "  check:",
      "    env:",
      "      LOCKFILE: pnpm-lock.yaml",
      "      TITLE: Vulnerable dependencies (Cantina Intel)",
      "",
    ].join("\n"),
  );
  assert.match(out, new RegExp(`Wrote ${WORKFLOW}`));
  assert.match(out, /sends pnpm-lock\.yaml to https:\/\/intel\.test/);
  assert.match(out, /open a pull request/);
});

test("init puts the workflow at the repository's root for a lockfile below it", async () => {
  const root = await repository({ "services/api/Cargo.lock": "version = 3" });

  const { code } = await init(join(root, "services/api"));

  assert.equal(code, 0);
  assert.match(
    await readFile(join(root, WORKFLOW), "utf8"),
    /^ {6}LOCKFILE: services\/api\/Cargo\.lock$/m,
  );
});

test("init quotes a path YAML could misread", async () => {
  const root = await repository({ "my app/yarn.lock": "# yarn lockfile v1" });

  await init(root, ["my app"]);

  assert.match(
    await readFile(join(root, WORKFLOW), "utf8"),
    /LOCKFILE: "my app\/yarn\.lock"$/m,
  );
});

test("init names the lockfiles it does not watch", async () => {
  const root = await repository({
    "package-lock.json": "{}",
    "Cargo.lock": "version = 3",
  });

  const { out } = await init(root);

  assert.match(out, /sends package-lock\.json/);
  assert.match(out, /Not watched: Cargo\.lock/);
});

test("init leaves a workflow that is already there", async () => {
  const root = await repository({
    "package-lock.json": "{}",
    [WORKFLOW]: "mine",
  });

  const { code, urls, err } = await init(root);

  assert.equal(code, 2);
  assert.equal(urls.length, 0);
  assert.match(err, /already there/);
  assert.equal(await readFile(join(root, WORKFLOW), "utf8"), "mine");
});

test("init writes nothing without a lockfile", async () => {
  const root = await repository({ "package.json": "{}" });

  const { code, err } = await init(root);

  assert.equal(code, 2);
  assert.match(err, /No lockfile in /);
  await assert.rejects(readFile(join(root, WORKFLOW)));
});

test("init writes nothing when the skill has no workflow to read", async () => {
  const root = await repository({ "package-lock.json": "{}" });

  const { code, err } = await init(root, [], "# Watch a project\n\nNo fence.");

  assert.equal(code, 2);
  assert.match(err, /could not be read/);
  await assert.rejects(readFile(join(root, WORKFLOW)));
});
