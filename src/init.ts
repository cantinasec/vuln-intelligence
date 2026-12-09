import { mkdir, stat, writeFile } from "node:fs/promises";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { type Client, IntelError, readPage } from "./api.ts";
import { findLockfiles } from "./lockfiles.ts";
import type { Io } from "./run.ts";

const WORKFLOW_PATH = ".github/workflows/cantina-intel-watch.yml";
// The skill an agent follows to set the same workflow up: its one source.
const SKILL_PATH = "/.well-known/agent-skills/cantina-intel-watch/SKILL.md";
const WORKFLOW_FENCE = /```yaml\n([\s\S]*?)\n```/;
const LOCKFILE_LINE = /^(\s*LOCKFILE: ).*$/m;
const UNREADABLE =
  "Cantina Intel's watch workflow could not be read. This version of the CLI may be too old for it.";

/**
 * Writes the workflow that checks a repository's lockfile every day, with no
 * agent to set it up. Nothing is committed or pushed.
 */
export async function init(
  args: string[],
  client: Client,
  _options: unknown,
  io: Io,
): Promise<number> {
  if (args.length > 1) {
    throw new IntelError("Usage: cantina-intel init [directory]");
  }
  const target = resolve(io.cwd, args[0] ?? ".");
  const [lockfile, ...others] = await findLockfiles(target);
  if (!lockfile) throw new IntelError(`No lockfile in ${target}.`);
  const root = await repositoryRoot(target);
  const file = join(root, WORKFLOW_PATH);
  if (await exists(file)) {
    throw new IntelError(
      `${WORKFLOW_PATH} is already there. Delete it to write it again.`,
    );
  }

  const watched = relative(root, lockfile).split(sep).join("/");
  const workflow = withLockfile(
    await readPage(client, SKILL_PATH, UNREADABLE),
    watched,
  );
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, `${workflow}\n`);

  io.stdout(
    [
      `Wrote ${WORKFLOW_PATH}`,
      "",
      `Once a day it sends ${watched} to ${client.origin} and keeps one issue in step with the answer: opened when a package is affected, closed when none is. It needs no secret.`,
      ...(others.length > 0
        ? [
            "",
            `It watches one lockfile. Not watched: ${others.map((path) => basename(path)).join(", ")}. Change LOCKFILE in the file to watch another.`,
          ]
        : []),
      "",
      "Next: commit the file on a branch and open a pull request.",
    ].join("\n"),
  );
  return 0;
}

/** The workflow the skill gives, set to watch one lockfile. */
function withLockfile(skill: string, lockfile: string): string {
  const workflow = WORKFLOW_FENCE.exec(skill)?.[1];
  if (!workflow || !LOCKFILE_LINE.test(workflow)) {
    throw new IntelError(UNREADABLE);
  }
  // Quoted only when YAML could read the path as something else.
  const value = /^[\w./-]+$/.test(lockfile) ? lockfile : JSON.stringify(lockfile);
  return workflow.replace(LOCKFILE_LINE, (_line, key: string) => key + value);
}

/** The nearest directory at or above `from` that holds `.git`, else `from`. */
async function repositoryRoot(from: string): Promise<string> {
  for (let directory = from; ; directory = dirname(directory)) {
    if (await exists(join(directory, ".git"))) return directory;
    if (directory === dirname(directory)) return from;
  }
}

async function exists(path: string): Promise<boolean> {
  return (await stat(path).catch(() => null)) !== null;
}
