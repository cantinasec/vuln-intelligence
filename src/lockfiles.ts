import { readdir, stat } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { IntelError } from "./api.ts";

/** The lockfiles Cantina Intel reads, in the order they are looked for. */
export const LOCKFILE_NAMES = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  "Cargo.lock",
  "go.mod",
  "mix.lock",
  "Package.resolved",
  "requirements.txt",
  "poetry.lock",
  "uv.lock",
  "Pipfile.lock",
  "packages.lock.json",
];

// A manifest holds version ranges, not what is installed: its lockfile does.
const MANIFEST = "package.json";

/**
 * The lockfiles a target stands for: the file itself, or every lockfile
 * directly inside a directory. A package.json stands for its directory.
 */
export async function findLockfiles(target: string): Promise<string[]> {
  const stats = await stat(target).catch(() => null);
  if (!stats) throw new IntelError(`No such file or directory: ${target}`);
  if (stats.isFile() && basename(target) !== MANIFEST) return [target];

  const directory = stats.isFile() ? dirname(target) : target;
  const present = new Set(await readdir(directory));
  const found = LOCKFILE_NAMES.filter((name) => present.has(name));
  if (found.length === 0) {
    throw new IntelError(
      [
        `No lockfile in ${directory}.`,
        `Cantina Intel reads ${LOCKFILE_NAMES.join(", ")}.`,
        "A package.json alone holds version ranges, not installed versions: create its lockfile with `npm install --package-lock-only`.",
      ].join("\n"),
    );
  }
  return found.map((name) => join(directory, name));
}
