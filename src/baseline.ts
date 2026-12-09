import { readFile, writeFile } from "node:fs/promises";
import { IntelError } from "./api.ts";

const VERSION = 1;

/**
 * What a baseline remembers of a finding: the package and the advisory, not
 * the version, so a known advisory stays known until the package leaves it.
 */
export type Finding = { ecosystem: string; name: string; advisory: string };

/** Whether a finding was already there when the baseline was written. */
export type IsKnown = (finding: Finding) => boolean;

export const NOTHING_KNOWN: IsKnown = () => false;

/** The findings a baseline file holds, as the test a scan leaves them out by. */
export async function readBaseline(file: string): Promise<IsKnown> {
  const text = await readFile(file, "utf8").catch(() => null);
  if (text === null) {
    throw new IntelError(
      `No baseline at ${file}. Write it with \`cantina-intel scan --write-baseline ${file}\`.`,
    );
  }
  const known = new Set(findingsIn(text, file).map(keyOf));
  return (finding) => known.has(keyOf(finding));
}

/** Writes the findings as a baseline, in a stable order, and counts them. */
export async function writeBaseline(
  file: string,
  findings: Finding[],
): Promise<number> {
  const byKey = new Map(findings.map((finding) => [keyOf(finding), finding]));
  const known = [...byKey.keys()].sort().map((key) => {
    const { ecosystem, name, advisory } = byKey.get(key) as Finding;
    return { ecosystem, name, advisory };
  });
  await writeFile(
    file,
    `${JSON.stringify({ version: VERSION, known }, null, 2)}\n`,
  );
  return known.length;
}

function keyOf({ ecosystem, name, advisory }: Finding): string {
  return [ecosystem, name, advisory].join(" ");
}

function findingsIn(text: string, file: string): Finding[] {
  const unreadable = new IntelError(
    `${file} is not a baseline this version of the CLI reads.`,
  );
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw unreadable;
  }
  const { version, known } = (parsed ?? {}) as Record<string, unknown>;
  if (version !== VERSION || !Array.isArray(known) || !known.every(isFinding)) {
    throw unreadable;
  }
  return known;
}

function isFinding(value: unknown): value is Finding {
  if (typeof value !== "object" || value === null) return false;
  const { ecosystem, name, advisory } = value as Record<string, unknown>;
  return [ecosystem, name, advisory].every((part) => typeof part === "string");
}
