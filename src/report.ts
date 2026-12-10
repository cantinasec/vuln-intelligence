import {
  type Advisory,
  type ProjectCheck,
  SEVERITIES,
  type Severity,
  type VersionCheck,
} from "./api.ts";
import type { IsKnown } from "./baseline.ts";

const NOT_SAFE = "That does not mean they are safe.";
const NOT_SAFE_ONE = "That does not mean it is safe.";
// The longest of each: "critical" and "maintainer-published".
const SEVERITY_WIDTH = 8;
const STATUS_WIDTH = 20;

// The statuses to act on first, most urgent first, as the server names them.
const MALWARE = "malware";
const URGENT_STATUSES = [MALWARE, "exploited"];

/**
 * Whether an advisory counts under a threshold. Unknown severity always
 * does, and so does a malicious package: it is removed, however it is rated.
 */
export function counts(
  { severity, status }: Pick<Advisory, "severity" | "status">,
  min: Severity,
): boolean {
  return (
    status === MALWARE ||
    severity === "unknown" ||
    SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(min)
  );
}

/**
 * A lockfile's answer for a person to read.
 *
 * @param file the lockfile's name, as the summary line shows it.
 * @param isKnown the findings a baseline leaves out.
 */
export function renderProject(
  file: string,
  check: ProjectCheck,
  min: Severity,
  isKnown: IsKnown,
): string {
  const fresh = check.affected.filter((hit) => !isKnown(hit));
  const shown = fresh.filter((hit) => counts(hit, min));
  const packages = groupByPackage(shown);
  const checked = Object.values(check.checked).reduce((a, b) => a + b, 0);
  const lines = [
    `${file}: ${counted(checked, "package")} checked, ${packages.size} affected`,
  ];
  for (const [title, advisories] of packages) {
    lines.push("", title, ...advisories.map(advisoryLine));
  }
  lines.push(...hiddenLines(fresh.length - shown.length, min));
  const known = check.affected.length - fresh.length;
  if (known > 0) {
    lines.push(
      "",
      `${counted(known, "finding")} already in the baseline ${known === 1 ? "is" : "are"} not shown.`,
    );
  }
  if (check.unclear.length > 0) {
    lines.push(
      "",
      "Could not tell: an advisory names these with a range that does not read.",
      ...check.unclear.map(
        (pin) => `  ${packageTitle(pin)}  ${pin.advisory}`,
      ),
    );
  }
  const unsupported = Object.entries(check.unsupported);
  if (unsupported.length > 0 || check.unreadable > 0) {
    lines.push(
      "",
      ...unsupported.map(
        ([ecosystem, count]) =>
          `Not checked: ${counted(count, "package")} of ${ecosystem}, whose versions are not judged yet.`,
      ),
      ...(check.unreadable > 0
        ? [
            `Not checked: ${counted(check.unreadable, "entry", "entries")} without a name and one exact version.`,
          ]
        : []),
    );
  }
  if (check.affected.length === 0) {
    lines.push("", `No package is affected by a known advisory. ${NOT_SAFE}`);
  }
  return lines.join("\n");
}

/**
 * The order a person should act in, as the server orders a lockfile's
 * findings: malicious packages first, then exploited, then the most severe,
 * then the highest EPSS score (an advisory without one last).
 */
export function byUrgency(
  a: Pick<Advisory, "status" | "severity" | "epss">,
  b: Pick<Advisory, "status" | "severity" | "epss">,
): number {
  const status = statusRank(a.status) - statusRank(b.status);
  if (status !== 0) return status;
  const severity =
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
  if (severity !== 0) return severity;
  return (b.epss ?? -1) - (a.epss ?? -1);
}

/**
 * One version's answer for a person to read.
 *
 * @param namedAnywhere whether any advisory names the package at all, when
 *   nothing affects this version: false adds a hint to check the name's
 *   spelling, since a misspelled name gets the same clean answer.
 */
export function renderVersion(
  check: VersionCheck,
  min: Severity,
  namedAnywhere: boolean | null = null,
): string {
  const shown = check.affected
    .filter((advisory) => counts(advisory, min))
    .sort(byUrgency);
  const lines = [packageTitle(check)];
  for (const advisory of shown) {
    lines.push(advisoryLine(advisory));
    if (advisory.publisherWarning) {
      lines.push(`    ${advisory.publisherWarning}`);
    }
  }
  lines.push(...hiddenLines(check.affected.length - shown.length, min));
  if (check.unclear.length > 0) {
    lines.push(
      "",
      `Could not tell for ${check.unclear.join(", ")}: the range does not read.`,
    );
  }
  if (check.affected.length === 0) {
    lines.push(
      `  No advisory known to Cantina Intel affects it. ${NOT_SAFE_ONE}`,
    );
    if (namedAnywhere === false) {
      lines.push(
        `  No advisory names ${check.name} at any version. If you expected one, check the name is spelled as the registry has it.`,
      );
    }
  }
  return lines.join("\n");
}

/** Where to read any advisory a report names. */
export function advisoryHint(origin: string): string {
  return `Read an advisory at ${origin}/advisories/<id>.md`;
}

/** Where a status stands among the urgent ones; every other status after them. */
function statusRank(status: string): number {
  const rank = URGENT_STATUSES.indexOf(status);
  return rank === -1 ? URGENT_STATUSES.length : rank;
}

function groupByPackage<T extends Parameters<typeof packageTitle>[0]>(
  affected: T[],
): Map<string, T[]> {
  const packages = new Map<string, T[]>();
  for (const hit of affected) {
    const title = packageTitle(hit);
    packages.set(title, [...(packages.get(title) ?? []), hit]);
  }
  return packages;
}

function packageTitle(pin: {
  ecosystem: string;
  name: string;
  version: string;
}): string {
  return `${pin.name} ${pin.version} (${pin.ecosystem})`;
}

function advisoryLine({ severity, advisory, status, advice }: Advisory): string {
  return `  ${severity.padEnd(SEVERITY_WIDTH)}  ${advisory}  ${status.padEnd(STATUS_WIDTH)}  ${advice}`;
}

function hiddenLines(hidden: number, min: Severity): string[] {
  if (hidden === 0) return [];
  const verb = hidden === 1 ? "is" : "are";
  return [
    "",
    `${counted(hidden, "advisory", "advisories")} below ${min} ${verb} not shown.`,
  ];
}

/** "1 package", "1,204 packages". */
function counted(count: number, one: string, many = `${one}s`): string {
  return `${count.toLocaleString("en-US")} ${count === 1 ? one : many}`;
}
