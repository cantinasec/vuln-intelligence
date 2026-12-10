import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, resolve } from "node:path";
import { parseArgs } from "node:util";
import { NOTHING_KNOWN, readBaseline, writeBaseline } from "./baseline.ts";
import {
  type Client,
  checkLockfile,
  checkVersion,
  namesAnyAdvisory,
  DEFAULT_ORIGIN,
  IntelError,
  SEVERITIES,
  type Severity,
} from "./api.ts";
import { init } from "./init.ts";
import { findLockfiles } from "./lockfiles.ts";
import { advisory, packagePage } from "./lookup.ts";
import {
  advisoryHint,
  counts,
  renderProject,
  renderVersion,
} from "./report.ts";

const CLEAN = 0;
const AFFECTED = 1;
const FAILED = 2;
const LOWEST_SEVERITY: Severity = "low";

const USAGE = `Usage:
  cantina-intel scan [path...]                      Check every package a project's lockfile pins
  cantina-intel check <ecosystem> <name> <version>  Check one version of one package
  cantina-intel advisory <id>                       Read one advisory, by GHSA or CVE id
  cantina-intel package <ecosystem> <name>          Read every advisory that names a package
  cantina-intel init [directory]                    Write a GitHub workflow that scans every day

A path is a lockfile, or a directory holding one (default: the current directory).

Options:
  --json                  Print the server's answer as JSON (not for package)
  --baseline <file>       scan: leave out the findings this file already holds
  --write-baseline <file> scan: write today's findings to this file, and exit 0
  --min-severity <level>  Count only advisories at least this severe: ${SEVERITIES.slice(0, 4).join(", ")}
  -h, --help              Print this help
  -v, --version           Print the version

Exit code: 0 when nothing is affected, 1 when something is, 2 on an error.
The lockfile is sent to ${DEFAULT_ORIGIN}, read in memory and not stored.`;

/** What the CLI touches outside itself, so a test can stand in for it. */
export type Io = {
  cwd: string;
  env: Record<string, string | undefined>;
  fetch: typeof fetch;
  stdout: (text: string) => void;
  stderr: (text: string) => void;
};

export type Options = {
  json: boolean;
  min: Severity;
  /** The file of findings a scan leaves out. */
  baseline?: string;
  /** The file a scan writes its findings to. */
  writeBaseline?: string;
};

type Command = (
  args: string[],
  client: Client,
  options: Options,
  io: Io,
) => Promise<number>;

const COMMANDS: Record<string, Command> = {
  scan,
  check,
  advisory,
  package: packagePage,
  init,
};

/** Runs one command and gives its exit code. */
export async function run(argv: string[], io: Io): Promise<number> {
  let parsed: ReturnType<typeof parse>;
  try {
    parsed = parse(argv);
  } catch (error) {
    io.stderr(`${error instanceof Error ? error.message : error}\n\n${USAGE}`);
    return FAILED;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    io.stdout(USAGE);
    return CLEAN;
  }
  if (values.version) {
    io.stdout(version());
    return CLEAN;
  }

  const [name = "", ...args] = positionals;
  const command = COMMANDS[name];
  const min = values["min-severity"] ?? LOWEST_SEVERITY;
  if (!isSeverity(min) || !command) {
    io.stderr(USAGE);
    return FAILED;
  }
  const client: Client = {
    origin: io.env.CANTINA_INTEL_URL ?? DEFAULT_ORIGIN,
    fetch: io.fetch,
  };
  const options: Options = {
    json: values.json ?? false,
    min,
    baseline: values.baseline,
    writeBaseline: values["write-baseline"],
  };
  try {
    return await command(args, client, options, io);
  } catch (error) {
    if (!(error instanceof IntelError)) throw error;
    io.stderr(error.message);
    return FAILED;
  }
}

async function scan(
  targets: string[],
  client: Client,
  { json, min, baseline, writeBaseline: baselineToWrite }: Options,
  io: Io,
): Promise<number> {
  const isKnown = baseline
    ? await readBaseline(resolve(io.cwd, baseline))
    : NOTHING_KNOWN;
  const paths = targets.length > 0 ? targets : ["."];
  const files = (
    await Promise.all(
      paths.map((path) => findLockfiles(resolve(io.cwd, path))),
    )
  ).flat();

  // One at a time: the server limits how many checks a minute it takes.
  const answers = [];
  for (const file of files) {
    answers.push({
      file,
      check: await checkLockfile(client, await readFile(file, "utf8")),
    });
  }

  const affected = answers.flatMap(({ check }) => check.affected);
  if (baselineToWrite) {
    const count = await writeBaseline(
      resolve(io.cwd, baselineToWrite),
      affected,
    );
    io.stdout(
      `Wrote ${count} known ${count === 1 ? "finding" : "findings"} to ${baselineToWrite}`,
    );
    return CLEAN;
  }

  if (json) {
    io.stdout(
      JSON.stringify(
        answers.map(({ file, check }) => ({ file, ...check })),
        null,
        2,
      ),
    );
  } else {
    for (const { file, check } of answers) {
      io.stdout(`${renderProject(basename(file), check, min, isKnown)}\n`);
    }
    io.stdout(advisoryHint(client.origin));
  }
  return exitCode(
    affected.filter((hit) => !isKnown(hit)),
    min,
  );
}

async function check(
  args: string[],
  client: Client,
  { json, min }: Options,
  io: Io,
): Promise<number> {
  const [ecosystem, name, version] = args;
  if (!ecosystem || !name || !version || args.length > 3) {
    io.stderr(USAGE);
    return FAILED;
  }
  const answer = await checkVersion(client, { ecosystem, name, version });
  if (json) {
    io.stdout(JSON.stringify(answer, null, 2));
    return exitCode(answer.affected, min);
  }
  // A clean answer looks the same for a misspelled name, so say whether any
  // advisory names the package at all. Asked only then: one more request.
  const clean = answer.affected.length === 0 && answer.unclear.length === 0;
  const namedAnywhere = clean
    ? await namesAnyAdvisory(client, answer)
    : null;
  io.stdout(
    `${renderVersion(answer, min, namedAnywhere)}\n\n${advisoryHint(client.origin)}`,
  );
  return exitCode(answer.affected, min);
}

function exitCode(
  affected: { severity: Severity; status: string }[],
  min: Severity,
): number {
  return affected.some((advisory) => counts(advisory, min)) ? AFFECTED : CLEAN;
}

function parse(argv: string[]) {
  return parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      json: { type: "boolean" },
      "min-severity": { type: "string" },
      baseline: { type: "string" },
      "write-baseline": { type: "string" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" },
    },
  });
}

function isSeverity(text: string): text is Severity {
  return (SEVERITIES as readonly string[]).includes(text);
}

function version(): string {
  // From package.json, which sits one level up from both src and dist.
  const manifest: { version: string } = createRequire(import.meta.url)(
    "../package.json",
  );
  return manifest.version;
}
