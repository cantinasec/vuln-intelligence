import { addressOf, askJson, type Client, IntelError, readPage } from "./api.ts";
import type { Io, Options } from "./run.ts";

const ADVISORY_USAGE = "Usage: cantina-intel advisory <GHSA or CVE id>";
const PACKAGE_USAGE = "Usage: cantina-intel package <ecosystem> <name>";

/** Prints one advisory: the server's page, or its OSV record with --json. */
export async function advisory(
  args: string[],
  client: Client,
  { json }: Options,
  io: Io,
): Promise<number> {
  const [id] = args;
  if (!id || args.length > 1) throw new IntelError(ADVISORY_USAGE);
  const path = `/advisories/${addressOf(id)}`;
  const notFound = `Cantina Intel has no advisory ${id}.`;
  io.stdout(
    json
      ? JSON.stringify(await askJson(client, `${path}.json`, notFound), null, 2)
      : await readPage(client, `${path}.md`, notFound),
  );
  return 0;
}

/** Prints every advisory that names a package, at any version. */
export async function packagePage(
  args: string[],
  client: Client,
  { json }: Options,
  io: Io,
): Promise<number> {
  const [ecosystem, name] = args;
  if (!ecosystem || !name || args.length > 2) {
    throw new IntelError(PACKAGE_USAGE);
  }
  if (json) {
    throw new IntelError(
      "A package's advisories come as markdown only. For JSON, read one with `cantina-intel advisory <id> --json`.",
    );
  }
  io.stdout(
    await readPage(
      client,
      `/packages/${addressOf(ecosystem, name)}.md`,
      `Cantina Intel has no page for ${name} of ${ecosystem}.`,
    ),
  );
  return 0;
}
