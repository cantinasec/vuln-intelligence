import { gzipSync } from "node:zlib";

export const DEFAULT_ORIGIN = "https://intel.cantina.security";

/** Most severe first, as the server names them. */
export const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "unknown",
] as const;
export type Severity = (typeof SEVERITIES)[number];

/** One advisory that affects an installed version. */
export type Advisory = {
  advisory: string;
  cve: string | null;
  /** The advisory's page, as a path of the server. */
  url: string;
  severity: Severity;
  status: string;
  epss: number | null;
  fixVersions: string[];
  advice: string;
};

type Pinned = { ecosystem: string; name: string; version: string };

/** The server's answer for a lockfile. */
export type ProjectCheck = {
  /** How many packages were judged, by ecosystem. */
  checked: Record<string, number>;
  affectedPackages: number;
  affected: (Pinned & Advisory)[];
  /** An advisory names the package with a range that does not read. */
  unclear: (Pinned & { advisory: string })[];
  /** Packages of ecosystems whose versions are not judged, by ecosystem. */
  unsupported: Record<string, number>;
  /** Entries without a package name and one exact version. */
  unreadable: number;
};

/** The server's answer for one version of one package. */
export type VersionCheck = Pinned & {
  affected: (Advisory & { publisherWarning: string | null })[];
  /** The ids of advisories whose range does not read. */
  unclear: string[];
};

export type Client = { origin: string; fetch: typeof fetch };

/** A failure worth showing the user as it is, without a stack. */
export class IntelError extends Error {}

/** What the advisories say about every package a lockfile pins. */
export function checkLockfile(
  client: Client,
  text: string,
): Promise<ProjectCheck> {
  return ask(client, "/check", {
    method: "POST",
    headers: { "Content-Encoding": "gzip" },
    body: gzipSync(text),
  });
}

/** What the advisories say about one version of one package. */
export function checkVersion(
  client: Client,
  { ecosystem, name, version }: Pinned,
): Promise<VersionCheck> {
  return ask(
    client,
    `/check/${addressOf(ecosystem, name, `${version}.json`)}`,
    {},
    `Cantina Intel cannot check ${name} ${version} of ${ecosystem}: it does not judge that ecosystem, or the name is not one.`,
  );
}

/**
 * One of the server's pages, as the markdown it serves.
 *
 * @param notFound what to say when the server has no such page.
 */
export async function readPage(
  client: Client,
  path: string,
  notFound: string,
): Promise<string> {
  const response = await request(client, path, {}, "text/markdown", notFound);
  if (!response.ok) {
    throw new IntelError(`${client.origin} answered ${response.status}.`);
  }
  return (await response.text()).trimEnd();
}

/** What the server's package page says when no advisory names the package. */
const NO_ADVISORY_NAMES_IT = "No advisory in this feed names this package.";

/**
 * Whether any advisory names a package, at any version: false when none
 * does, which is also what a misspelled name gets. Null when the server could
 * not say, so a caller treats the question as unanswered rather than failing.
 */
export async function namesAnyAdvisory(
  client: Client,
  { ecosystem, name }: { ecosystem: string; name: string },
): Promise<boolean | null> {
  try {
    const page = await readPage(
      client,
      `/packages/${addressOf(ecosystem, name)}.md`,
      `No page for ${name}.`,
    );
    return !page.includes(NO_ADVISORY_NAMES_IT);
  } catch {
    return null;
  }
}

/** One of the server's JSON documents, for a caller that only passes it on. */
export function askJson(
  client: Client,
  path: string,
  notFound: string,
): Promise<unknown> {
  return ask(client, path, {}, notFound);
}

async function ask<T>(
  client: Client,
  path: string,
  init: RequestInit,
  notFound?: string,
): Promise<T> {
  const response = await request(
    client,
    path,
    init,
    "application/json",
    notFound,
  );
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(body)) {
    throw new IntelError(
      refusal(body) ?? `${client.origin} answered ${response.status}.`,
    );
  }
  return body as T;
}

/** The server's answer, or the error for the failures every request shares. */
async function request(
  client: Client,
  path: string,
  init: RequestInit,
  accept: string,
  notFound?: string,
): Promise<Response> {
  let response: Response;
  try {
    response = await client.fetch(`${client.origin}${path}`, {
      ...init,
      headers: { ...init.headers, Accept: accept },
    });
  } catch {
    throw new IntelError(`Could not reach ${client.origin}.`);
  }
  if (response.status === 429) {
    throw new IntelError(
      "Cantina Intel's rate limit is reached. Try again in a minute.",
    );
  }
  if (response.status === 404 && notFound) throw new IntelError(notFound);
  return response;
}

/**
 * Path segments for an address. A scoped npm name and a Go module path keep
 * their slashes.
 */
export function addressOf(...parts: string[]): string {
  return parts
    .flatMap((part) => part.split("/"))
    .map(encodeURIComponent)
    .join("/");
}

/** The server's own words for why it refused, when it gave any. */
function refusal(body: unknown): string | null {
  if (!isRecord(body) || typeof body.error !== "string") return null;
  return typeof body.help === "string"
    ? `${body.error}. ${body.help}`
    : body.error;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
