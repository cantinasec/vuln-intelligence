# cantina-intel

Vulnerability intelligence for your dependencies, from a terminal or a CI job: check a project against [Cantina Intel](https://intel.cantina.security)'s security advisories. No account, no key, no LLM.

Cantina Intel carries advisories from the day their maintainers publish them, before GitHub reviews them, so it warns about packages Dependabot is still silent on. It also carries the packages GitHub lists as malicious: for one of those the answer is to remove it, not to upgrade it.

## Install

The package is not on npm yet. From a clone:

```sh
npm install
npm run build
npm link
```

It needs Node 20 or later and has no runtime dependencies.

## Scan a project

```sh
cantina-intel scan            # the lockfiles of the current directory
cantina-intel scan ./api      # another directory
cantina-intel scan yarn.lock  # one lockfile
```

```
package-lock.json: 2 packages checked, 1 affected

lodash 4.17.20 (npm)
  high      GHSA-35jh-r3h4-6jhm  reviewed              Upgrade to 4.17.21.
  medium    GHSA-29mw-wpgm-hmr9  reviewed              Upgrade to 4.17.21.

Read an advisory at https://intel.cantina.security/advisories/<id>.md
```

Only affected packages are listed. A scan reads lockfiles, because a `package.json` holds version ranges and not the versions installed; given a `package.json`, it takes the lockfile beside it.

Lockfiles read: `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `go.mod`, `mix.lock`, `Package.resolved`, `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `packages.lock.json`.

## Check one version

```sh
cantina-intel check npm lodash 4.17.20
cantina-intel check go golang.org/x/net 0.20.0
```

Advisories are listed in the order to act on them: malicious packages first, then exploited, then the most severe, then the likeliest to be exploited (EPSS). When none affects the version, `check` also says whether any advisory names the package at all: a misspelled name gets the same clean answer, so "no advisory names it at any version" is the cue to check the spelling.

## Read an advisory or a package

```sh
cantina-intel advisory GHSA-35jh-r3h4-6jhm   # or a CVE id
cantina-intel advisory GHSA-35jh-r3h4-6jhm --json   # its OSV record
cantina-intel package npm lodash             # every advisory that names it
```

Both print the page Cantina Intel serves, as markdown.

## Watch a repository every day

```sh
cantina-intel init
```

Writes `.github/workflows/cantina-intel-watch.yml`, the workflow Cantina Intel's watch skill gives an agent, set to the lockfile found. Once a day it sends that lockfile and keeps one issue in step with the answer: opened when a package is affected, commented on when the list changes, closed when none is. It needs no secret and no agent.

`init` only writes the file. Commit it on a branch and open a pull request.

## Options

| Option | Meaning |
| --- | --- |
| `--json` | Print the server's answer as JSON. Not for `package`. |
| `--min-severity <level>` | Count only advisories at least this severe: `critical`, `high`, `medium`, `low`. An advisory of unknown severity always counts, and so does a malicious package, however it is rated. |
| `--baseline <file>` | `scan`: leave out the findings this file already holds |
| `--write-baseline <file>` | `scan`: write today's findings to this file, and exit 0 |
| `-h`, `--help` | Print the usage |
| `-v`, `--version` | Print the version |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Nothing is affected |
| 1 | Something is affected, at `--min-severity` or above |
| 2 | An error: no lockfile, a refused request, no network |

So a CI job fails on its own:

```yaml
- run: cantina-intel scan --min-severity high
```

## Fail only on what is new

A project with old findings would fail every run until all of them are fixed. A baseline records them once:

```sh
cantina-intel scan --write-baseline cantina-intel-baseline.json
git add cantina-intel-baseline.json
```

```yaml
- run: cantina-intel scan --baseline cantina-intel-baseline.json
```

A scan with `--baseline` leaves out the findings the file holds and exits 1 only for a new one. A finding is a package and an advisory, whatever the version, so it stays known until the package leaves the advisory's range. Write the baseline again to refresh it. `--json` still prints every finding.

## What is sent

A scan sends each lockfile, gzipped, to `https://intel.cantina.security/check`. The server reads it in memory and does not store it. A check sends the ecosystem, name and version in the address.

The server takes 20 scans a minute and 200 an hour from one address, and up to 10,000 packages in one lockfile.

An answer with no advisory means none is known to Cantina Intel. It does not mean the packages are safe.

## Develop

```sh
npm test           # node --test, no network
npm run typecheck
npm run build
```

`CANTINA_INTEL_URL` points the CLI at another server.
