# vexpath

[![reachable](docs/badge.svg)](https://vexpath.onrender.com/p/unknown122-coder/vexpath)
[![PyPI](https://img.shields.io/pypi/v/vexpath)](https://pypi.org/project/vexpath/)
[![CI](https://github.com/Unknown122-coder/vexpath/actions/workflows/ci.yml/badge.svg)](https://github.com/Unknown122-coder/vexpath/actions/workflows/ci.yml)
[![Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

The first badge is this project scanning itself, and it links to the report
behind it. It says *none reachable* rather than *passing*, because a count of
findings nobody can reach is the only number worth putting on a README. It is
a committed file, rendered each week by this repository's own CI from a scan
against the published corpus rather than fetched from the platform: a badge
served by a host that sleeps is a broken image at the top of the page for
whoever arrives first.

An open platform that turns a Software Bill of Materials (SBOM) into an honest answer to one question: **of all the known vulnerabilities in my dependencies, which ones can actually hurt me?**

It ingests SBOMs (CycloneDX, SPDX) or generates them from a repository, matches every component against public advisory databases, then performs **reachability analysis**: it builds a call graph of the user's code and its dependencies, extracts the exact functions that each advisory's fix commit touched, and checks whether those functions are reachable from the application's entry points. The result is published as a signed **OpenVEX** document and an **in-toto attestation**, enforced in CI by a **policy engine**, and surfaced on a hosted web platform with public report pages, per-package vulnerability pages and a README badge.

> Status: **released and deployed** (2026-11-24).
> [`vexpath` 0.1.7 on PyPI](https://pypi.org/project/vexpath/), the platform
> live at [vexpath.onrender.com](https://vexpath.onrender.com), and an advisory
> corpus of 19,934 advisories with 29,077 vulnerable symbols across
> 830 packages as of 2026-12-11 — published with every release,
> downloaded by `vexpath advisory pull`, and refreshed daily so it does not
> decay. The scanner reads seven
> lockfile formats and both SBOM standards, matches against a
> reproducible advisory corpus, and reports in table, JSON, Markdown and
> SARIF. Reachability analysis runs as part of `vexpath scan`: it graphs the
> project and its installed dependencies, searches for each advisory's
> vulnerable symbols, and clears a finding only when no path reaches them.
> Symbols come from the advisory's fix commit, extracted by a worker that
> crawls upstream repositories, and `vexpath reach` explains any single verdict
> in full. **Measured on five real repositories: 68 of 146 findings cleared as
> unreachable, from 28 of 38 on Flask to 0 of 9 on httpx.** Every clearance
> passed the benchmark's rule checks, which confirm the tool followed its own
> rules, not that each verdict was independently proven right. See [docs/05-roadmap.md](docs/05-roadmap.md) for the full
> run and what limits it.
>
> The hosted platform is built: sign in with GitHub, projects, API keys, scan
> upload, the finding page with its call-path viewer, the scan diff,
> suppressions, webhooks, the policy editor, public report pages and the
> badge — all server-rendered with **no JavaScript anywhere**, asserted by a
> Playwright suite that drives the whole interface with script disabled. The
> GitHub Action is on the Marketplace, and a release publishes to PyPI and
> GHCR, produces SLSA provenance and redeploys the platform on its own.
> Attaching the corpus is the one step a human still does, because building
> one takes hours and no CI job lives that long — so a release stays a
> draft until it is attached, and `latest` does not move until then.
>
> What is left is corpus work rather than engineering. **34.4 % of the 7,758
> PyPI advisories that have a fix to diff carry a high- or medium-confidence
> symbol** (measured 2026-12-11), against the 60–75 % this design targets — so a finding against a
> package whose advisories are not yet extracted comes back *under
> investigation* rather than cleared. The other 12,176 PyPI records are
> malicious-package advisories, which have no fix and for which reachability
> is the wrong question; they are excluded from that figure deliberately,
> because including them reports 13.4 % and makes a working corpus look
> broken. The daily refresh chips at the gap. And the run measured above is
> five repositories, not the twenty-five in the benchmark manifest. Both are
> written up under *Symbol coverage is the real limit* in
> [limitations](docs/guide/limitations.md).
>
> The conclusions are publishable: `vexpath vex export` writes OpenVEX 0.2.0 or
> CycloneDX VEX, `vexpath attest sign` wraps either in a signed in-toto
> attestation, and `vexpath scan --policy` gates a build on them in CEL.

## Documentation

**Using it:** [quickstart](docs/guide/quickstart.md) ·
[how reachability works](docs/guide/how-reachability-works.md) ·
[limitations](docs/guide/limitations.md) ·
[verifying attestations](docs/guide/verifying-attestations.md) ·
[the GitHub Action](apps/action/README.md)

**Running it:** [deployment](docs/09-deployment.md) ·
[releasing](docs/10-release.md)

**How it is built:** [architecture](docs/01-architecture.md) ·
[data model](docs/02-data-model.md) ·
[reachability design](docs/03-reachability-design.md) ·
[API and CLI](docs/04-api-and-cli.md) ·
[roadmap](docs/05-roadmap.md) ·
[threat model](docs/06-threat-model.md) ·
[standards](docs/07-standards.md) ·
[decisions](docs/adr/)

Start with [limitations](docs/guide/limitations.md) if you are deciding
whether to trust it. It is the page that says what this does badly.

## Quick start

```bash
make install                       # create the virtualenv and install every workspace member
make check                         # lint, type-check and run the unit tests

# Scan something, offline and reproducibly, against the committed test corpus.
export VEXPATH_ADVISORY_SNAPSHOT_DIR=testdata/advisories
uv run vexpath scan testdata/repos/direct-call

# Now your own project, against the published corpus. `pull` is the one to
# use: it downloads the corpus *with its vulnerable symbols*, verified against
# its own content hash, and every command finds it afterwards with no flag.
# `advisory sync` downloads advisories straight from OSV, which ships no
# symbols -- so a scan against that reports almost everything as
# `symbols_unknown`, which is honest and useless.
#
# Unset first: the variable set above takes precedence over the downloaded
# corpus, deliberately, so leaving it exported would quietly scan against the
# handful of fixture advisories instead.
unset VEXPATH_ADVISORY_SNAPSHOT_DIR
uv run vexpath advisory pull
uv run vexpath scan .

# Disagree with a verdict? Make it show its work, one advisory at a time.
uv run vexpath reach . --advisory CVE-2024-35195

make up                            # Postgres, migrations, API and seeded advisories
curl localhost:8000/healthz

# Building a corpus yourself, which `advisory pull` exists so that nobody has
# to. Worth doing only for an ecosystem or a fork this project does not
# publish: extraction clones every upstream repository and diffs every fix
# commit, which is hours.
uv run python -m vexpath_worker.main sync-advisories var/corpus --ecosystem PyPI
uv run python -m vexpath_worker.main extract-symbols --batch 500 --cache-root var/repo-cache
uv run python -m vexpath_worker.main export-snapshot var/enriched --ecosystem PyPI
uv run vexpath scan . --snapshot var/enriched

# Refreshing one without throwing that work away. A fresh download carries no
# symbols, and loading it over the database would delete every extracted one,
# so the merge happens over snapshots first.
uv run python -m vexpath_worker.main refresh-corpus var/enriched var/refreshed
```

Extraction is a long crawl, and it is built to be stopped: every advisory's
outcome is committed as it is decided, so run it repeatedly until the backlog
stops shrinking. Nothing it fetches is ever executed.

What a scan says, and what it refuses to say. A finding is cleared only when
the analysis traversed the dependency's own code and found no path to the
functions the fix changed. Everything else is reported. In particular a
dependency whose source could not be read is **under investigation**, never
cleared: a direct call to a vulnerable symbol is still visible, so "reachable"
stays sound, but an absence of paths through code nobody looked at proves
nothing.

Reachability needs the dependencies on disk. By default it reads the
environment the command is running in; point it elsewhere with
`--environment path/to/.venv`, and tell it how the application starts with
`--entry-point mypackage.cli:main`, which beats any inference. `--no-reach`
reports matching alone and says so in the output.

`make help` lists every target. No Node, npm or bundler is involved anywhere (ADR-0011).

## Why this exists

- Dependency scanners report hundreds of CVEs per project; typically fewer than 10 % are exploitable in a given application. Teams drown in noise and stop looking.
- Regulation now demands SBOMs *and* a documented exploitability verdict: the EU Cyber Resilience Act, US federal procurement guidance, and FDA premarket cybersecurity requirements for medical devices.
- The commercial tools that do reachability analysis are expensive and closed. The open-source ecosystem has SBOM generators and scanners but no end-to-end open platform that produces defensible VEX.

## Documentation map

| Doc | What it answers |
|---|---|
| [docs/00-blueprint.md](docs/00-blueprint.md) | What we are building, for whom, what we are *not* building, and how we win |
| [docs/01-architecture.md](docs/01-architecture.md) | System components, data flows, deployment topology, repo layout |
| [docs/02-data-model.md](docs/02-data-model.md) | Database schema and core domain objects |
| [docs/03-reachability-design.md](docs/03-reachability-design.md) | The core algorithm: call graphs, patch diffing, verdicts and confidence |
| [docs/04-api-and-cli.md](docs/04-api-and-cli.md) | REST API surface, CLI commands, GitHub Action interface |
| [docs/05-roadmap.md](docs/05-roadmap.md) | Milestones with acceptance criteria |
| [docs/06-threat-model.md](docs/06-threat-model.md) | How a security tool stays secure itself |
| [docs/07-standards.md](docs/07-standards.md) | Every spec we implement and the exact versions |
| [docs/08-glossary.md](docs/08-glossary.md) | Terms used throughout |
| [docs/adr/](docs/adr/) | Architecture Decision Records |

## Repository layout (monorepo)

```
.
├── apps/
│   ├── api/            FastAPI service: /v1 JSON API and the server-rendered HTML UI
│   ├── worker/         Background jobs: advisory sync, patch diffing, call-graph builds
│   └── action/         GitHub Action wrapping the CLI
├── packages/
│   ├── core/           The analysis library. Decides verdicts. No framework, no database.
│   ├── platform/       Configuration and logging, shared by the API and the workers
│   ├── db/             SQLAlchemy schema, engine helpers and Alembic migrations
│   └── cli/            The `vexpath` command-line tool, built on core
├── infra/              Dockerfile, Docker Compose, Alembic config, deployment manifests
├── tools/              Developer scripts
├── docs/               Design documents, decisions, and docs/guide/ for users
└── testdata/           Frozen advisory snapshot, fixture SBOMs, six fixture repositories
```

The name is settled and recorded in [ADR-0013](docs/adr/0013-the-name-vexpath.md):
**VEX** is the signed exploitability document this tool emits, and **path** is
the call path that is the evidence behind every verdict.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).

Apache 2.0 rather than MIT for the patent grant in section 3. A tool that
analyses other people's dependencies and publishes signed claims about them
will be adopted by companies whose legal review asks about patents, and the
explicit grant removes that question. Per-file licence headers are not used;
the LICENSE file governs the whole repository.
