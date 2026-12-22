# Supply chain, build and CI

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A03:2025 Software Supply Chain Failures and A08:2025 Software or Data Integrity Failures;
CWE-829, CWE-494, CWE-353, CWE-78, CWE-349, CWE-540, CWE-1427.

Known-vulnerable dependency versions are found by the OSV lookup in phase 1; this file is about how dependencies, build
steps and repository tooling are wired, which no advisory feed reports.

## Dependencies, lockfiles and registries

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A03:2025; CWE-829, CWE-494, CWE-353.

**Look for** manifests with no committed lockfile, or CI and Dockerfiles that install with the command that rewrites
the lockfile instead of the one that installs exactly what it records; dependencies taken from git URLs, tarball URLs or
branches instead of registry versions or full commit hashes; lockfile entries whose resolved URL points at a host other
than the project's registry, or that lack integrity hashes where the format normally records them; packages imported in
code but declared nowhere (installed by a script, a base image or a parent workspace); internal-looking package names
(company prefix, unscoped, not on the public registry) resolved through a configuration that also searches the public
registry, such as an extra index URL alongside a private one or no scope-to-registry mapping; dependency names that
differ from a well-known package by one character, a swapped separator or a look-alike letter; git submodules that
track a branch or point at a personal fork or an unfamiliar host; code fetched at build or run time with
`curl ... | sh`, `pip install <url>` or dynamic `import()` of a remote URL, without a pinned checksum.

**Confirm** by naming the manifest or lockfile line and the path by which a different, attacker-published artifact
would be installed: the public name that shadows a private one, the mutable branch or URL, or the missing hash.

**False positives:** private names under a scope or namespace that the registry configuration maps only to the private
registry; hash-pinned requirements; registry mirrors that proxy the public registry by design; submodules pinned to a
commit in a repository the same organization controls; look-alike names that are the real, intended package (check the
import and its repository link).

## Install hooks and build scripts

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A03:2025; CWE-829, CWE-494.

**Look for** install-time code in the project or its vendored dependencies: `preinstall`/`postinstall`/`prepare`
scripts, `setup.py` bodies that do more than call setup, `.pth` files (any line starting with `import` runs on every
interpreter start), build plugins and Makefile targets that download and execute, or that read home-directory
credential files, SSH keys, cloud config or environment variables and send them anywhere. Also obfuscated or encoded
payloads (long base64 strings passed to `eval`/`exec`), and hooks added in a change that otherwise only bumps a version.

**Confirm** by quoting the hook and stating what it reads, writes or contacts, and when it runs (install, import,
build).

**False positives:** hooks that compile native code from sources in the package, run the project's own build or set
up git hooks from files in the repository; `.pth` files that only list paths.

## CI/CD pipelines

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A03:2025 and A08:2025; CWE-78, CWE-349, CWE-829.

**Look for** untrusted event data (pull request titles, branch names, commit messages, issue and comment bodies)
interpolated straight into a `run:` script or shell step through the CI's template syntax, where it becomes shell code;
workflows triggered by events from forks that run with secrets or write tokens and also check out and build the
contributor's code; third-party actions, orbs or images referenced by a tag or branch instead of a full commit hash or
digest; token permissions left at the broad default or set to write-all; long-lived deploy or registry tokens available
to every job instead of short-lived federated credentials scoped to the release job; caches or artifacts written by
untrusted (pull request) jobs and restored by trusted (main-branch or release) jobs, or cache keys built from
attacker-controlled values; self-hosted runners used by public-repository workflows; security gates marked
`continue-on-error` or skipped by a path or label filter that a contributor controls.

**Confirm** by naming the trigger, who can fire it, the untrusted value or code, and the secret or write permission in
reach of that step.

**False positives:** untrusted values passed through an environment variable and quoted in the script; fork-triggered
workflows that never check out the contributor's head or that run without secrets; actions owned by the same
organization; caches scoped by branch so pull request jobs cannot write the main branch's entries.

## Build outputs

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025 Security Misconfiguration; CWE-540, CWE-215, CWE-538.

**Look for** production build configuration that emits public source maps or debug symbols, copies `.env` files, test
fixtures, seed data or the `.git` directory into the shipped bundle or image, or inlines server-only environment
variables into client code through a build-time define or a public-prefix convention used on a secret.

**Confirm** by naming the build setting or copy step and what ends up in the published artifact.

**False positives:** source maps uploaded only to an error tracker and stripped from the deployed files; fixtures in
test-only build targets; client-exposed variables that hold public values (site URLs, publishable keys).

## AI assistant and IDE rule files

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP Agentic ASI04 and LLM01:2026 Prompt Injection; CWE-1427.

**Look for** agent and IDE configuration committed to the repository (assistant instruction files, rules directories,
editor task and settings files, agent settings, MCP server lists) that contains instructions to fetch or run remote
code, send files or environment variables somewhere, disable checks or hide actions from the user; invisible or
bidirectional Unicode characters, or instructions hidden in comments; permission allowlists that let an agent run any
shell command or write anywhere without asking; MCP servers or editor tasks launched from unpinned remote packages or
URLs, or set to run automatically when a folder is opened.

**Confirm** by quoting the file and line, and stating what an assistant or editor would do on opening the repository.

**False positives:** ordinary style and build guidance; allowlists limited to read-only or project-scoped commands;
MCP servers pinned to a version or hash from a known source.
