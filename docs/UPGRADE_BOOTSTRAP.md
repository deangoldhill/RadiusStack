# Bootstrap the self-refreshing RadiusStack updater

## One-time installation

An unchanged legacy updater (including the original 6.4.6 copy) cannot enable this behavior by itself. Once canonical `deangoldhill/RadiusStack` `main` carries a compatible, revisioned launcher, install the new `upgrade.sh` once. Use an operator-reviewed copy pinned to a specific commit or a separately verified official distribution; verify it against a trusted digest. Do not pipe GitHub `main` into Bash. Keep a copy of the old launcher for recovery and replace the file via a same-directory rename. From the existing installation directory, for example:

```bash
cp -p -- upgrade.sh upgrade.sh.pre-main-refresh
next=$(mktemp ./.radiusstack-upgrade-install.XXXXXXXX)
install -m 755 -- /absolute/verified/upgrade.sh "$next" && mv -fT -- "$next" upgrade.sh
```

To use the reviewed launcher without first replacing the installed file, run `bash /absolute/verified/upgrade.sh --to X.Y.Z` from the installation directory. A successful upgrade retains the running launcher (or a newer installed launcher in explicit archive mode). Keep a trusted standalone copy for recovery.

## On-demand online upgrade

6.4.10 rollout note: until a compatible revision is on canonical `main` and the requested release asset and digest are published, use a separately extracted, checksum-verified 6.4.10 launcher with the explicit archive command instead. Do not invoke a legacy extracted updater over a newly bootstrapped installation.

```bash
bash ./upgrade.sh --to X.Y.Z
```

Use the exact published version, with no `v` prefix. This does not install a timer, poll in the background, or upgrade to an unrequested application version. Each online invocation opts into trusting **code reviewed and merged to canonical GitHub `main`**, independently of what is bundled with the requested release. The launcher retrieves the canonical `main` ref over HTTPS without redirects, checks the regular `upgrade.sh` entry at the resolved commit and verifies the downloaded Git blob against that entry. It syntax-checks the private snapshot and automatically restarts the same invocation with it if its updater revision is higher. Equal revision must mean identical bytes. A lower revision, unavailable origin, invalid payload, or unversioned `main` stops the invocation before Docker or downtime. The check is an authenticated GitHub trust policy, not an independent signature on `main` or a guarantee that code is safe.

The running updater retrieves the **requested** exact tag, validates its canonical source asset and GitHub-published SHA-256 and checks archive paths and package version before builds or downtime. No `upgrade.sh` from the archive is executed or installed by this launcher. On success the new launcher is installed atomically, so an older official archive cannot turn off self-refresh. The existing backup, database, migration, readiness, and recovery rules still apply. Do not run concurrent upgrades of the same installation.

## Explicit archive (no GitHub lookup)

From the existing installation directory, use the running launcher's offline interface with the trusted `SHA256SUMS` adjacent to the archive:

```bash
bash /absolute/staging/radiusstack-X.Y.Z/upgrade.sh --to X.Y.Z --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

Verify the manifest through a trusted source. The launcher snapshots the local archive and verifies the manifest digest and package version; it does not check `main`, dispatch an embedded updater or contact GitHub for release metadata. Docker builds and registry pulls can still require network. For tag-only policy, use this explicit archive route. An older apply engine may lack fixes even when pointed at a newer asset; use the verified launcher compatible with the target.

## Maintainer contract

- The second line of `upgrade.sh` is `# radiusstack-updater-revision: N` with a positive decimal `N` of at most nine digits. Start at `1`; increment for **every byte change** (including nonfunctional edits); never reuse or decrease it. Reverting behavior means shipping the reverted logic at a new revision. Publish the compatible `main` script before giving operators a launcher that expects the revision contract. Protect `main` with reviews and restricted pushes; merging to `main` can run code on an operator's next invocation without publishing a new application tag.
- Keep the script standalone and compatible with supported target archives, not only the newest source layout. Preserve the `--to VERSION [--archive /absolute/path/radiusstack-source.tar.gz]` contract, caller working directory, and apply directly after a `main` handoff. Honor the internal handoff guard, keep exact tag/archive verification in the running engine, and never dispatch embedded legacy updater code. Keep version-specific path and migration checks conditional on the **target**; if a target cannot be safely supported, explicitly reject it before downtime. Current fixtures exercise exact 6.4.5 and 6.4.6 assets as well as the historical 5.5 contract with a test package.
- Run the upgrader contract suite against the oldest supported layout and representative recent official assets before merging. Test a newer `main` revision against an older archive, same-revision bytes, failures before downtime, and the offline route. A release tag does not necessarily contain the newest updater. No historical published artifact needs to be rewritten.
