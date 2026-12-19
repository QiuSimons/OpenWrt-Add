# Contributing to Vantage

A short report that someone else can reproduce is a useful contribution.
You can also help by trying a fix, translating a few strings or sending a patch.

| I want to… | Start here |
| --- | --- |
| Get help with my setup | [Ask in Q&A](https://github.com/anothaDev/luci-theme-vantage/discussions/categories/q-a) |
| Report a problem | [File a bug](https://github.com/anothaDev/luci-theme-vantage/issues/new?template=bug_report.yml) |
| Suggest a change | [Check the roadmap](docs/ROADMAP.md) or [suggest a feature](https://github.com/anothaDev/luci-theme-vantage/issues/new?template=feature_request.yml) |
| Connect a service or add a tile | [Read the provider guide](docs/TILES.md) or [propose an integration](https://github.com/anothaDev/luci-theme-vantage/issues/new?template=integration.yml) |
| Report a vulnerability | [Report it privately](SECURITY.md#reporting-a-vulnerability) |
| Pick up a task | [Help wanted](https://github.com/anothaDev/luci-theme-vantage/labels/help%20wanted) or [translations](#translations) |

## Reporting a bug

Search [existing issues](https://github.com/anothaDev/luci-theme-vantage/issues) first.
If you find a match, add what you can reproduce, your versions and any
difference in your setup. A detail like “this AP has no WAN port” can explain
why two people see different results.

Keep network details private. Remove addresses, SSIDs, hostnames, keys and
session tokens from anything you share. Never upload a LuCI recording or backup.

## Before you start

**Small fixes, documentation and translations** can go straight to a pull
request. Link the issue if one exists.

**Features, integrations and larger changes** start with an issue. Describe
the smallest useful change and wait for a maintainer to agree on scope.
For a UI change, a sketch helps. For a service, explain what it reads,
what it writes and what it costs while nobody is looking at the dashboard.

An `accepted` label means the scope is agreed. Comment before starting so
others know you're working on it. Open a draft for early feedback and mark
it ready for review once you've checked the behavior.

If a maintainer adds `needs-information`, reply to the open question.
`needs-reproduction` means we need a repeatable example. `needs-design`
means the approach is still open, and `needs-testing` invites others to
try a change. An `out-of-scope` idea may still make a good standalone
package to [show the community](https://github.com/anothaDev/luci-theme-vantage/discussions/categories/show-and-tell).

## Using AI tools

AI-assisted contributions are welcome. Read the whole diff, including the
tests. You should be able to explain why it works and respond to review.
Check generated descriptions against what you actually ran. Say what you
couldn't verify. **Never weaken a test to get a passing result.**

If you use a coding agent, give it [AGENTS.md](AGENTS.md) and the agreed
scope. Review its comments before posting them.

## Development setup

Use a current Node.js release (CI uses Node 24). The UI ships directly from
the source tree. There are no npm dependencies to install.

- For a quick start, run `node dev/e2e/run.js` with Chromium. The synthetic
  browser tests need no router, recording or root filesystem.
- For interactive UI work, follow the [offline replay guide](dev/replay/README.md).
  Keep recordings outside the checkout. Use `--demo` for screenshots and
  videos you share. Check dashboard changes under Bootstrap too.
- Follow the [implementation rules](AGENTS.md#hard-rules) and
  [code style](AGENTS.md#style). Use documentation addresses in fixtures.

## Checks

Run `./dev/verify.sh` before submitting. It runs the unit tests, translation
check and four security checks. You'll need Git, Perl and GNU gettext.
Set `UCODE` to a host ucode binary and `VANTAGE_ROOTFS` to a LuCI root
filesystem when available. Report skipped checks.

| If you changed… | Also check |
| --- | --- |
| UI behavior or layout | Add `--e2e` to the verification command. Check the affected view at desktop and phone widths. |
| Visible text | Run `dev/i18n/update.sh` before verification and include the updated catalogues and templates. |
| A Makefile, `root/` file or install script | Build your commit with `dev/build/sdk-build.sh 25.12.6` using Podman. The build excludes uncommitted changes. |

## Pull requests

Keep each PR to one change. The [template](.github/pull_request_template.md)
asks for the user impact, a way to repeat your check and any remaining risk.
Remove sections that don't apply. For a bug fix, show what failed before
and include a regression test where possible.

For example, [the missing spectrum bars](https://github.com/anothaDev/luci-theme-vantage/issues/259)
needed two checks. A 160 MHz radio with a known channel block should show
the right band of colour. An unknown channel should leave no empty track.
Check both the calculated values and what the user sees.

- Show visual changes before and after using the replay's `--demo` mode.
- Explain changes to ACLs, templates, install scripts and test expectations.
  A new RPC needs a reason and the matching [permission checks](AGENTS.md#hard-rules).
- Only touch workflows, security tests, keys, build tooling or release
  manifests when the change requires it. Explain why.
- Leave `PKG_VERSION` and `PKG_RELEASE` to the maintainer.

Use an imperative commit subject, a blank line and a short explanation of
what changed and why. Leave AI attribution out of commits, PRs and files.

## Translations

[Add or update a translation](docs/TRANSLATING.md). A partial translation
is welcome. Keep translation PRs to `po/` files and send code changes separately.

## Releases

Maintainers handle [versioning, signing and publication](docs/RELEASING.md).
For a failed Pages deployment, see [release step 5 and recovery](docs/RELEASING.md#release-checklist).

By contributing you agree that your contribution is licensed under the
GNU General Public License, version 3 or any later version
(GPL-3.0-or-later), like the rest of the project.
