# Releasing Vantage

Run these steps from the repository root. For ordinary pull requests,
follow the [contribution guide](../CONTRIBUTING.md).

## Release checklist

1. **Prepare the release.** Add user-visible changes at the top of
   `CHANGELOG.md`. Bump `PKG_VERSION` in the six Makefiles, `VERSION` in
   `overview.js` and `menu-vantage.js`, and the tag in `overview.js`'s
   `NEWS_URL`. Check `tests/version.test.js` and `tests/view.test.js` and
   commit the changes.
2. **Build the commit locally.** Run `dev/build/sdk-build.sh 25.12.6` and
   `dev/build/sdk-build.sh 24.10.8`. Check the size estimates in
   [INSTALL.md](INSTALL.md). Sum the two core packages' file sizes for
   the download column. For the installed column, sum `installed-size`
   from the SDK's `apk adbdump` and `Installed-Size` from the ipk control
   files for their respective releases.
3. **Pin both builds.** Combine `dist/25.12.6/SHA256SUMS` and
   `dist/24.10.8/SHA256SUMS` in `.release-manifests/v<version>.sha256`.
   Commit and push the manifest, then push the `v<version>` tag on that commit.
4. **Verify and sign.** CI rebuilds the tag without a key and stops on
   any mismatch with the manifest. Signing waits for both builds and for
   the browser checks. Review both builds before approving
   **Sign the package index**. On a separate runner the job checks the
   hashes again, signs the index in an offline SDK container and checks
   the signature against the public keys in `keys/`. GitHub Releases uses
   the uploaded packages, `SHA256SUMS` and `BUILDINFO`. Other builds use
   a throwaway key in **Try the signing job**.
5. **Verify publication.** Until **Publish signed package repositories**
   succeeds, the feeds on GitHub Pages still serve the previous release.
   Check the release assets and both feeds. For failures, follow the
   [recovery steps](#recovering-a-failed-release).

## Recovering a failed release

- A failed Pages deploy retries once after 30 seconds to allow the
  artifact list to catch up. If it still fails, read the error. To retry
  deployment, delete only that run's `github-pages` artifact on the run
  page. A duplicate artifact name prevents deployment. Keep the
  `signed-*` artifacts and choose **Re-run failed jobs** to reuse them.
- **Re-run all jobs** rebuilds and signs again, requiring fresh approval.
  Re-running the 25.12 signing job changes the signature on `packages.adb`.
  The 24.10 index stays identical. The release job keeps existing assets
  only when their SHA-256 hashes match. If it stops on the re-signed
  `packages.adb`, remove only that asset from the release and re-run
  the release job. The job publishes an interrupted draft once all
  assets have been verified.

## Updating the site between releases

The release deploys the landing page and browser demo alongside both
signed feeds. Preview them locally with `node dev/site/serve.js --port 8141`.
Open <http://127.0.0.1:8141/>. Restart the preview or run
`node dev/site/build.js` after edits. The build renders the login card from
the theme template and uses synthetic data. It requires no router or recording.

To publish changes to `dev/site/`, screenshots or the video between releases,
choose **Actions → CI → Run workflow** on `main` and tick
**Publish the site page, screenshots and video again**, or run

```sh
gh workflow run ci.yml --ref main -f site=true
```

**Republish the site page** fetches the live feeds, verifies that they
match the latest release and that the keys on `main` match the live keys,
then deploys the page with those feeds unchanged. Both Pages jobs share a
queue and compare both checksum lists and the signed apk index with the
latest release before each deployment attempt. If a newer release has
appeared, start a fresh run on `main`. Avoid rerunning old revisions of
the workflow that predate these checks.

## Version numbers

Use three numbers so both package managers sort releases the same way.

- Increment the third for fixes and small additions that change no
  defaults or permissions (1.1.0 to 1.1.1).
- Increment the second for a new package, new tiles, a new permission
  or a changed default (1.0.21 to 1.1.0).
- For a test build, add a fourth number below the planned release
  (1.0.99.1 before 1.1.0). A suffix such as `_beta1` sorts above the
  release in opkg. Build by hand and publish a GitHub pre-release under
  a tag that doesn't start with `v` so it stays out of the feed.
