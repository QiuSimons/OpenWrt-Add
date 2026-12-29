# Translating Vantage

Start with one package or a handful of strings. Run the commands below
from the repository root.

LuCI generates one catalogue per package.

| Package | Template | Catalogue for a language |
|---|---|---|
| dashboard | `luci-app-vantage/po/templates/vantage.pot` | `luci-app-vantage/po/<lang>/vantage.po` |
| theme | `luci-theme-vantage/po/templates/vantage-theme.pot` | `luci-theme-vantage/po/<lang>/vantage-theme.po` |
| access points add-on | `luci-app-vantage-aps/po/templates/vantage-aps.pot` | `luci-app-vantage-aps/po/<lang>/vantage-aps.po` |
| traffic add-on | `luci-app-vantage-traffic/po/templates/vantage-traffic.pot` | `luci-app-vantage-traffic/po/<lang>/vantage-traffic.po` |
| Tailscale add-on | `luci-app-vantage-tailscale/po/templates/vantage-tailscale.pot` | `luci-app-vantage-tailscale/po/<lang>/vantage-tailscale.po` |
| updater add-on | `luci-app-vantage-updater/po/templates/vantage-updater.pot` | `luci-app-vantage-updater/po/<lang>/vantage-updater.po` |

You'll need Git, Perl and GNU gettext (`apt install gettext` on Debian or
Ubuntu, `brew install gettext` on macOS). The first run downloads about
2 MB of LuCI tools at the commit pinned by the SDK and caches them in
`~/.cache/vantage/`.

## Add a language

Choose a [LuCI language code](../dev/i18n/luci-languages.mk) such as `pt_BR`
or `zh_Hans`. For example, to start Brazilian Portuguese, run

```sh
dev/i18n/update.sh --add pt_BR
```

This creates a catalogue for each package. Edit the `msgstr` entries in
Poedit, Lokalize or a text editor. Leave a translation empty to keep the
English fallback.

## Update a language

Refresh the catalogues before you start and after source changes.

```sh
dev/i18n/update.sh
```

This regenerates the templates and merges changes into every catalogue.
New strings have an empty `msgstr`. Removed strings become obsolete
entries marked with `#~`.

## Translation rules

- Keep placeholders such as `%s` and `%d` in order. LuCI fills them by position.
  For example, `(configured %d dBm, limited by regulatory rules)` becomes
  `(eingestellt %d dBm, durch Vorschriften begrenzt)` in German.
- Preserve the number format, including the decimal point in `2.4`.
  Follow LuCI's unit symbols consistently. Russian, for instance, uses
  `%d дБм` and `Мбит/с`.
- Use LuCI's wording for shared strings without a context, such as
  `Status` and `On`. Either catalogue can supply the translation. If two
  Vantage packages disagree, the translation test lists both entries.
- If the same word has a different meaning, give it a context in the
  source. For example, `_('Identity', 'vantage')` labels a client's
  details. LuCI uses the bare `Identity` for an EAP login.
- Keep labels, table headers and pills short. Avoid markup and never add
  `<` or `>` to a translation.

## Preview and check your work

Add `--lang <lang>` to the [offline replay command](../AGENTS.md#dev-loop).
For example, `--lang de` loads German strings straight from your `.po` files.
Reload after each edit. LuCI's own strings stay in English unless the
recording contains that language.

Run both checks before opening the pull request.

```sh
node --test tests/          # includes msgfmt -c and placeholder checks
dev/i18n/update.sh --check
```

Keep translation PRs to `po/` files. For text that the UI doesn't expose
for translation yet, send a separate patch. Wrap the current text in
`_()`, keep the display format (for example `_('%s Gbit/s').format(v)`),
then run `dev/i18n/update.sh` and include the templates and catalogues.

CI builds and verifies a language package for each package and language.
The [language list](../dev/i18n/luci-languages.mk) also defines the package
suffixes, such as `zh-cn` for `zh_Hans`.
