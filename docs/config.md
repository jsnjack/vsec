# Configuration

vsec reads two TOML files. Neither decides what a scan reads: the command
line does that ([scan.md](scan.md#targets)). The files label what was read,
such as which lockfiles are not shipped, and set the HTML report. Neither
holds credentials ([scan.md](scan.md#images-from-a-registry)).

| File | Holds | Written by |
|---|---|---|
| `~/.config/vsec/config.toml` (or `--config`) | Machine settings, and product settings as defaults | Each user or CI job |
| `.vsec.toml` at the top of the product repository | Product settings | The product team, committed with the code |

## Precedence

For a product, vsec starts from the `[products.<name>]` section of the user
config and applies the product's `.vsec.toml` on top. Every key present in
`.vsec.toml` replaces the user config's value; lists are replaced, not
merged.

- A scan of `REPO@REF` reads `.vsec.toml` at that commit, so an old release
  uses the settings it shipped with. Releases tagged before the file existed
  use the user config alone; that is the reason both files exist.
- A directory scan reads `.vsec.toml` from the working tree.
- Machine settings are allowed only in the user config. A product repository
  does not decide where a user's archive lives.
- An unknown key in either file is an error that names the key and the file, so
  a typo cannot silently change a scan.

## Which product a repository is

1. `product` in the repository's `.vsec.toml`, read at the scanned commit.
2. Otherwise, the user config section whose `remote` matches the URL of the
   repository's `origin` remote. URLs are compared as host and path, without
   the scheme, user, port and `.git`.
3. Otherwise the repository's last part: `shop` for
   `github.com/acme/shop`, or the clone's directory name when it has no
   `origin`. `--as product@version` names the product outright, and a
   `.vsec.toml` that names another product is an error.

## User config

```toml
archive = "~/.local/share/vsec/archive"   # inventories; see inventory.md
max_age = "4h"                            # update data older than this first

[products.product-a]
remote = "git@github.com:example/product-a.git"
release_tags = "v*"
not_shipped = ["**/requirements_test.txt", "**/requirements_dev.txt"]
```

| Key | Default | Meaning |
|---|---|---|
| `archive` | `~/.local/share/vsec/archive` | Where inventories are kept ([inventory.md](inventory.md#archive-layout)) |
| `max_age` | `4h` | Oldest vulnerability data `scan`, `diff`, `explain` and `rescan` match against: older data is updated first, and refused when the update fails ([update.md](update.md#updates-before-a-scan)) |
| `priority` | EPSS 10 %, no deadlines, no exposure | HTML report settings for every product and for targets that are not a product, such as an image ([Priority](#priority)) |
| `products.<name>` | None | Product settings below, plus `remote` |

## Product settings

The same keys in `.vsec.toml` and in a `[products.<name>]` section:

```toml
product = "product-a"
release_tags = "v*"
not_shipped = ["**/requirements_test.txt", "**/requirements_dev.txt"]

[[vendored]]
name = "pdfjs-dist"
ecosystem = "npm"
version = "6.4.299"
source = "containers/static/Containerfile"
url_pattern = "mozilla/pdf.js/releases/download/v{version}/"
patches = ["viewer-fix.patch"]
```

| Key | Meaning |
|---|---|
| `product` | The product's name in the archive and reports; `.vsec.toml` only |
| `remote` | The repository's URL; user config only. It finds the section for a clone by its `origin` and for `REPO@REF` by REPO ([Remotes](#remotes)) |
| `release_tags` | Glob for the tags that are releases. A scan of a working copy picks the newest such tag for the release command it suggests |
| `not_shipped` | Globs for lockfiles whose packages are not shipped, such as test requirements |
| `[[vendored]]` | Files shipped without a package manager ([inventory.md](inventory.md#vendored-files)) |
| `[priority]` | HTML report settings for this product: EPSS threshold, deadlines, exposure ([Priority](#priority)) |

## Release images

Earlier versions read a release's images from the `images` and `image_names`
keys. A release is now made from the command line, which names its images
([scan.md](scan.md#releases)):

```
vsec github.com/acme/shop@v1.4.2 'registry.example.com/project/*-production:v1.4.2' --as shop@v1.4.2
```

vsec refuses `images`, `image_names`, `images_file` and `image_ref` with that
command as the fix.

## Remotes

`remote` only tells vsec which section belongs to a repository: the `origin`
of a clone, or the REPO of `REPO@REF`. URLs are compared as host and path,
so `git@github.com:acme/shop.git` and `github.com/acme/shop` are the same
repository. vsec never fetches from `remote`: `REPO@REF` names what to fetch
([scan.md](scan.md#repositories-at-a-ref)).

## Priority

A `[priority]` table holds the HTML report's settings ([matching.md](matching.md#risk)):
the EPSS from which exploitation counts as likely, the days to fix a finding,
and who can reach each image. The name comes from earlier versions, which
gave every finding a priority.

```toml
[priority]
epss = 0.1             # EPSS from which exploitation counts as likely

[priority.deadlines]   # days to fix an open finding, by severity
critical = 15
high = 30
medium = 90
low = 180

[priority.exposure]    # who can reach each image: internet or internal
gateway = "internet"
"*" = "internal"       # every other image, and the source files
```

| Key | Default | Meaning |
|---|---|---|
| `epss` | `0.1` | From this EPSS on, the report's risk map counts exploitation as likely, as for a known exploited vulnerability; `0` counts only known exploited ones |
| `deadlines.<severity>` | None | Days to fix an open finding of that severity (`critical`, `high`, `medium`, `low`, `negligible`, `unknown`), counted from when a saved scan first had it; the report marks findings past it as overdue |
| `exposure.<image>` | None | `internet` or `internal`; `*` covers every other image. The report shows it in each row's details and in Where |

An exposure key is the name an image is reported under: what `*` stood for
in an image pattern, or else the last part of the image reference without
its tag, such as `gateway` for `registry.example.com/project/gateway:v1.4.2`.

The table can appear at the top of the user config, in a `[products.<name>]`
section and in `.vsec.toml`, and they apply in that order: `epss` replaces
the value before it, and `deadlines` and `exposure` each replace the whole
table. Deadlines are company policy, so they usually belong at the top of the
user config; exposure belongs to the product.

`vsec report` uses the settings the release's scan used, which are saved
with the release: changed settings apply to a release when the same `--as`
command runs again. For a release saved before vsec saved them, it reads the
user config and, when it runs in a clone of the product, `.vsec.toml` at the
release's commit, as the scan did.
