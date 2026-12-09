# Configuration

secscan reads two TOML files. Neither holds credentials
([scan.md](scan.md#images-from-a-registry)).

| File | Holds | Written by |
|---|---|---|
| `~/.config/secscan/config.toml` (or `--config`) | Machine settings, and product settings as defaults | Each user or CI job |
| `.secscan.toml` at the top of the product repository | Product settings | The product team, committed with the code |

## Precedence

For a product, secscan starts from the `[products.<name>]` section of the user
config and applies the product's `.secscan.toml` on top. Every key present in
`.secscan.toml` replaces the user config's value; lists are replaced, not
merged.

- A release scan reads `.secscan.toml` at the release commit, so an old
  release uses the image list it shipped with. Releases tagged before the file
  existed use the user config alone; that is the reason both files exist.
- A directory scan reads `.secscan.toml` from the working tree.
- Machine settings are allowed only in the user config. A product repository
  does not decide where a user's archive lives.
- An unknown key in either file is an error that names the key and the file, so
  a typo cannot silently change a scan.

## Which product a repository is

1. `product` in the repository's `.secscan.toml`, read at the scanned commit.
2. Otherwise, the user config section whose `remote` matches the URL of the
   repository's `origin` remote. URLs are compared as host and path, without
   the scheme, user and `.git`.
3. Otherwise none. A release scan then fails with a fix that names both files;
   a directory scan still prints its findings but is not saved.

## User config

```toml
archive = "~/.local/share/secscan/archive"   # inventories; see inventory.md
max_age = "36h"                              # refuse data older than this

[products.product-a]
remote = "github.com/example/product-a"
release_tags = "v*"
images_file = "container_images.txt"
image_ref = "registry.example.com/project/{image}:{commit}"
not_shipped = ["**/requirements_test.txt", "**/requirements_dev.txt"]
```

| Key | Default | Meaning |
|---|---|---|
| `archive` | `~/.local/share/secscan/archive` | Where inventories are kept ([inventory.md](inventory.md#archive-layout)) |
| `max_age` | `36h` | Oldest vulnerability data `scan`, `rescan` and `report` accept ([data.md](data.md#freshness)) |
| `priority` | EPSS 10 %, no deadlines, no exposure | Priority settings for every product and for targets that are not a product, such as an image ([Priority](#priority)) |
| `products.<name>` | None | Product settings below, plus `remote` |

## Product settings

The same keys in `.secscan.toml` and in a `[products.<name>]` section:

```toml
product = "product-a"
release_tags = "v*"
images_file = "container_images.txt"
image_ref = "registry.example.com/project/{image}:{commit}"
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
| `product` | The product's name in the archive and reports; `.secscan.toml` only |
| `remote` | The repository's `origin` URL; user config only |
| `release_tags` | Glob for the tags that are releases; used by back-fill and "fixed in release" |
| `images_file` | File in the repository, one image name per line, that lists what a release ships |
| `image_ref` | Template from image name to reference; `{image}`, `{commit}` and `{tag}` are replaced |
| `not_shipped` | Globs for lockfiles whose packages are not shipped, such as test requirements |
| `[[vendored]]` | Files shipped without a package manager ([inventory.md](inventory.md#vendored-files)) |
| `[priority]` | How the HTML report rates findings for this product ([Priority](#priority)) |

## Priority

The HTML report gives every finding a priority: act now, next release, track
or not affected ([matching.md](matching.md#priority)). Three settings decide
it, in a `[priority]` table:

```toml
[priority]
epss = 0.1             # EPSS from which a finding counts as likely exploited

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
| `epss` | `0.1` | A finding with an EPSS at or above it counts as likely exploited, as a known exploited one does; `0` turns EPSS off |
| `deadlines.<severity>` | None | Days to fix an open finding of that severity (`critical`, `high`, `medium`, `low`, `negligible`, `unknown`), counted from when a saved scan first had it; the report marks findings past it as overdue |
| `exposure.<image>` | None | `internet` or `internal`; `*` covers every other image. An image without a setting counts as internet-facing |

An exposure key is an image name as in `images_file`, or the last part of a
scanned image reference without its tag, such as `gateway` for
`registry.example.com/project/gateway:v1.4.2`.

The table can appear at the top of the user config, in a `[products.<name>]`
section and in `.secscan.toml`, and they apply in that order: `epss` replaces
the value before it, and `deadlines` and `exposure` each replace the whole
table. Deadlines are company policy, so they usually belong at the top of the
user config; exposure belongs to the product.

`secscan report` reads the settings from the user config and, when it runs in
a clone of the product, from `.secscan.toml` at the release's commit, as the
release scan does.
