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
remote = "git@github.com:example/product-a.git"
release_tags = "v*"
images = ["registry.example.com/project/{name}:{commit}"]
image_names = "container_images.txt"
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
images = ["registry.example.com/project/{name}:{commit}"]
image_names = "container_images.txt"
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
| `remote` | The repository's URL; user config only. It finds the settings of a clone by its `origin`, and `product@version` fetches releases from it ([Remotes](#remotes)) |
| `release_tags` | Glob for the tags that are releases; used by back-fill and "fixed in release" |
| `images` | The images a release ships, as reference templates ([Image templates](#image-templates)) |
| `image_names` | File in the repository, one name per line, that fills `{name}` in `images` |
| `not_shipped` | Globs for lockfiles whose packages are not shipped, such as test requirements |
| `[[vendored]]` | Files shipped without a package manager ([inventory.md](inventory.md#vendored-files)) |
| `[priority]` | How the HTML report rates findings for this product ([Priority](#priority)) |

## Image templates

`images` lists the images a release ships as reference templates, filled with
the release's values:

| Placeholder | Value for the release `v1.4.2` at commit `aaa2dfb…` |
|---|---|
| `{tag}` | The release as named: `v1.4.2` |
| `{version}` | The tag without a leading `v` before a digit: `1.4.2` |
| `{commit}` | The full commit: `aaa2dfb5c0ffee…` |
| `{short}` | The first 7 characters of the commit: `aaa2dfb` |
| `{name}` | Each line of the `image_names` file at the release commit; the template is filled once per line |

A product whose images are tagged with the version lists them:

```toml
images = ["ghcr.io/acme/shop:{version}", "ghcr.io/acme/worker:{version}"]
```

A product with many images pushed by commit names them in a file in its
repository, so each release reads its own list:

```toml
images = ["registry.example.com/project/{name}-production:{commit}"]
image_names = "container_images.txt"   # web, api, worker, … one per line
```

Findings are reported under the image's `{name}`, or else under the last part
of its repository (`shop` above); two images whose last parts match are
reported under their whole repositories. `{name}` without `image_names`, or
`image_names` without `{name}`, is an error, and so is any other placeholder.

`images_file` and `image_ref` were replaced by `images` and `image_names`: write
`image_ref` as a one-item `images` list with `{name}` for `{image}`, and
`images_file` as `image_names`. secscan refuses the old keys and says so.

## Remotes

`secscan scan product@version` fetches the release from `remote` into its own
bare mirror ([scan.md](scan.md#release-scans)), with git and the credentials
git already has. A URL or an SSH address (`git@github.com:org/repo.git`) is
used as written; the short form `github.com/org/repo` is fetched over HTTPS,
which a private repository refuses unless git has a credential helper for it.
Write an SSH address for a private repository. A fetch never prompts for a
password, so a scan in CI fails instead of waiting.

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

An exposure key is an image name as in `image_names`, or the last part of a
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
