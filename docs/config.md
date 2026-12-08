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
