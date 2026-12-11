package engine

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/sbom"
)

// manifestCatalogers are the Syft catalogers that read a lockfile, a
// manifest or a package database. When one cannot read or parse such a file,
// Syft records an unknown, leaves the file's packages out of the SBOM and
// returns no error. Syft's other catalogers name packages in executables,
// archives and model files, and record an unknown for each file they find
// no package in. TestCatalogersClassified fails when Syft adds a cataloger.
var manifestCatalogers = map[string]bool{
	"alpm-db-cataloger": true, "apk-db-cataloger": true, "apple-app-bundle-cataloger": true,
	"bitnami-cataloger": true, "cocoapods-cataloger": true, "conan-cataloger": true,
	"conan-info-cataloger": true, "conda-meta-cataloger": true, "dart-pubspec-cataloger": true,
	"dart-pubspec-lock-cataloger": true, "dotnet-deps-cataloger": true, "dotnet-packages-lock-cataloger": true,
	"dpkg-db-cataloger": true, "elixir-mix-lock-cataloger": true, "erlang-otp-application-cataloger": true,
	"erlang-rebar-lock-cataloger": true, "github-action-workflow-usage-cataloger": true, "github-actions-usage-cataloger": true,
	"go-module-file-cataloger": true, "haskell-cataloger": true, "homebrew-cataloger": true,
	"java-gradle-lockfile-cataloger": true, "java-jvm-cataloger": true, "java-pom-cataloger": true,
	"javascript-lock-cataloger": true, "javascript-package-cataloger": true, "lua-rock-cataloger": true,
	"nix-cataloger": true, "nix-store-cataloger": true, "opam-cataloger": true,
	"perl-cpan-installed-cataloger": true, "perl-cpan-meta-cataloger": true, "php-composer-installed-cataloger": true,
	"php-composer-lock-cataloger": true, "php-pear-serialized-cataloger": true, "php-pecl-serialized-cataloger": true,
	"portage-cataloger": true, "python-installed-package-cataloger": true, "python-package-cataloger": true,
	"r-package-cataloger": true, "rpm-db-cataloger": true, "ruby-gemfile-cataloger": true,
	"ruby-gemspec-cataloger": true, "ruby-installed-gemspec-cataloger": true, "rust-cargo-lock-cataloger": true,
	"snap-cataloger": true, "swift-package-manager-cataloger": true, "swipl-pack-cataloger": true,
	"terraform-lock-cataloger": true, "vcpkg-manifest-cataloger": true,
}

// noPackageReasons start the unknowns Syft records for a file it read that
// names no package it can version, such as an empty lockfile or a
// requirements.txt of unpinned requirements, which internal/discover counts.
var noPackageReasons = []string{
	"unable to determine packages",
	"unable to determine package version in requirements.txt line",
	"unable to parse requirements.txt line",
	"unable to parse github action usage statement",
	"no pecl package found",
	"no pear package found",
	"skipping empty package name from mix.lock file",
}

// unreadFiles returns an error that names each lockfile, manifest and
// package database Syft could not read or parse, with Syft's reason. Syft
// goes on without the file's packages, and an inventory without them would
// read as clean. A file that gave packages is read: its unknowns name entries
// Syft could not use, such as a Go package that did not load.
func unreadFiles(s *sbom.SBOM) error {
	read := file.NewCoordinateSet()
	for p := range s.Artifacts.Packages.Enumerate() {
		read.Add(p.Locations.CoordinateSet().ToSlice()...)
	}
	var errs []error
	for c, unknowns := range s.Artifacts.Unknowns {
		if read.Contains(c) {
			continue
		}
		for _, u := range unknowns {
			cataloger, reason, ok := strings.Cut(u, ": ")
			if !ok || !manifestCatalogers[cataloger] || namesNoPackage(reason) {
				continue
			}
			errs = append(errs, fmt.Errorf("read %s (%s): %s", c.FullNestedPath(), cataloger, reason))
		}
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return errors.Join(errs...)
}

// UnreadFiles returns an error naming each lockfile, manifest and package
// database that the Syft run that wrote the SBOM could not read, as the
// Catalog functions do. Syft JSON keeps what Syft could not read; other
// formats do not, and give no error.
func (s *SBOM) UnreadFiles() error { return unreadFiles(s.s) }

func namesNoPackage(reason string) bool {
	for _, r := range noPackageReasons {
		if strings.HasPrefix(reason, r) {
			return true
		}
	}
	return false
}
