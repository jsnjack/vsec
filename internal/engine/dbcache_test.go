package engine

import (
	"encoding"
	"encoding/json"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/anchore/syft/syft/cpe"

	v6 "github.com/anchore/grype/grype/db/v6"
)

// countingReader answers GetAffectedPackages with one handle per call and
// counts the calls. The embedded Reader is nil: any other method panics.
type countingReader struct {
	v6.Reader
	calls atomic.Int32
}

func (r *countingReader) GetAffectedPackages(p *v6.PackageSpecifier, _ *v6.GetPackageOptions) ([]v6.AffectedPackageHandle, error) {
	r.calls.Add(1)
	return []v6.AffectedPackageHandle{{ID: 1, PackageID: v6.ID(len(p.Name))}}, nil
}

func TestCachedReaderAsksOnce(t *testing.T) {
	inner := &countingReader{}
	c := newCachedReader(inner)
	fedora := &v6.GetPackageOptions{OSs: v6.OSSpecifiers{{Name: "fedora", MajorVersion: "44"}}, PreloadBlob: true}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := c.GetAffectedPackages(&v6.PackageSpecifier{Name: "curl", Ecosystem: "rpm"}, fedora); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := inner.calls.Load(); n != 1 {
		t.Fatalf("16 equal queries reached the database %d times, want 1", n)
	}

	alma := &v6.GetPackageOptions{OSs: v6.OSSpecifiers{{Name: "almalinux", MajorVersion: "10"}}, PreloadBlob: true}
	if _, err := c.GetAffectedPackages(&v6.PackageSpecifier{Name: "curl", Ecosystem: "rpm"}, alma); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetAffectedPackages(&v6.PackageSpecifier{Name: "curl", Ecosystem: "rpm", CPE: &cpe.Attributes{Part: "a", Product: "curl"}}, fedora); err != nil {
		t.Fatal(err)
	}
	if n := inner.calls.Load(); n != 3 {
		t.Fatalf("queries for another OS and a CPE reached the database %d times in all, want 3", n)
	}
}

func TestCachedReaderReturnsCopies(t *testing.T) {
	c := newCachedReader(&countingReader{})
	spec := &v6.PackageSpecifier{Name: "curl", Ecosystem: "rpm"}
	first, err := c.GetAffectedPackages(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	first[0].Package = &v6.Package{Name: "filled by the first caller"}
	second, err := c.GetAffectedPackages(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second[0].Package != nil {
		t.Fatalf("the second caller got the first caller's filled handle: %+v", second[0].Package)
	}
}

// TestCacheKeysCoverEveryField fails when a Grype upgrade adds a field
// to a query's arguments that JSON leaves out of the cache key: an
// unexported field, a field tagged json:"-", or a type with its own
// encoding. Two different queries would then share one answer.
func TestCacheKeysCoverEveryField(t *testing.T) {
	for _, v := range []any{v6.PackageSpecifier{}, v6.GetPackageOptions{}, cpe.Attributes{}, v6.GetCPEOptions{}} {
		checkKeyType(t, reflect.TypeOf(v), map[reflect.Type]bool{})
	}
}

func checkKeyType(t *testing.T, typ reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()
	if seen[typ] {
		return
	}
	seen[typ] = true
	if typ.Kind() == reflect.Pointer {
		checkKeyType(t, typ.Elem(), seen)
		return
	}
	marshaler := reflect.TypeFor[json.Marshaler]()
	textMarshaler := reflect.TypeFor[encoding.TextMarshaler]()
	if typ.PkgPath() != "time" && (typ.Implements(marshaler) || reflect.PointerTo(typ).Implements(marshaler) ||
		typ.Implements(textMarshaler) || reflect.PointerTo(typ).Implements(textMarshaler)) {
		t.Errorf("%s encodes itself: check that its JSON keeps every field, then allow it here", typ)
	}
	switch typ.Kind() {
	case reflect.Slice, reflect.Array:
		checkKeyType(t, typ.Elem(), seen)
	case reflect.Map, reflect.Interface, reflect.Func, reflect.Chan:
		t.Errorf("%s cannot be part of a cache key", typ)
	case reflect.Struct:
		if typ.PkgPath() == "time" {
			return
		}
		for f := range typ.Fields() {
			if !f.IsExported() {
				t.Errorf("%s.%s is unexported, so the cache key leaves it out", typ, f.Name)
			}
			if tag, ok := f.Tag.Lookup("json"); ok {
				t.Errorf("%s.%s has the JSON tag %q: check that the cache key keeps it", typ, f.Name, tag)
			}
			checkKeyType(t, f.Type, seen)
		}
	}
}
