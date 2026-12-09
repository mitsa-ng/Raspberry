package patch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

// synthArsc is a resource table with a string-pool stand-in and one package
// chunk whose name field holds pkg.
func synthArsc(pkg string, pkgCount uint32) []byte {
	pk := make([]byte, 296) // 288-byte package header plus an 8-byte body
	binary.LittleEndian.PutUint16(pk, arscTypePackage)
	binary.LittleEndian.PutUint16(pk[2:], 288)
	binary.LittleEndian.PutUint32(pk[4:], uint32(len(pk)))
	binary.LittleEndian.PutUint32(pk[8:], 0x7f)
	for i, u := range utf16.Encode([]rune(pkg)) {
		binary.LittleEndian.PutUint16(pk[arscPkgNameOff+2*i:], u)
	}
	body := append([]byte{1, 0, 8, 0, 8, 0, 0, 0}, pk...) // type 0x0001, hdr 8, size 8
	h := make([]byte, 12)
	binary.LittleEndian.PutUint16(h, arscTypeTable)
	binary.LittleEndian.PutUint16(h[2:], 12)
	binary.LittleEndian.PutUint32(h[4:], uint32(12+len(body)))
	binary.LittleEndian.PutUint32(h[8:], pkgCount)
	return append(h, body...)
}

// arscPkgName decodes the NUL-terminated package name of a synthetic table.
func arscPkgName(t *testing.T, b []byte) string {
	t.Helper()
	off := 12 + 8 + arscPkgNameOff
	var u []uint16
	for i := 0; i < arscPkgNameLen && binary.LittleEndian.Uint16(b[off+2*i:]) != 0; i++ {
		u = append(u, binary.LittleEndian.Uint16(b[off+2*i:]))
	}
	return string(utf16.Decode(u))
}

func TestRenameResourcePackageSynthetic(t *testing.T) {
	const oldName, newName = "jp.naver.lineplay.android", "org.example.lineplay.beta"
	in := synthArsc(oldName, 1)
	out, err := RenameResourcePackage(in, oldName, newName)
	if err != nil {
		t.Fatalf("RenameResourcePackage: %v", err)
	}
	if len(out) != len(in) || arscPkgName(t, out) != newName {
		t.Fatalf("renamed to %q, len %d/%d", arscPkgName(t, out), len(out), len(in))
	}
	nameStart := 12 + 8 + arscPkgNameOff
	if !bytes.Equal(out[:nameStart], in[:nameStart]) || !bytes.Equal(out[nameStart+256:], in[nameStart+256:]) {
		t.Fatal("bytes outside the package name changed")
	}
	if !bytes.Equal(in, synthArsc(oldName, 1)) {
		t.Fatal("input modified")
	}
	if _, err := RenameResourcePackage(in, "other.pkg", newName); !errors.Is(err, ErrArsc) {
		t.Fatalf("wrong old name: %v", err)
	}
	if _, err := RenameResourcePackage(synthArsc(oldName, 2), oldName, newName); !errors.Is(err, ErrArsc) {
		t.Fatalf("packageCount 2: %v", err)
	}
	if _, err := RenameResourcePackage(in[:len(in)-1], oldName, newName); !errors.Is(err, ErrArsc) {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := RenameResourcePackage(in, oldName, ""); !errors.Is(err, ErrArsc) {
		t.Fatalf("empty new name: %v", err)
	}
}

func TestRenameResourcePackageRealBaseline(t *testing.T) {
	path := filepath.Join(os.TempDir(), "opencode", "raspberry", "appid-20261205", "resources.arsc")
	in, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("private stock resources.arsc not present at %s", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	const stock = "jp.naver.lineplay.android"
	out, err := RenameResourcePackage(in, stock, "org.example.lineplay.beta")
	if err != nil {
		t.Fatalf("real resources.arsc: %v", err)
	}
	if len(out) != len(in) {
		t.Fatalf("length %d, want %d", len(out), len(in))
	}
	// The package name is the only difference; find it and check the rest.
	var diff int
	for i := range in {
		if in[i] != out[i] {
			diff++
		}
	}
	if diff == 0 || diff > 256 {
		t.Fatalf("%d bytes differ, want only the 256-byte name field", diff)
	}
}
