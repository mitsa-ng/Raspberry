package patch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLockedTables(t *testing.T) {
	arm64 := mustLoad(t, "patches/libgame-arm64.tbl")
	if arm64.ID != "airarmor-state6-arm64" || arm64.SHA256 != LibgameArm64SHA {
		t.Fatalf("arm64 id/hash %s %s", arm64.ID, arm64.SHA256)
	}
	if len(arm64.Edits) != 21 || len(arm64.Windows) != 31 {
		t.Fatalf("arm64 edits/windows %d/%d", len(arm64.Edits), len(arm64.Windows))
	}
	arm64State4 := findTableEdit(t, arm64, 0x2f9801f)
	if !bytes.Equal(arm64State4.Expected, []byte{0x00}) || !bytes.Equal(arm64State4.Replacement, []byte{0xf8}) {
		t.Fatalf("arm64 state-4 bytes")
	}
	arm64State6 := findTableEdit(t, arm64, 0x2f98021)
	if !bytes.Equal(arm64State6.Expected, []byte{0x00}) || !bytes.Equal(arm64State6.Replacement, []byte{0xf8}) {
		t.Fatalf("arm64 state-6 bytes")
	}
	assertTableWindow(t, arm64, 0x2f9801c, "00f8f8")
	assertTableWindow(t, arm64, 0x2f98020, "00")
	assertTableWindow(t, arm64, 0x2f98022, "f8f80000")
	arm64Timeout := findTableEdit(t, arm64, 0x18d7814)
	if !bytes.Equal(arm64Timeout.Expected, []byte{0x01, 0x90, 0x22, 0x1e}) ||
		!bytes.Equal(arm64Timeout.Replacement, []byte{0x01, 0xd0, 0x27, 0x1e}) {
		t.Fatalf("arm64 map-timeout bytes")
	}

	armv7 := mustLoad(t, "patches/libgame-armv7.tbl")
	if armv7.ID != "airarmor-state6-armv7" || armv7.SHA256 != LibgameArmv7SHA {
		t.Fatalf("armv7 id/hash %s %s", armv7.ID, armv7.SHA256)
	}
	if len(armv7.Edits) != 18 || len(armv7.Windows) != 26 {
		t.Fatalf("armv7 edits/windows %d/%d", len(armv7.Edits), len(armv7.Windows))
	}
	armv7State46 := findTableEdit(t, armv7, 0x13dc502)
	if !bytes.Equal(armv7State46.Expected, []byte{0x39}) || !bytes.Equal(armv7State46.Replacement, []byte{0x11}) {
		t.Fatalf("armv7 bytes")
	}
	assertTableWindow(t, armv7, 0x13dc500, "40f23933")
	armv7Timeout := findTableEdit(t, armv7, 0x10b55cc)
	if !bytes.Equal(armv7Timeout.Expected, []byte{0xf1, 0xee, 0x04, 0x7a}) ||
		!bytes.Equal(armv7Timeout.Replacement, []byte{0xf3, 0xee, 0x0e, 0x7a}) {
		t.Fatalf("armv7 map-timeout bytes")
	}
}

func TestApplySynthetic(t *testing.T) {
	buf := []byte{0x40, 0xf2, 0x39, 0x33, 0xaa}
	sum := sha256.Sum256(buf)
	tab, err := ParseTable(strings.NewReader("id synth\nsha256 " + hex.EncodeToString(sum[:]) + "\nwindow 0x0 40f23933\nedit 0x2 39 19 imm8\n"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Apply(buf, tab)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, []byte{0x40, 0xf2, 0x19, 0x33, 0xaa}) {
		t.Fatalf("out %x", out)
	}
	if !bytes.Equal(buf, []byte{0x40, 0xf2, 0x39, 0x33, 0xaa}) {
		t.Fatal("input mutated")
	}
}

func TestApplyRefusesUnknownHash(t *testing.T) {
	tab, err := ParseTable(strings.NewReader("id synth\nsha256 " + strings.Repeat("ab", 32) + "\nedit 0 00 01 x\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Apply([]byte{0x00}, tab)
	if !errors.Is(err, ErrHash) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "00") && strings.Contains(strings.ToLower(err.Error()), "byte") {
		t.Fatalf("error leaked input: %v", err)
	}
}

func TestApplyWrongBytes(t *testing.T) {
	buf := []byte{0x11}
	sum := sha256.Sum256(buf)
	tab, err := ParseTable(strings.NewReader("id synth\nsha256 " + hex.EncodeToString(sum[:]) + "\nedit 0 00 01 x\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Apply(buf, tab)
	if !errors.Is(err, ErrExpected) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "11") {
		t.Fatalf("error leaked input: %v", err)
	}
}

func TestApplyBounds(t *testing.T) {
	buf := []byte{0x00}
	sum := sha256.Sum256(buf)
	tab, err := ParseTable(strings.NewReader("id synth\nsha256 " + hex.EncodeToString(sum[:]) + "\nedit 0x10 00 01 x\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Apply(buf, tab)
	if !errors.Is(err, ErrBounds) {
		t.Fatalf("got %v", err)
	}
}

func TestParseRejectsSameBytes(t *testing.T) {
	_, err := ParseTable(strings.NewReader("id synth\nsha256 " + strings.Repeat("ab", 32) + "\nedit 0 00 00 x\n"))
	if !errors.Is(err, ErrTable) {
		t.Fatalf("got %v", err)
	}
}

func mustLoad(t *testing.T, rel string) Table {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", rel)
	tab, err := LoadTable(path)
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

func TestApplyFileRefusesExisting(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.bin")
	out := filepath.Join(dir, "out.bin")
	body := []byte{0x00}
	if err := os.WriteFile(in, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	tab, err := ParseTable(strings.NewReader("id synth\nsha256 " + hex.EncodeToString(sum[:]) + "\nedit 0 00 01 x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyFile(in, out, tab); err == nil {
		t.Fatal("expected existing destination to fail")
	}
}
