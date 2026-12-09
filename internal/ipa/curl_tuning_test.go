package ipa

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestCurlTuningSynthetic(t *testing.T) {
	prepared := syntheticPreparedImage()
	if err := validateCurlTuning(prepared); err != nil {
		t.Fatal(err)
	}
	out, err := emitAllPatches(prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCurlTuningPatches(prepared, out); err != nil {
		t.Fatal(err)
	}
	ranges := patchCallsiteRanges()
	for _, w := range curlTuningWindows {
		for _, e := range w.edits {
			if got := binary.LittleEndian.Uint32(out[e.rva:]); got != e.patched {
				t.Fatalf("%s word 0x%08x, want 0x%08x", e.name, got, e.patched)
			}
			found := false
			for _, r := range ranges {
				if r.start == e.rva && r.end == e.rva+4 {
					found = true
				}
			}
			if !found {
				t.Fatalf("patchCallsiteRanges missing %s (0x%x)", e.name, e.rva)
			}
		}
		for off := w.start; off < w.end(); off += 4 {
			isEdit := false
			for _, e := range w.edits {
				if off == e.rva {
					isEdit = true
				}
			}
			if !isEdit && !bytes.Equal(prepared[off:off+4], out[off:off+4]) {
				t.Fatalf("%s guard word at 0x%x changed", w.name, off)
			}
		}
	}
}

func TestCurlTuningRejectsDrift(t *testing.T) {
	for _, w := range curlTuningWindows {
		for off := w.start; off < w.end(); off += 4 {
			img := syntheticPreparedImage()
			img[off] ^= 0x01
			if err := validateCurlTuning(img); err == nil {
				t.Fatalf("accepted mutated %s guard word at 0x%x", w.name, off)
			}
			if _, err := emitAllPatches(img); err == nil {
				t.Fatalf("emitAllPatches accepted mutated %s guard word at 0x%x", w.name, off)
			}
		}
	}
}

func TestCurlTuningVerifyRejectsWrongPatch(t *testing.T) {
	prepared := syntheticPreparedImage()
	out, err := emitAllPatches(prepared)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range curlTuningWindows {
		for _, e := range w.edits {
			bad := append([]byte(nil), out...)
			binary.LittleEndian.PutUint32(bad[e.rva:], e.orig)
			if err := verifyCurlTuningPatches(prepared, bad); err == nil {
				t.Fatalf("accepted unpatched %s", e.name)
			}
		}
		bad := append([]byte(nil), out...)
		bad[w.start] ^= 0x01
		if err := verifyCurlTuningPatches(prepared, bad); err == nil {
			t.Fatalf("accepted mutated %s guard prefix", w.name)
		}
	}
}

func TestCurlTuningDecodes(t *testing.T) {
	decodeMovz32 := func(w uint32) (rd uint32, imm uint32, ok bool) {
		if w&0xffe00000 != 0x52800000 {
			return 0, 0, false
		}
		return w & 0x1f, (w >> 5) & 0xffff, true
	}
	cases := []struct {
		name    string
		orig    uint32
		patched uint32
		wantRd  uint32
		fromImm uint32
		toImm   uint32
	}{
		{"download pool", curlDownloadPoolOrigWord, curlDownloadPoolPatchedWord, 8, 8, 32},
		{"default low-speed", curlDefaultLowSpeedOrigWord, curlDefaultLowSpeedPatchedWord, 8, 5, 15},
		{"static low-speed", curlStaticLowSpeedOrigWord, curlStaticLowSpeedPatchedWord, 2, 2, 15},
		{"connect timeout", curlConnectTimeoutOrigWord, curlConnectTimeoutPatchedWord, 1, 5, 15},
		{"DNS cache timeout", curlDNSCacheTimeoutOrigWord, curlDNSCacheTimeoutPatchedWord, 1, 5, 240},
		{"idle poll", curlIdlePollOrigWord, curlIdlePollPatchedWord, 0, 1, 10},
	}
	for _, tc := range cases {
		rd, imm, ok := decodeMovz32(tc.orig)
		if !ok || rd != tc.wantRd || imm != tc.fromImm {
			t.Fatalf("%s orig 0x%08x: got rd=%d imm=%d ok=%t", tc.name, tc.orig, rd, imm, ok)
		}
		rd, imm, ok = decodeMovz32(tc.patched)
		if !ok || rd != tc.wantRd || imm != tc.toImm {
			t.Fatalf("%s patched 0x%08x: got rd=%d imm=%d ok=%t", tc.name, tc.patched, rd, imm, ok)
		}
	}
}

func TestCurlTuningRealBaseline(t *testing.T) {
	original := loadBaselineMainForTest(t)
	if err := validateCurlTuning(original); err != nil {
		t.Fatal(err)
	}
	out, err := PatchMainExecutable(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCurlTuningPatches(original, out); err != nil {
		t.Fatal(err)
	}
	mutated := append([]byte(nil), original...)
	mutated[curlDownloadPoolRVA] ^= 0x01
	if _, err := PatchMainExecutable(mutated); err == nil {
		t.Fatal("PatchMainExecutable accepted mutated download pool word")
	}
}
