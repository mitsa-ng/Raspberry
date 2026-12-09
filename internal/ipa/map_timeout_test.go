package ipa

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestMapTimeoutSynthetic(t *testing.T) {
	prepared := syntheticPreparedImage()
	if err := validateMapTimeout(prepared); err != nil {
		t.Fatal(err)
	}
	out, err := emitAllPatches(prepared)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(out[mapTimeoutRVA:]); got != mapTimeoutPatchedWord {
		t.Fatalf("map timeout word 0x%08x, want FMOV S1, #30.0 (0x%08x)", got, mapTimeoutPatchedWord)
	}
	end := mapTimeoutGuardEnd()
	for off := mapTimeoutGuardStart; off < end; off += 4 {
		if off == mapTimeoutRVA {
			continue
		}
		if !bytes.Equal(prepared[off:off+4], out[off:off+4]) {
			t.Fatalf("guard word at 0x%x changed", off)
		}
	}
	if err := verifyMapTimeoutPatch(prepared, out); err != nil {
		t.Fatal(err)
	}

	found := false
	for _, r := range patchCallsiteRanges() {
		if r.start == mapTimeoutRVA && r.end == mapTimeoutRVA+4 {
			found = true
		}
	}
	if !found {
		t.Fatal("patchCallsiteRanges missing the map timeout word")
	}
}

func TestMapTimeoutRejectsDrift(t *testing.T) {
	for off := mapTimeoutGuardStart; off < mapTimeoutGuardEnd(); off += 4 {
		img := syntheticPreparedImage()
		img[off] ^= 0x01
		if err := validateMapTimeout(img); err == nil {
			t.Fatalf("accepted mutated guard word at 0x%x", off)
		}
		if _, err := emitAllPatches(img); err == nil {
			t.Fatalf("emitAllPatches accepted mutated guard word at 0x%x", off)
		}
	}
}

func TestMapTimeoutVerifyRejectsWrongPatch(t *testing.T) {
	prepared := syntheticPreparedImage()
	out, err := emitAllPatches(prepared)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), out...)
	binary.LittleEndian.PutUint32(bad[mapTimeoutRVA:], mapTimeoutOrigWord)
	if err := verifyMapTimeoutPatch(prepared, bad); err == nil {
		t.Fatal("accepted unpatched map timeout")
	}
	bad = append([]byte(nil), out...)
	bad[mapTimeoutGuardStart] ^= 0x01
	if err := verifyMapTimeoutPatch(prepared, bad); err == nil {
		t.Fatal("accepted mutated guard prefix")
	}
	bad = append([]byte(nil), out...)
	bad[mapTimeoutSendCompletePC] ^= 0x01
	if err := verifyMapTimeoutPatch(prepared, bad); err == nil {
		t.Fatal("accepted mutated SendMapLoadComplete call")
	}
}

func TestMapTimeoutDecodes(t *testing.T) {
	// ARM64 FMOV (scalar, single-precision immediate):
	// 0x1e201000 | (imm8 << 13) | Rd
	if mapTimeoutOrigWord != (0x1e201000 | (0x14 << 13) | 1) {
		t.Fatalf("orig word 0x%08x != FMOV S1, #5.0", mapTimeoutOrigWord)
	}
	if mapTimeoutPatchedWord != (0x1e201000 | (0x3e << 13) | 1) {
		t.Fatalf("patched word 0x%08x != FMOV S1, #30.0", mapTimeoutPatchedWord)
	}
	call := mapTimeoutGuardWords[(mapTimeoutSendCompletePC-mapTimeoutGuardStart)/4]
	target, link, ok := decodeArm64Branch(call, mapTimeoutSendCompletePC)
	if !ok || !link || target != mapTimeoutSendCompleteEntry {
		t.Fatalf("BL decode target=0x%x link=%t ok=%t", target, link, ok)
	}
}

func TestMapTimeoutRealBaseline(t *testing.T) {
	original := loadBaselineMainForTest(t)
	if err := validateMapTimeout(original); err != nil {
		t.Fatal(err)
	}
	out, err := PatchMainExecutable(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyMapTimeoutPatch(original, out); err != nil {
		t.Fatal(err)
	}
	mutated := append([]byte(nil), original...)
	mutated[mapTimeoutRVA] ^= 0x01
	if _, err := PatchMainExecutable(mutated); err == nil {
		t.Fatal("PatchMainExecutable accepted a mutated map timeout")
	}
}
