package ipa

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

// fmovS1Imm decodes FMOV S1, #imm (VFPExpandImm for single precision: imm8 = a:b:cdefgh gives sign a, exponent
// NOT(b):bbbbb:cd and fraction efgh followed by zeros).
func fmovS1Imm(word uint32) (float32, bool) {
	if word&0xffe01fff != 0x1e201001 {
		return 0, false
	}
	imm8 := (word >> 13) & 0xff
	a, b, c := imm8>>7, (imm8>>6)&1, imm8&0x3f
	exp := (b^1)<<7 | b*0x7c | c>>4
	return math.Float32frombits(a<<31 | exp<<23 | (c&0xf)<<19), true
}

func TestMapLoadTimeoutWords(t *testing.T) {
	if v, ok := fmovS1Imm(mapLoadTimeoutOrigWord); !ok || v != 5.0 {
		t.Fatalf("stock word decodes to %v (ok %t), want FMOV S1,#5.0", v, ok)
	}
	if v, ok := fmovS1Imm(mapLoadTimeoutPatchedWord); !ok || v != 30.0 {
		t.Fatalf("patched word decodes to %v (ok %t), want FMOV S1,#30.0", v, ok)
	}
	call := mapLoadTimeoutGuardWords[(mapLoadTimeoutFailCallPC-mapLoadTimeoutGuardStart)/4]
	if target, link, ok := decodeArm64Branch(call, mapLoadTimeoutFailCallPC); !ok || !link || target != mapLoadTimeoutFailTarget {
		t.Fatalf("failure call decodes to 0x%x link=%t ok=%t", target, link, ok)
	}
}

func TestMapLoadTimeoutSynthetic(t *testing.T) {
	prepared := syntheticPreparedImage()
	if err := validateMapLoadTimeout(prepared); err != nil {
		t.Fatal(err)
	}
	out, err := emitAllPatches(prepared)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(out[mapLoadTimeoutRVA:]); got != mapLoadTimeoutPatchedWord {
		t.Fatalf("timeout word 0x%08x, want FMOV S1,#30.0", got)
	}
	for off := mapLoadTimeoutGuardStart; off < mapLoadTimeoutGuardEnd(); off += 4 {
		if off != mapLoadTimeoutRVA && !bytes.Equal(prepared[off:off+4], out[off:off+4]) {
			t.Fatalf("guard word at 0x%x changed", off)
		}
	}
	if err := verifyMapLoadTimeoutPatch(prepared, out); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range patchCallsiteRanges() {
		if r.start == mapLoadTimeoutRVA && r.end == mapLoadTimeoutRVA+4 {
			found = true
		}
	}
	if !found {
		t.Fatal("patchCallsiteRanges missing the map-load timeout word")
	}
}

func TestMapLoadTimeoutRejectsDrift(t *testing.T) {
	for off := mapLoadTimeoutGuardStart; off < mapLoadTimeoutGuardEnd(); off += 4 {
		img := syntheticPreparedImage()
		img[off] ^= 0x01
		if err := validateMapLoadTimeout(img); err == nil {
			t.Fatalf("accepted mutated guard word at 0x%x", off)
		}
		if _, err := emitAllPatches(img); err == nil {
			t.Fatalf("emitAllPatches accepted mutated guard word at 0x%x", off)
		}
	}
}

func TestMapLoadTimeoutVerifyRejectsWrongPatch(t *testing.T) {
	prepared := syntheticPreparedImage()
	out, err := emitAllPatches(prepared)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), out...)
	binary.LittleEndian.PutUint32(bad[mapLoadTimeoutRVA:], mapLoadTimeoutOrigWord)
	if err := verifyMapLoadTimeoutPatch(prepared, bad); err == nil {
		t.Fatal("accepted the stock 5 s constant")
	}
	bad = append([]byte(nil), out...)
	bad[mapLoadTimeoutFailCallPC] ^= 0x01
	if err := verifyMapLoadTimeoutPatch(prepared, bad); err == nil {
		t.Fatal("accepted a mutated failure call")
	}
}
