package ipa

import (
	"encoding/binary"
	"testing"
)

func TestItemLookupBranches(t *testing.T) {
	out, err := emitAllPatches(syntheticPreparedImage())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		pc     uint64
		target uint64
		link   bool
	}{
		{"call", itemLookupCallRVA, itemLookupStubRVA, true},
		{"append ?i=", itemLookupStubRVA + 4*4, itemLookupAppendRVA, true},
		{"append item code", itemLookupStubRVA + 9*4, itemLookupAppendRVA, true},
		{"send", itemLookupStubRVA + 12*4, itemLookupSendDownloadRVA, false},
	} {
		target, link, ok := decodeArm64Branch(binary.LittleEndian.Uint32(out[tc.pc:]), tc.pc)
		if !ok || link != tc.link || target != tc.target {
			t.Errorf("%s at 0x%x: target 0x%x link=%t ok=%t", tc.name, tc.pc, target, link, ok)
		}
	}
	if target, _, _ := decodeArm64Branch(itemLookupCallOrigWord, itemLookupCallRVA); target != 0x17aa618 {
		t.Errorf("stock call targets 0x%x", target)
	}
	if got := string(out[itemLookupStubRVA+13*4:][:4]); got != "?i=\x00" {
		t.Errorf("literal %q", got)
	}

	bad := append([]byte(nil), out...)
	bad[itemLookupStubRVA] ^= 1
	if verifyItemLookupStub(bad) == nil {
		t.Error("accepted mutated stub")
	}
}
