package patch

import (
	"encoding/binary"
	"testing"
)

// The animal-outfit-layers edits: AttatchSprite's AddChild call goes to the thunk, and the thunk's slot load,
// fallback branch and register moves are the ones native/qol_dressz_android.c checks.
func TestDressZTable(t *testing.T) {
	arm64 := mustLoad(t, "patches/libgame-arm64.tbl")
	const call, thunk, addChild, slot = 0x29b83fc, 0x2affb48, 0x29b2e7c, 0x3e8a618

	c := findTableEdit(t, arm64, call)
	if w := binary.LittleEndian.Uint32(c.Expected); w>>26 != 0x25 || branchTarget(call, w) != addChild {
		t.Fatalf("stock call %08x", w)
	}
	if w := binary.LittleEndian.Uint32(c.Replacement); w>>26 != 0x25 || branchTarget(call, w) != thunk {
		t.Fatalf("patched call %08x", w)
	}

	th := findTableEdit(t, arm64, thunk)
	if len(th.Replacement) != 32 || len(th.Expected) != 32 {
		t.Fatalf("thunk length %d", len(th.Replacement))
	}
	w := func(i int) uint32 { return binary.LittleEndian.Uint32(th.Replacement[4*i:]) }
	// adrp x16 + ldr x16, [x16, #lo12] = slot.
	adrp := w(0)
	if adrp&0x9f00001f != 0x90000010 {
		t.Fatalf("adrp %08x", adrp)
	}
	imm := int64((adrp>>29)&3 | (adrp>>5&0x7ffff)<<2)
	page := int64(thunk)&^0xfff + imm<<12
	ldr := w(1)
	if ldr&0xffc003ff != 0xf9400210 || page+int64(ldr>>10&0xfff)*8 != slot {
		t.Fatalf("slot load %08x %08x", adrp, ldr)
	}
	if w(2) != 0xb5000050 { // cbnz x16, +8
		t.Fatalf("cbnz %08x", w(2))
	}
	if w(3)>>26 != 0x05 || branchTarget(thunk+12, w(3)) != addChild {
		t.Fatalf("fallback b %08x", w(3))
	}
	for i, want := range []uint32{0x9e660144, 0xf94057a5, 0xaa1503e6, 0xd61f0200} { // fmov x4,d10; ldr x5,[x29,#0xa8]; mov x6,x21; br x16
		if w(4+i) != want {
			t.Fatalf("word %d %08x", 4+i, w(4+i))
		}
	}
}

func branchTarget(pc int64, w uint32) int64 {
	imm := int64(w & 0x3ffffff)
	if imm&0x2000000 != 0 {
		imm -= 0x4000000
	}
	return pc + imm*4
}
