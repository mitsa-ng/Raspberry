package patch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"testing"
)

func TestGuestAutoEntryTables(t *testing.T) {
	arm64 := mustLoad(t, "patches/libgame-arm64.tbl")
	if len(arm64.Edits) != 21 || len(arm64.Windows) != 31 {
		t.Fatalf("arm64 edits/windows = %d/%d", len(arm64.Edits), len(arm64.Windows))
	}
	assertTableEdit(t, arm64, 0x1ceef0c, "97e8fe17", "70f2fe17", "createGuestAccount")
	assertTableEdit(t, arm64, 0x2f9801f, "00", "f8", "state-4")
	assertTableEdit(t, arm64, 0x2f98021, "00", "f8", "state-6")
	assertTableEdit(t, arm64, 0x18d7814, "0190221e", "01d0271e", "map-load timeout")
	assertTableWindow(t, arm64, 0x1ceee3c, "20030034")
	assertTableWindow(t, arm64, 0x1ceef00, "f35341a9f55b42a9fd7bc3a8")
	assertTableWindow(t, arm64, 0x18d7808, "60f24239e000003460ba40bd")
	assertTableWindow(t, arm64, 0x18d7818, "0029201e1020211e60ba00bd8c010054")

	armv7 := mustLoad(t, "patches/libgame-armv7.tbl")
	if len(armv7.Edits) != 18 || len(armv7.Windows) != 26 {
		t.Fatalf("armv7 edits/windows = %d/%d", len(armv7.Edits), len(armv7.Windows))
	}
	assertTableEdit(t, armv7, 0x127a930, "e9f792bc", "eaf74cbe", "createGuestAccount")
	assertTableEdit(t, armv7, 0x13dc502, "39", "11", "state-4/6")
	assertTableEdit(t, armv7, 0x10b55cc, "f1ee047a", "f3ee0e7a", "map-load timeout")
	assertTableWindow(t, armv7, 0x127a848, "08b3")
	assertTableWindow(t, armv7, 0x127a926, "20460121bd46bde8b040")
	assertTableWindow(t, armv7, 0x13dc500, "40f23933")
	assertTableWindow(t, armv7, 0x10b55be, "94f8843093b1d4ed207a38ee278a")
	assertTableWindow(t, armv7, 0x10b55d0, "84ed208ab4eee78af1ee10fa05dd")
}

func TestAirArmorStateModel(t *testing.T) {
	// Abnormal before patch: {1, 4, 5, 6, 9, 10}.
	// Abnormal after patch:  {1, 5, 9, 10}; states 4 (ROOTING) and 6 (REPACKAGED) are normal.
	wantNormal := func(state int, patched bool) bool {
		switch state {
		case 1, 5, 9, 10:
			return false
		case 4, 6:
			return patched
		default:
			return true
		}
	}

	arm64 := mustLoad(t, "patches/libgame-arm64.tbl")
	in64 := syntheticTableFixture(t, arm64)
	sum64 := sha256.Sum256(in64)
	arm64.SHA256 = hex.EncodeToString(sum64[:])
	out64, err := Apply(in64, arm64)
	if err != nil {
		t.Fatal(err)
	}
	for state := 1; state <= 10; state++ {
		off := 0x2f9801c + state - 1
		if got := in64[off] == 0xf8; got != wantNormal(state, false) {
			t.Fatalf("arm64 stock state %d normal=%v (byte=%#x)", state, got, in64[off])
		}
		if got := out64[off] == 0xf8; got != wantNormal(state, true) {
			t.Fatalf("arm64 patched state %d normal=%v (byte=%#x)", state, got, out64[off])
		}
	}

	armv7 := mustLoad(t, "patches/libgame-armv7.tbl")
	in32 := syntheticTableFixture(t, armv7)
	sum32 := sha256.Sum256(in32)
	armv7.SHA256 = hex.EncodeToString(sum32[:])
	out32, err := Apply(in32, armv7)
	if err != nil {
		t.Fatal(err)
	}
	isMovT0, rd0, stockMask, ok0 := decodeThumbMovWT(in32[0x13dc500:0x13dc504])
	isMovT1, rd1, patchedMask, ok1 := decodeThumbMovWT(out32[0x13dc500:0x13dc504])
	if !ok0 || isMovT0 || rd0 != 3 || stockMask != 0x339 {
		t.Fatalf("armv7 stock MOVW = (%v, movt=%v, r%d, %#x)", ok0, isMovT0, rd0, stockMask)
	}
	if !ok1 || isMovT1 || rd1 != 3 || patchedMask != 0x311 {
		t.Fatalf("armv7 patched MOVW = (%v, movt=%v, r%d, %#x)", ok1, isMovT1, rd1, patchedMask)
	}
	for state := 1; state <= 10; state++ {
		bit := uint16(1) << (state - 1)
		if got := (stockMask & bit) == 0; got != wantNormal(state, false) {
			t.Fatalf("armv7 stock state %d normal=%v", state, got)
		}
		if got := (patchedMask & bit) == 0; got != wantNormal(state, true) {
			t.Fatalf("armv7 patched state %d normal=%v", state, got)
		}
	}
}

func TestSquareMapTimeoutDecoded(t *testing.T) {
	// VFP 8-bit float immediate expansion: imm8 0x14 = 5.0, 0x3e = 30.0.
	arm64 := findTableEdit(t, mustLoad(t, "patches/libgame-arm64.tbl"), 0x18d7814)
	if got := binary.LittleEndian.Uint32(arm64.Expected); got != 0x1e229001 {
		t.Fatalf("arm64 expected FMOV = %#08x", got)
	}
	if got := binary.LittleEndian.Uint32(arm64.Replacement); got != 0x1e27d001 {
		t.Fatalf("arm64 replacement FMOV = %#08x", got)
	}

	armv7 := findTableEdit(t, mustLoad(t, "patches/libgame-armv7.tbl"), 0x10b55cc)
	hw1Orig := binary.LittleEndian.Uint16(armv7.Expected[:2])
	hw2Orig := binary.LittleEndian.Uint16(armv7.Expected[2:])
	hw1New := binary.LittleEndian.Uint16(armv7.Replacement[:2])
	hw2New := binary.LittleEndian.Uint16(armv7.Replacement[2:])
	if hw1Orig != 0xeef1 || hw2Orig != 0x7a04 {
		t.Fatalf("armv7 expected VMOV.F32 = %04x %04x, want eef1 7a04 (s15, #5.0)", hw1Orig, hw2Orig)
	}
	if hw1New != 0xeef3 || hw2New != 0x7a0e {
		t.Fatalf("armv7 replacement VMOV.F32 = %04x %04x, want eef3 7a0e (s15, #30.0)", hw1New, hw2New)
	}
}

func TestCurlTuningAndConcurrencyDecoded(t *testing.T) {
	arm64 := mustLoad(t, "patches/libgame-arm64.tbl")
	type arm64MovCase struct {
		name      string
		off       int64
		is64      bool
		wantRd    uint32
		wantStock uint32
		wantNew   uint32
	}
	decodeARM64MovZ := func(b []byte) (is64 bool, rd, imm uint32, ok bool) {
		if len(b) != 4 {
			return false, 0, 0, false
		}
		w := binary.LittleEndian.Uint32(b)
		if w&0x7fe00000 != 0x52800000 {
			return false, 0, 0, false
		}
		return (w >> 31) != 0, w & 0x1f, (w >> 5) & 0xffff, true
	}
	for _, tc := range []arm64MovCase{
		{"static low-speed", 0x2a0409c, false, 2, 2, 15},
		{"connect timeout", 0x2a05128, true, 1, 5, 15},
		{"dns cache ttl", 0x2a05134, true, 1, 5, 240},
		{"default low-speed", 0x2a05738, false, 0, 5, 15},
		{"download concurrency", 0x2a09014, false, 2, 8, 32},
		{"idle poll", 0x2a09fa8, true, 0, 1, 10},
	} {
		ed := findTableEdit(t, arm64, tc.off)
		is64, rd, imm, ok := decodeARM64MovZ(ed.Expected)
		if !ok || is64 != tc.is64 || rd != tc.wantRd || imm != tc.wantStock {
			t.Fatalf("arm64 %s stock MOVZ = (ok=%v 64=%v r%d #%d)", tc.name, ok, is64, rd, imm)
		}
		is64, rd, imm, ok = decodeARM64MovZ(ed.Replacement)
		if !ok || is64 != tc.is64 || rd != tc.wantRd || imm != tc.wantNew {
			t.Fatalf("arm64 %s patched MOVZ = (ok=%v 64=%v r%d #%d)", tc.name, ok, is64, rd, imm)
		}
	}

	armv7 := mustLoad(t, "patches/libgame-armv7.tbl")
	decodeThumbMovS := func(b []byte) (rd, imm uint16, ok bool) {
		if len(b) != 2 {
			return 0, 0, false
		}
		hw := binary.LittleEndian.Uint16(b)
		if hw&0xf800 != 0x2000 {
			return 0, 0, false
		}
		return (hw >> 8) & 0x7, hw & 0xff, true
	}
	type armv7MovCase struct {
		name      string
		off       int64
		wantRd    uint16
		wantStock uint16
		wantNew   uint16
	}
	for _, tc := range []armv7MovCase{
		{"static low-speed", 0x192788a, 2, 2, 15},
		{"connect timeout", 0x1928024, 1, 5, 15},
		{"dns cache ttl", 0x192802c, 1, 5, 240},
		{"default low-speed", 0x1928314, 2, 5, 15},
		{"download concurrency", 0x1929ea4, 3, 8, 32},
		{"idle poll", 0x192a60a, 0, 1, 10},
	} {
		ed := findTableEdit(t, armv7, tc.off)
		rd, imm, ok := decodeThumbMovS(ed.Expected)
		if !ok || rd != tc.wantRd || imm != tc.wantStock {
			t.Fatalf("armv7 %s stock MOVS = (ok=%v r%d #%d)", tc.name, ok, rd, imm)
		}
		rd, imm, ok = decodeThumbMovS(ed.Replacement)
		if !ok || rd != tc.wantRd || imm != tc.wantNew {
			t.Fatalf("armv7 %s patched MOVS = (ok=%v r%d #%d)", tc.name, ok, rd, imm)
		}
	}
}

func TestItemLookupStubDecoded(t *testing.T) {
	lit := []byte("?i=\x00")

	arm64 := mustLoad(t, "patches/libgame-arm64.tbl")
	call := findTableEdit(t, arm64, 0x1bc4338)
	assertARM64Branch(t, call.Expected, 0x1bc4338, 0x2a09650, true)    // SendCommand
	assertARM64Branch(t, call.Replacement, 0x1bc4338, 0x2a078e4, true) // stub
	stub := findTableEdit(t, arm64, 0x2a078e4).Replacement
	assertARM64Branch(t, stub[0x14:0x18], 0x2a078f8, 0x2f47fa8, true)  // string::append(const char *, size_t)
	assertARM64Branch(t, stub[0x1c:0x20], 0x2a07900, 0x2f47de8, true)  // string::append(const string &)
	assertARM64Branch(t, stub[0x28:0x2c], 0x2a0790c, 0x2a093d4, false) // SendDownload
	if !bytes.Equal(stub[0x2c:], lit) {
		t.Fatalf("arm64 literal = %q", stub[0x2c:])
	}

	armv7 := mustLoad(t, "patches/libgame-armv7.tbl")
	call = findTableEdit(t, armv7, 0x12008bc)
	assertThumbBL(t, call.Expected, 0x12008bc, 0x19296a0)
	assertThumbBL(t, call.Replacement, 0x12008bc, 0x1929158)
	stub = findTableEdit(t, armv7, 0x1929158).Replacement
	assertThumbBL(t, stub[0x0a:0x0e], 0x1929162, 0x1c810a8) // string::append(const char *)
	assertThumbBL(t, stub[0x12:0x16], 0x192916a, 0x1c80ecc) // string::append(const string &)
	assertThumbBWide(t, stub[0x1a:0x1e], 0x1929172, 0x192a7f4)
	if !bytes.Equal(stub[0x20:], lit) {
		t.Fatalf("armv7 literal = %q", stub[0x20:])
	}
}

// assertThumbBL checks a Thumb BL, which differs from B.W only in bit 14 of the second halfword.
func assertThumbBL(t *testing.T, instruction []byte, pc, wantTarget uint32) {
	t.Helper()
	if len(instruction) != 4 || instruction[3]&0xd0 != 0xd0 {
		t.Fatalf("not a Thumb BL: %x", instruction)
	}
	b := bytes.Clone(instruction)
	b[3] &^= 0x40
	assertThumbBWide(t, b, pc, wantTarget)
}

func TestGuestAutoEntryBranchTargets(t *testing.T) {
	arm64 := findTableEdit(t, mustLoad(t, "patches/libgame-arm64.tbl"), 0x1ceef0c)
	assertARM64Branch(t, arm64.Expected, uint64(arm64.Offset), 0x1ca9168, false)
	assertARM64Branch(t, arm64.Replacement, uint64(arm64.Offset), 0x1cab8cc, false)

	armv7 := findTableEdit(t, mustLoad(t, "patches/libgame-armv7.tbl"), 0x127a930)
	assertThumbBWide(t, armv7.Expected, uint32(armv7.Offset), 0x1264258)
	assertThumbBWide(t, armv7.Replacement, uint32(armv7.Offset), 0x12655cc)
}

func TestGuestAutoEntrySyntheticChangesOnlyChangedBytes(t *testing.T) {
	for _, name := range []string{"arm64", "armv7"} {
		t.Run(name, func(t *testing.T) {
			tab := mustLoad(t, "patches/libgame-"+name+".tbl")
			input := syntheticTableFixture(t, tab)

			// Keep the production hash locked in the table; only this synthetic copy gets a fixture digest.
			sum := sha256.Sum256(input)
			tab.SHA256 = hex.EncodeToString(sum[:])
			output, err := Apply(input, tab)
			if err != nil {
				t.Fatal(err)
			}

			wantOffsets := make([]int, 0)
			for _, edit := range tab.Edits {
				start := int(edit.Offset)
				if !bytes.Equal(output[start:start+len(edit.Replacement)], edit.Replacement) {
					t.Fatalf("replacement missing at %#x", edit.Offset)
				}
				for i := range edit.Replacement {
					if edit.Expected[i] != edit.Replacement[i] {
						wantOffsets = append(wantOffsets, start+i)
					}
				}
			}
			sort.Ints(wantOffsets)
			next := 0
			for i := range input {
				wantChanged := next < len(wantOffsets) && wantOffsets[next] == i
				if changed := input[i] != output[i]; changed != wantChanged {
					t.Fatalf("byte %#x changed=%v, wanted=%v", i, changed, wantChanged)
				}
				if wantChanged {
					next++
				}
			}
			if next != len(wantOffsets) {
				t.Fatalf("verified %d/%d intended changed bytes", next, len(wantOffsets))
			}
		})
	}
}

func assertTableEdit(t *testing.T, tab Table, offset int64, expected, replacement, comment string) {
	t.Helper()
	edit := findTableEdit(t, tab, offset)
	if hex.EncodeToString(edit.Expected) != expected || hex.EncodeToString(edit.Replacement) != replacement {
		t.Fatalf("edit %#x bytes = %x -> %x", offset, edit.Expected, edit.Replacement)
	}
	if !strings.Contains(edit.Comment, comment) {
		t.Fatalf("edit %#x comment = %q, want %q", offset, edit.Comment, comment)
	}
}

func findTableEdit(t *testing.T, tab Table, offset int64) Edit {
	t.Helper()
	for _, edit := range tab.Edits {
		if edit.Offset == offset {
			return edit
		}
	}
	t.Fatalf("no edit at %#x", offset)
	return Edit{}
}

func assertTableWindow(t *testing.T, tab Table, offset int64, expected string) {
	t.Helper()
	for _, window := range tab.Windows {
		if window.Offset == offset {
			if hex.EncodeToString(window.Expected) != expected {
				t.Fatalf("window %#x bytes = %x", offset, window.Expected)
			}
			return
		}
	}
	t.Fatalf("no window at %#x", offset)
}

func syntheticTableFixture(t *testing.T, tab Table) []byte {
	t.Helper()
	var size int64
	for _, window := range tab.Windows {
		if end := window.Offset + int64(len(window.Expected)); end > size {
			size = end
		}
	}
	for _, edit := range tab.Edits {
		if end := edit.Offset + int64(len(edit.Expected)); end > size {
			size = end
		}
	}
	fixture := make([]byte, int(size))
	for _, window := range tab.Windows {
		copy(fixture[window.Offset:], window.Expected)
	}
	for _, edit := range tab.Edits {
		copy(fixture[edit.Offset:], edit.Expected)
	}
	return fixture
}

func assertARM64Branch(t *testing.T, instruction []byte, pc, wantTarget uint64, wantLink bool) {
	t.Helper()
	if len(instruction) != 4 {
		t.Fatalf("arm64 branch length = %d", len(instruction))
	}
	word := binary.LittleEndian.Uint32(instruction)
	if word&0x7c000000 != 0x14000000 {
		t.Fatalf("not an arm64 B/BL encoding: %08x", word)
	}
	imm := int64(word & 0x03ffffff)
	if imm&(1<<25) != 0 {
		imm |= ^int64(0x03ffffff)
	}
	target := uint64(int64(pc) + (imm << 2))
	link := word&(1<<31) != 0
	if target != wantTarget || link != wantLink {
		t.Fatalf("arm64 branch at %#x targets %#x link=%v; want %#x link=%v", pc, target, link, wantTarget, wantLink)
	}
}

func assertThumbBWide(t *testing.T, instruction []byte, pc, wantTarget uint32) {
	t.Helper()
	if len(instruction) != 4 {
		t.Fatalf("Thumb B.W length = %d", len(instruction))
	}
	first := binary.LittleEndian.Uint16(instruction[:2])
	second := binary.LittleEndian.Uint16(instruction[2:])
	if first&0xf800 != 0xf000 || second&0xd000 != 0x9000 {
		t.Fatalf("not a Thumb B.W encoding: %04x %04x", first, second)
	}
	s := int32((first >> 10) & 1)
	j1 := int32((second >> 13) & 1)
	j2 := int32((second >> 11) & 1)
	i1 := ^(j1 ^ s) & 1
	i2 := ^(j2 ^ s) & 1
	imm := s<<24 | i1<<23 | i2<<22 | int32(first&0x03ff)<<12 | int32(second&0x07ff)<<1
	if imm&(1<<24) != 0 {
		imm |= ^int32(0x01ffffff)
	}
	target := uint32(int64(pc) + 4 + int64(imm))
	if target != wantTarget {
		t.Fatalf("Thumb B.W at %#x targets %#x; want %#x", pc, target, wantTarget)
	}
}
