package ipa

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// NaLogicWorldMap::Update (sub_100E32F1C) aborts a Square map load with
// SendMapLoadComplete(false) -> WORLD_ENTER_MAPFILE_ERROR ("Square map file not
// found.", string 9117) if loading has not completed within a hard-coded 5.0 s
// timer (this+0xC0, loading flag this+0xC4). On slow devices, cold file caches,
// or heavy maps, valid packs regularly exceed 5.0 s and fail transiently.
//
// Raising FMOV S1, #5.0 (imm8 0x14) to FMOV S1, #30.0 (imm8 0x3e) rescues slow
// loads without delaying genuinely missing or corrupt packs, which fail
// immediately in OnSceneChangeDepth / pre-load checks before starting the timer.
const (
	mapTimeoutRVA               = uint64(0xe32fbc)
	mapTimeoutOrigWord          = uint32(0x1e229001) // fmov s1, #5.0
	mapTimeoutPatchedWord       = uint32(0x1e27d001) // fmov s1, #30.0
	mapTimeoutGuardStart        = uint64(0xe32fa8)
	mapTimeoutSendCompletePC    = uint64(0xe32fd4)
	mapTimeoutSendCompleteEntry = uint64(0xe33004) // NaLogicWorldMap::SendMapLoadComplete(bool)
)

// mapTimeoutGuardWords is LDRB W8,[X19,#0xC4]; CBZ W8; LDR S0,[X19,#0xC0];
// FADD S0,S0,S8; STR S0,[X19,#0xC0]; FMOV S1,#5.0; FCMP S0,S1; B.LE;
// STRB WZR,[X19,#0xC4]; MOV X0,X19; MOV W1,#0; BL SendMapLoadComplete.
var mapTimeoutGuardWords = []uint32{
	0x39431268, 0x34000168, 0xbd40c260, 0x1e282800,
	0xbd00c260, mapTimeoutOrigWord, 0x1e212000, 0x540000ad,
	0x3903127f, 0xaa1303e0, 0x52800001, 0x9400000c,
}

func mapTimeoutGuardEnd() uint64 {
	return mapTimeoutGuardStart + uint64(len(mapTimeoutGuardWords))*4
}

// validateMapTimeout checks the locked stock Square map-load timeout window.
func validateMapTimeout(data []byte) error {
	end := mapTimeoutGuardEnd()
	if end > uint64(len(data)) {
		return fmt.Errorf("ipa: patch: map timeout guard window exceeds image bounds")
	}
	if !bytes.Equal(data[mapTimeoutGuardStart:end], encodeWords(mapTimeoutGuardWords)) {
		return fmt.Errorf("ipa: patch: map timeout guard mismatch")
	}
	call := binary.LittleEndian.Uint32(data[mapTimeoutSendCompletePC:])
	if target, link, ok := decodeArm64Branch(call, mapTimeoutSendCompletePC); !ok || !link || target != mapTimeoutSendCompleteEntry {
		return fmt.Errorf("ipa: patch: map timeout call is not BL SendMapLoadComplete (0x%x)", target)
	}
	return nil
}

// verifyMapTimeoutPatch checks that only the FMOV word changed, to #30.0.
func verifyMapTimeoutPatch(before, after []byte) error {
	if got := binary.LittleEndian.Uint32(after[mapTimeoutRVA:]); got != mapTimeoutPatchedWord {
		return fmt.Errorf("ipa: patch: post-patch map timeout word 0x%08x != FMOV S1, #30.0", got)
	}
	end := mapTimeoutGuardEnd()
	if !bytes.Equal(before[mapTimeoutGuardStart:mapTimeoutRVA], after[mapTimeoutGuardStart:mapTimeoutRVA]) ||
		!bytes.Equal(before[mapTimeoutRVA+4:end], after[mapTimeoutRVA+4:end]) {
		return fmt.Errorf("ipa: patch: post-patch map timeout guard mutated")
	}
	return nil
}
