package ipa

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Square map-load timeout (iOS counterpart of patches/libgame-arm64.tbl "map-load timeout"). NaLogicWorldMap::Update
// adds each frame's time to a timer (+0xc0) while the map-loading flag (+0xc4) is set and, once the timer passes 5.0 s,
// clears the flag and sends SendMapLoadComplete(false): the player sees "Square map file not found." (string 9117) and is
// sent back to the Garden although the pack is fine. Slow devices and big maps hit it (Cherry CONTRACT 2026-11-30).
//
// The patch raises the constant from 5.0 to 30.0 (FMOV S1, #30.0). A pack that cannot load at all still fails at once
// (NaLogicWorldMap::OnSceneChangeDepth), so only slow loads are rescued.
const (
	mapLoadTimeoutRVA         = uint64(0xe32fbc)
	mapLoadTimeoutOrigWord    = uint32(0x1e229001) // fmov s1, #5.0
	mapLoadTimeoutPatchedWord = uint32(0x1e27d001) // fmov s1, #30.0
	mapLoadTimeoutGuardStart  = uint64(0xe32fa8)
	mapLoadTimeoutFailCallPC  = uint64(0xe32fd4)
	mapLoadTimeoutFailTarget  = uint64(0xe33004) // NaLogicWorldMap::SendMapLoadComplete(bool)
)

// mapLoadTimeoutGuardWords is LDRB W8,[X19,#0xc4]; CBZ W8; LDR S0,[X19,#0xc0]; FADD; STR S0,[X19,#0xc0]; FMOV S1,#5.0;
// FCMP S0,S1; B.LE; STRB WZR,[X19,#0xc4]; MOV X0,X19; MOV W1,#0; BL SendMapLoadComplete.
var mapLoadTimeoutGuardWords = []uint32{
	0x39431268, 0x34000168, 0xbd40c260, 0x1e282800,
	0xbd00c260, mapLoadTimeoutOrigWord, 0x1e212000, 0x540000ad,
	0x3903127f, 0xaa1303e0, 0x52800001, 0x9400000c,
}

func mapLoadTimeoutGuardEnd() uint64 {
	return mapLoadTimeoutGuardStart + uint64(len(mapLoadTimeoutGuardWords))*4
}

// validateMapLoadTimeout checks the locked stock map-load timeout compare.
func validateMapLoadTimeout(data []byte) error {
	end := mapLoadTimeoutGuardEnd()
	if end > uint64(len(data)) {
		return fmt.Errorf("ipa: patch: map-load timeout guard window exceeds image bounds")
	}
	if !bytes.Equal(data[mapLoadTimeoutGuardStart:end], encodeWords(mapLoadTimeoutGuardWords)) {
		return fmt.Errorf("ipa: patch: map-load timeout guard mismatch")
	}
	call := binary.LittleEndian.Uint32(data[mapLoadTimeoutFailCallPC:])
	if target, link, ok := decodeArm64Branch(call, mapLoadTimeoutFailCallPC); !ok || !link || target != mapLoadTimeoutFailTarget {
		return fmt.Errorf("ipa: patch: map-load timeout failure call is not BL 0x%x", mapLoadTimeoutFailTarget)
	}
	return nil
}

// verifyMapLoadTimeoutPatch checks that only the constant word changed, to FMOV S1, #30.0.
func verifyMapLoadTimeoutPatch(before, after []byte) error {
	if got := binary.LittleEndian.Uint32(after[mapLoadTimeoutRVA:]); got != mapLoadTimeoutPatchedWord {
		return fmt.Errorf("ipa: patch: post-patch map-load timeout word 0x%08x != FMOV S1,#30.0", got)
	}
	end := mapLoadTimeoutGuardEnd()
	if !bytes.Equal(before[mapLoadTimeoutGuardStart:mapLoadTimeoutRVA], after[mapLoadTimeoutGuardStart:mapLoadTimeoutRVA]) ||
		!bytes.Equal(before[mapLoadTimeoutRVA+4:end], after[mapLoadTimeoutRVA+4:end]) {
		return fmt.Errorf("ipa: patch: post-patch map-load timeout guard mutated")
	}
	return nil
}
