package ipa

import (
	"bytes"
	"errors"
)

// NaDispatcherInventory::ReqItemInfoWithType (0xecb50c) posts one
// items/{dress,room}/some lookup per item through ADIManager::SendCommand,
// whose pool has one thread, so a purchase waits behind every queued lookup.
// The call goes to a stub that appends "?i=<item code>" to the request URL and
// tail-calls ADIManager::SendDownload (32 threads). Both parts are needed:
// SendDownload drops a request whose full URL is already in flight, and all
// stock lookups share two URLs.
const (
	itemLookupCallRVA         = uint64(0xecb674)
	itemLookupCallOrigWord    = uint32(0x94237be9) // bl SendCommand (0x17aa618)
	itemLookupCallPatchedWord = uint32(0x97c4e143) // bl itemLookupStubRVA

	itemLookupStubRVA         = uint64(0x3b80)
	itemLookupAppendRVA       = uint64(0x1ac0dc4) // __stubs std::string::append(const char *)
	itemLookupSendDownloadRVA = uint64(0x17aa37c)
)

var itemLookupWindow = curlTuningWindow{
	name:  "item-name lookup send",
	start: 0xecb64c,
	words: []uint32{
		0x97e6215b, 0xaa0003f4, 0xb90012b3, 0xb0007368,
		0xf9434108, 0x08dffd08, 0x360003c8, 0xf0007380,
		0xf940c000, 0xaa1403e1, itemLookupCallOrigWord, 0x370000c0,
		0xb40000b4, 0xf9400288, 0xf9400508, 0xaa1403e0,
		0xd63f0100,
	},
	edits: []curlTuningEdit{{
		name:    "item-name lookup send",
		rva:     itemLookupCallRVA,
		orig:    itemLookupCallOrigWord,
		patched: itemLookupCallPatchedWord,
	}},
}

// itemLookupStubWords runs with X0 = ADIManager, X1 = request (URL at +0x10)
// and the caller's X29, whose item-code std::string (libc++, short or long)
// is at X29-0x38.
var itemLookupStubWords = []uint32{
	0xa9be7bfd, // stp x29, x30, [sp, #-0x20]!
	0xa90107e0, // stp x0, x1, [sp, #0x10]
	0x91004020, // add x0, x1, #0x10
	0x10000141, // adr x1, literal
	0x946af48d, // bl append
	0xd100e3a1, // sub x1, x29, #0x38
	0x39c05c28, // ldrsb w8, [x1, #0x17]
	0x36f80048, // tbz w8, #31, short string
	0xf9400021, // ldr x1, [x1]
	0x946af488, // bl append (X0 is still the URL: append returns *this)
	0xa94107e0, // ldp x0, x1, [sp, #0x10]
	0xa8c27bfd, // ldp x29, x30, [sp], #0x20
	0x145e99f3, // b SendDownload
	0x003d693f, // "?i="
}

func verifyItemLookupStub(after []byte) error {
	stub := encodeWords(itemLookupStubWords)
	if !bytes.Equal(after[itemLookupStubRVA:itemLookupStubRVA+uint64(len(stub))], stub) {
		return errors.New("ipa: patch: post-patch item-lookup stub mismatch")
	}
	return nil
}
