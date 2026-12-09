package ipa

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Client download concurrency and high-RTT libcurl timeout/DNS tuning on the
// hash-locked LINEPlay_Store arm64 binary:
//
//  1. ADIManager::ADIManager (0x17a97f4): raise the download pool /
//     CHttpDownloader concurrency limit stored at this+0xC0 from 8 to 32.
//  2. ADIRequest::ADIRequest (0x179cd94): raise the default low-speed timeout
//     (this+0x7c, uint16_t) from 5 s to 15 s.
//  3. ADIGetRequest::_BeginCall (0x17a3988): raise the static-resource
//     low-speed timeout passed to CurlWrapper::SetLowSpeedLimit(1024, 2) from
//     2 s to 15 s.
//  4. ADIRequest::_BeginCall (0x179d074): raise CURLOPT_CONNECTTIMEOUT from
//     5 s to 15 s and CURLOPT_DNS_CACHE_TIMEOUT from 5 s to 240 s.
//  5. ADIManager::WorkerSendToDownload (0x17a9f64): an idle download worker
//     polls its queue every 10 ms instead of every 1 ms.
const (
	curlDownloadPoolRVA         = uint64(0x17a98c4)
	curlDownloadPoolOrigWord    = uint32(0x52800108) // mov w8, #8
	curlDownloadPoolPatchedWord = uint32(0x52800408) // mov w8, #32

	curlDefaultLowSpeedRVA         = uint64(0x179ce58)
	curlDefaultLowSpeedOrigWord    = uint32(0x528000a8) // mov w8, #5
	curlDefaultLowSpeedPatchedWord = uint32(0x528001e8) // mov w8, #15

	curlStaticLowSpeedRVA         = uint64(0x17a3a7c)
	curlStaticLowSpeedOrigWord    = uint32(0x52800042) // mov w2, #2
	curlStaticLowSpeedPatchedWord = uint32(0x528001e2) // mov w2, #15

	curlConnectTimeoutRVA         = uint64(0x179d0b4)
	curlConnectTimeoutOrigWord    = uint32(0x528000a1) // mov w1, #5
	curlConnectTimeoutPatchedWord = uint32(0x528001e1) // mov w1, #15

	curlDNSCacheTimeoutRVA         = uint64(0x179d0c0)
	curlDNSCacheTimeoutOrigWord    = uint32(0x528000a1) // mov w1, #5
	curlDNSCacheTimeoutPatchedWord = uint32(0x52801e01) // mov w1, #240

	curlIdlePollRVA         = uint64(0x17a9fe4)
	curlIdlePollOrigWord    = uint32(0x52800020) // mov w0, #1
	curlIdlePollPatchedWord = uint32(0x52800140) // mov w0, #10
)

type curlTuningEdit struct {
	name    string
	rva     uint64
	orig    uint32
	patched uint32
}

type curlTuningWindow struct {
	name  string
	start uint64
	words []uint32
	edits []curlTuningEdit
}

var curlTuningWindows = []curlTuningWindow{
	{
		name:  "ADIManager download pool size",
		start: 0x17a98b8,
		words: []uint32{
			0xf80b0d1f, 0xf9005e7f, 0xa90a227f, curlDownloadPoolOrigWord,
			0x91032260, 0xb900c268, 0x52800001, 0x94079718,
			0x91034260, 0x52800001,
		},
		edits: []curlTuningEdit{
			{
				name:    "ADIManager download pool size",
				rva:     curlDownloadPoolRVA,
				orig:    curlDownloadPoolOrigWord,
				patched: curlDownloadPoolPatchedWord,
			},
		},
	},
	{
		name:  "ADIRequest default low-speed timeout",
		start: 0x179ce4c,
		words: []uint32{
			0x94000011, 0x52a00048, 0xb9007a68, curlDefaultLowSpeedOrigWord,
			0x7900fa68, 0x52800408, 0xb9008268, 0xf9006e7f,
		},
		edits: []curlTuningEdit{
			{
				name:    "ADIRequest default low-speed timeout",
				rva:     curlDefaultLowSpeedRVA,
				orig:    curlDefaultLowSpeedOrigWord,
				patched: curlDefaultLowSpeedPatchedWord,
			},
		},
	},
	{
		name:  "ADIGetRequest static low-speed timeout",
		start: 0x17a3a64,
		words: []uint32{
			0xaa1403e0, 0x52800001, 0x528000a2, 0x97ffe6f1,
			0xaa1403e0, 0x52800401, curlStaticLowSpeedOrigWord, 0x97ffe6d1,
			0xaa1303e0, 0x52800021, 0x97fff765,
		},
		edits: []curlTuningEdit{
			{
				name:    "ADIGetRequest static low-speed timeout",
				rva:     curlStaticLowSpeedRVA,
				orig:    curlStaticLowSpeedOrigWord,
				patched: curlStaticLowSpeedPatchedWord,
			},
		},
	},
	{
		name:  "ADIRequest connect and DNS cache timeouts",
		start: 0x179d0a0,
		words: []uint32{
			0x91004281, 0xaa1303e0, 0x94001169, 0x35000200,
			0xaa1303e0, curlConnectTimeoutOrigWord, 0x9400117a, 0xaa1303e0,
			curlDNSCacheTimeoutOrigWord, 0x94001185, 0x7940f281, 0xaa1303e0,
		},
		edits: []curlTuningEdit{
			{
				name:    "ADIRequest connect timeout",
				rva:     curlConnectTimeoutRVA,
				orig:    curlConnectTimeoutOrigWord,
				patched: curlConnectTimeoutPatchedWord,
			},
			{
				name:    "ADIRequest DNS cache timeout",
				rva:     curlDNSCacheTimeoutRVA,
				orig:    curlDNSCacheTimeoutOrigWord,
				patched: curlDNSCacheTimeoutPatchedWord,
			},
		},
	},
	{
		name:  "ADIManager download worker idle poll",
		start: 0x17a9fd0,
		words: []uint32{
			0xb40000a0, 0x940001e4, 0xaa1503e0, 0x940002b4,
			0xb5ffffa0, curlIdlePollOrigWord, 0x940794a4, 0x17fffff1,
		},
		edits: []curlTuningEdit{
			{
				name:    "ADIManager download worker idle poll",
				rva:     curlIdlePollRVA,
				orig:    curlIdlePollOrigWord,
				patched: curlIdlePollPatchedWord,
			},
		},
	},
	itemLookupWindow,
}

func (w curlTuningWindow) end() uint64 {
	return w.start + uint64(len(w.words))*4
}

func curlTuningCallsiteRanges() []byteRange {
	var out []byteRange
	for _, w := range curlTuningWindows {
		for _, e := range w.edits {
			out = append(out, byteRange{e.rva, e.rva + 4, e.name})
		}
	}
	return out
}

func validateCurlTuning(data []byte) error {
	for _, w := range curlTuningWindows {
		end := w.end()
		if end < w.start || end > uint64(len(data)) {
			return fmt.Errorf("ipa: patch: %s guard window exceeds image bounds", w.name)
		}
		if !bytes.Equal(data[w.start:end], encodeWords(w.words)) {
			return fmt.Errorf("ipa: patch: %s guard mismatch", w.name)
		}
		for _, e := range w.edits {
			if e.rva < w.start || e.rva+4 > end || (e.rva-w.start)%4 != 0 {
				return fmt.Errorf("ipa: patch: %s edit RVA outside guard window", e.name)
			}
			if got := binary.LittleEndian.Uint32(data[e.rva:]); got != e.orig {
				return fmt.Errorf("ipa: patch: %s baseline word 0x%08x != expected 0x%08x", e.name, got, e.orig)
			}
		}
	}
	return nil
}

func emitCurlTuningPatches(out []byte) {
	for _, w := range curlTuningWindows {
		for _, e := range w.edits {
			binary.LittleEndian.PutUint32(out[e.rva:], e.patched)
		}
	}
}

func verifyCurlTuningPatches(before, after []byte) error {
	for _, w := range curlTuningWindows {
		end := w.end()
		if end > uint64(len(before)) || end > uint64(len(after)) {
			return fmt.Errorf("ipa: patch: %s post-patch guard exceeds image bounds", w.name)
		}
		for off := w.start; off < end; off += 4 {
			var edit *curlTuningEdit
			for i := range w.edits {
				if w.edits[i].rva == off {
					edit = &w.edits[i]
					break
				}
			}
			got := binary.LittleEndian.Uint32(after[off:])
			if edit != nil {
				if got != edit.patched {
					return fmt.Errorf("ipa: patch: post-patch %s word 0x%08x != expected 0x%08x",
						edit.name, got, edit.patched)
				}
				continue
			}
			if !bytes.Equal(before[off:off+4], after[off:off+4]) {
				return fmt.Errorf("ipa: patch: post-patch %s guard mutated at 0x%x", w.name, off)
			}
		}
	}
	return nil
}
