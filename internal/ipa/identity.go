package ipa

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	stockDisplayNameLine = "\t<key>CFBundleDisplayName</key>\n\t<string>LINE PLAY</string>\n"
	stockBundleNameLine  = "\t<key>CFBundleName</key>\n\t<string>LINE PLAY</string>\n"
	stockBundleIDLine    = "\t<key>CFBundleIdentifier</key>\n\t<string>" + BundleIdentifier + "</string>\n"
)

// bundleIDRE is the bundle ID shape: at least two dot-separated, non-empty
// segments of ASCII letters, digits and hyphens.
var bundleIDRE = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// ValidateBundleID checks an optional --bundle-id. Empty keeps the stock ID.
// Errors never echo the input.
func ValidateBundleID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 127 || !bundleIDRE.MatchString(id) {
		return errors.New("--bundle-id must be at most 127 ASCII characters: at least two dot-separated segments of letters, digits and hyphens")
	}
	if strings.EqualFold(id, BundleIdentifier) {
		return errors.New("--bundle-id must differ from the stock bundle ID " + BundleIdentifier)
	}
	return nil
}

var infoPlistStringsPaths = [...]string{
	"Payload/LINEPlay_Store.app/Base.lproj/InfoPlist.strings",
	"Payload/LINEPlay_Store.app/en.lproj/InfoPlist.strings",
	"Payload/LINEPlay_Store.app/ja.lproj/InfoPlist.strings",
	"Payload/LINEPlay_Store.app/ko.lproj/InfoPlist.strings",
	"Payload/LINEPlay_Store.app/th.lproj/InfoPlist.strings",
	"Payload/LINEPlay_Store.app/zh-Hant.lproj/InfoPlist.strings",
}

// IdentityOptions controls optional display-name overrides applied during IPA
// packaging. Empty fields preserve stock values.
type IdentityOptions struct {
	Rename   string // optional CFBundleDisplayName + CFBundleName (+ localized InfoPlist.strings)
	BundleID string // optional CFBundleIdentifier (--bundle-id)
}

// ValidateRename checks an optional display name for --rename.
func ValidateRename(name string) error {
	if name == "" {
		return nil
	}
	if !utf8.ValidString(name) {
		return errors.New("--rename must be valid UTF-8")
	}
	if strings.TrimSpace(name) == "" {
		return errors.New("--rename cannot be whitespace only")
	}
	if utf8.RuneCountInString(name) > 80 || len(name) > 256 {
		return errors.New("--rename is too long (max 80 characters)")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("--rename cannot contain control characters")
		}
	}
	return nil
}

func isInfoPlistStringsPath(name string) bool {
	for _, p := range infoPlistStringsPaths {
		if p == name {
			return true
		}
	}
	return false
}

func xmlEscapeString(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func patchInfoPlist(plist []byte, opts IdentityOptions) ([]byte, error) {
	if err := ValidateRename(opts.Rename); err != nil {
		return nil, err
	}
	if err := ValidateBundleID(opts.BundleID); err != nil {
		return nil, err
	}
	out, err := addSupportedDevices(plist)
	if err != nil {
		return nil, err
	}
	if opts.Rename != "" {
		esc := xmlEscapeString(opts.Rename)
		out, err = replaceExactOnce(out, stockDisplayNameLine, "\t<key>CFBundleDisplayName</key>\n\t<string>"+esc+"</string>\n", "CFBundleDisplayName")
		if err != nil {
			return nil, err
		}
		out, err = replaceExactOnce(out, stockBundleNameLine, "\t<key>CFBundleName</key>\n\t<string>"+esc+"</string>\n", "CFBundleName")
		if err != nil {
			return nil, err
		}
	}
	if opts.BundleID != "" {
		out, err = replaceExactOnce(out, stockBundleIDLine, "\t<key>CFBundleIdentifier</key>\n\t<string>"+opts.BundleID+"</string>\n", "CFBundleIdentifier")
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func replaceExactOnce(data []byte, oldStr, newStr, label string) ([]byte, error) {
	oldB := []byte(oldStr)
	if bytes.Count(data, oldB) != 1 {
		return nil, fmt.Errorf("ipa: package: Info.plist has missing or ambiguous %s anchor", label)
	}
	return bytes.Replace(data, oldB, []byte(newStr), 1), nil
}

type plistKV struct {
	key string
	val string
}

// patchInfoPlistStrings decodes a binary plist ("bplist00") InfoPlist.strings
// string dictionary, replaces CFBundleDisplayName with name, and encodes a
// deterministic UTF-8 XML plist preserving every other localized entry.
func patchInfoPlistStrings(raw []byte, name string) ([]byte, error) {
	if err := ValidateRename(name); err != nil {
		return nil, err
	}
	entries, err := parseBPlistStringDict(raw)
	if err != nil {
		return nil, err
	}
	hits := 0
	for i := range entries {
		if entries[i].key == "CFBundleDisplayName" {
			entries[i].val = name
			hits++
		}
	}
	if hits != 1 {
		return nil, errors.New("ipa: package: InfoPlist.strings missing unique CFBundleDisplayName")
	}
	return encodeXMLStringDict(entries), nil
}

func encodeXMLStringDict(entries []plistKV) []byte {
	sorted := append([]plistKV(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].key < sorted[j].key })
	var buf bytes.Buffer
	buf.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	buf.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	buf.WriteString("<plist version=\"1.0\">\n")
	buf.WriteString("<dict>\n")
	for _, kv := range sorted {
		buf.WriteString("\t<key>")
		_ = xml.EscapeText(&buf, []byte(kv.key))
		buf.WriteString("</key>\n\t<string>")
		_ = xml.EscapeText(&buf, []byte(kv.val))
		buf.WriteString("</string>\n")
	}
	buf.WriteString("</dict>\n")
	buf.WriteString("</plist>\n")
	return buf.Bytes()
}

// parseBPlistStringDict parses a flat bplist00 root dictionary whose keys and
// values are ASCII (0x5x) or UTF-16BE (0x6x) strings.
func parseBPlistStringDict(b []byte) ([]plistKV, error) {
	const headerLen = 8
	const trailerLen = 32
	if len(b) < headerLen+trailerLen || string(b[:headerLen]) != "bplist00" {
		return nil, errors.New("ipa: package: InfoPlist.strings is not bplist00")
	}
	tr := b[len(b)-trailerLen:]
	offSize := int(tr[6])
	refSize := int(tr[7])
	numObj := binary.BigEndian.Uint64(tr[8:16])
	topObj := binary.BigEndian.Uint64(tr[16:24])
	offTableOff := binary.BigEndian.Uint64(tr[24:32])

	if (offSize != 1 && offSize != 2 && offSize != 4 && offSize != 8) ||
		(refSize != 1 && refSize != 2 && refSize != 4) ||
		numObj == 0 || numObj > 4096 || topObj >= numObj {
		return nil, errors.New("ipa: package: malformed bplist00 trailer")
	}
	tableEnd := offTableOff + numObj*uint64(offSize)
	if offTableOff < headerLen || tableEnd < offTableOff || tableEnd > uint64(len(b)-trailerLen) {
		return nil, errors.New("ipa: package: bplist00 offset table out of range")
	}
	offsets := make([]uint64, numObj)
	for i := uint64(0); i < numObj; i++ {
		off, ok := readBEUint(b, offTableOff+i*uint64(offSize), offSize)
		if !ok || off < headerLen || off >= offTableOff {
			return nil, errors.New("ipa: package: bplist00 object offset out of range")
		}
		offsets[i] = off
	}

	readLen := func(pos uint64, low byte) (uint64, uint64, error) {
		if low != 0x0f {
			return uint64(low), pos, nil
		}
		if pos >= offTableOff {
			return 0, 0, errors.New("ipa: package: bplist00 truncated length")
		}
		m := b[pos]
		if m>>4 != 0x1 {
			return 0, 0, errors.New("ipa: package: bplist00 non-int length marker")
		}
		nBytes := 1 << (m & 0x0f)
		if nBytes > 8 || pos+1+uint64(nBytes) > offTableOff {
			return 0, 0, errors.New("ipa: package: bplist00 invalid int length size")
		}
		v, ok := readBEUint(b, pos+1, nBytes)
		if !ok {
			return 0, 0, errors.New("ipa: package: bplist00 truncated int length")
		}
		return v, pos + 1 + uint64(nBytes), nil
	}

	readString := func(idx uint64) (string, error) {
		if idx >= numObj {
			return "", errors.New("ipa: package: bplist00 string ref out of range")
		}
		pos := offsets[idx]
		m := b[pos]
		kind := m >> 4
		count, dataPos, err := readLen(pos+1, m&0x0f)
		if err != nil {
			return "", err
		}
		switch kind {
		case 0x5: // ASCII
			if count > offTableOff-dataPos {
				return "", errors.New("ipa: package: bplist00 ascii string out of range")
			}
			return string(b[dataPos : dataPos+count]), nil
		case 0x6: // UTF-16BE
			if count > (offTableOff-dataPos)/2 {
				return "", errors.New("ipa: package: bplist00 utf16 string out of range")
			}
			u := make([]uint16, count)
			for i := uint64(0); i < count; i++ {
				u[i] = binary.BigEndian.Uint16(b[dataPos+2*i:])
			}
			return string(utf16.Decode(u)), nil
		default:
			return "", fmt.Errorf("ipa: package: bplist00 unexpected string marker 0x%02x", m)
		}
	}

	pos := offsets[topObj]
	m := b[pos]
	if m>>4 != 0xd {
		return nil, errors.New("ipa: package: bplist00 root is not a dictionary")
	}
	count, refsPos, err := readLen(pos+1, m&0x0f)
	if err != nil {
		return nil, err
	}
	need := count * 2 * uint64(refSize)
	if count > 512 || refsPos+need < refsPos || refsPos+need > offTableOff {
		return nil, errors.New("ipa: package: bplist00 dict refs out of range")
	}
	out := make([]plistKV, 0, count)
	for i := uint64(0); i < count; i++ {
		kRef, ok1 := readBEUint(b, refsPos+i*uint64(refSize), refSize)
		vRef, ok2 := readBEUint(b, refsPos+(count+i)*uint64(refSize), refSize)
		if !ok1 || !ok2 {
			return nil, errors.New("ipa: package: bplist00 truncated dict ref")
		}
		k, err := readString(kRef)
		if err != nil {
			return nil, err
		}
		v, err := readString(vRef)
		if err != nil {
			return nil, err
		}
		out = append(out, plistKV{key: k, val: v})
	}
	return out, nil
}

func readBEUint(b []byte, off uint64, width int) (uint64, bool) {
	if off+uint64(width) < off || off+uint64(width) > uint64(len(b)) {
		return 0, false
	}
	var v uint64
	for i := 0; i < width; i++ {
		v = (v << 8) | uint64(b[off+uint64(i)])
	}
	return v, true
}
