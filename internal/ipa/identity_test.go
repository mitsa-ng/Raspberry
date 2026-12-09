package ipa

import (
	"archive/zip"
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestValidateRename(t *testing.T) {
	for _, ok := range []string{"", "Cherry PLAY", "LINE プレイ", "Cherry & Friends"} {
		if err := ValidateRename(ok); err != nil {
			t.Fatalf("ValidateRename(%q) unexpected err: %v", ok, err)
		}
	}
	for _, bad := range []string{"  ", "bad\nline", "bad\x00nul", strings.Repeat("x", 81)} {
		if err := ValidateRename(bad); err == nil {
			t.Fatalf("ValidateRename(%q) accepted invalid name", bad)
		}
	}
}

func TestPatchInfoPlistRename(t *testing.T) {
	in := []byte("<?xml version=\"1.0\"?>\n<plist>\n<dict>\n" +
		"\t<key>CFBundleName</key>\n\t<string>LINE PLAY</string>\n" +
		"\t<key>CFBundleDisplayName</key>\n\t<string>LINE PLAY</string>\n" +
		"\t<key>CFBundleIdentifier</key>\n\t<string>jp.naver.lineplay</string>\n" +
		"\t<key>UISupportedDevices</key>\n\t<array>\n" +
		"\t\t<string>iPhone16,2</string>\n" +
		"\t</array>\n" +
		"</dict>\n</plist>\n")

	out, err := patchInfoPlist(in, IdentityOptions{Rename: "Cherry & PLAY"})
	if err != nil {
		t.Fatalf("patchInfoPlist: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "\t<key>CFBundleDisplayName</key>\n\t<string>Cherry &amp; PLAY</string>\n") {
		t.Fatalf("missing escaped CFBundleDisplayName:\n%s", s)
	}
	if !strings.Contains(s, "\t<key>CFBundleName</key>\n\t<string>Cherry &amp; PLAY</string>\n") {
		t.Fatalf("missing escaped CFBundleName:\n%s", s)
	}
	if !strings.Contains(s, "\t<key>CFBundleIdentifier</key>\n\t<string>jp.naver.lineplay</string>\n") {
		t.Fatalf("CFBundleIdentifier unexpectedly changed:\n%s", s)
	}
	if !strings.Contains(s, "\t\t<string>iPhone18,3</string>\n") {
		t.Fatalf("missing appended UISupportedDevices:\n%s", s)
	}
}

func TestPatchInfoPlistStringsRealBaseline(t *testing.T) {
	ipaPath := findBaselineIPAPath()
	if ipaPath == "" {
		t.Skip("baseline IPA not present")
	}
	raw, err := os.ReadFile(ipaPath)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	infoMember, err := findUniqueMember(zr, infoPlistZipPath)
	if err != nil {
		t.Fatal(err)
	}
	infoBytes, err := readZipMember(infoMember, maxInfoPlistBytes)
	if err != nil {
		t.Fatal(err)
	}
	patchedInfo, err := patchInfoPlist(infoBytes, IdentityOptions{Rename: "Cherry PLAY"})
	if err != nil {
		t.Fatalf("patchInfoPlist real: %v", err)
	}
	if !strings.Contains(string(patchedInfo), "<string>Cherry PLAY</string>") {
		t.Fatal("real Info.plist missing expected rename")
	}

	for _, path := range infoPlistStringsPaths {
		m, err := findUniqueMember(zr, path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		orig, err := readZipMember(m, maxInfoPlistBytes)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		patched, err := patchInfoPlistStrings(orig, "Cherry PLAY")
		if err != nil {
			t.Fatalf("patchInfoPlistStrings(%s): %v", path, err)
		}
		got := string(patched)
		if !strings.Contains(got, "<key>CFBundleDisplayName</key>\n\t<string>Cherry PLAY</string>\n") {
			t.Fatalf("%s missing renamed CFBundleDisplayName:\n%s", path, got)
		}
		if !strings.Contains(got, "<key>NSCameraUsageDescription</key>") {
			t.Fatalf("%s lost NSCameraUsageDescription:\n%s", path, got)
		}
	}
}

func TestBuildPackageWithRenameRealBaseline(t *testing.T) {
	ipaPath := findBaselineIPAPath()
	if ipaPath == "" {
		t.Skip("baseline IPA not present")
	}
	source, err := os.ReadFile(ipaPath)
	if err != nil {
		t.Fatal(err)
	}
	dylib := syntheticGuestAuthDylib(RequiredDylibID, allRequiredExports(0x200), 5)
	endpoint := []byte(`{"v":1,"host":"cherry.example.org"}`)
	res, err := BuildPackageWithOptions(source, dylib, endpoint, nil, IdentityOptions{Rename: "Cherry PLAY"})
	if err != nil {
		t.Fatalf("BuildPackageWithOptions rename: %v", err)
	}
	if res.Report.PackageSHA != res.Report.RepeatSHA {
		t.Fatal("renamed IPA build is not deterministic")
	}
	if res.Report.RetainedRaw != 3142 {
		t.Fatalf("RetainedRaw = %d, want 3142 (3148 minus 6 InfoPlist.strings)", res.Report.RetainedRaw)
	}
	zr, err := zip.NewReader(bytes.NewReader(res.Package), int64(len(res.Package)))
	if err != nil {
		t.Fatal(err)
	}
	infoMember, err := findUniqueMember(zr, infoPlistZipPath)
	if err != nil {
		t.Fatal(err)
	}
	infoBody, err := readZipMember(infoMember, maxInfoPlistBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(infoBody), "<key>CFBundleDisplayName</key>\n\t<string>Cherry PLAY</string>\n") {
		t.Fatal("packaged Info.plist missing renamed CFBundleDisplayName")
	}
	for _, p := range infoPlistStringsPaths {
		m, err := findUniqueMember(zr, p)
		if err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
		body, err := readZipMember(m, maxInfoPlistBytes)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if !strings.Contains(string(body), "<key>CFBundleDisplayName</key>\n\t<string>Cherry PLAY</string>\n") {
			t.Fatalf("packaged %s missing renamed CFBundleDisplayName", p)
		}
	}
}

func TestValidateBundleID(t *testing.T) {
	for _, ok := range []string{"", "org.example.beta", "a-b.c-d.e1", "A.B"} {
		if err := ValidateBundleID(ok); err != nil {
			t.Fatalf("ValidateBundleID(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"single", "a..b", ".a.b", "a.b.", "a_b.c", "a.b c", "é.b", "a.b\n", "jp.naver.lineplay", "JP.NAVER.LINEPLAY", "a." + strings.Repeat("b", 126)} {
		if err := ValidateBundleID(bad); err == nil || !strings.Contains(err.Error(), "--bundle-id") {
			t.Fatalf("ValidateBundleID(%q) = %v", bad, err)
		}
	}
}

func TestPatchInfoPlistBundleID(t *testing.T) {
	in := []byte("<?xml version=\"1.0\"?>\n<plist>\n<dict>\n" +
		"\t<key>CFBundleIdentifier</key>\n\t<string>jp.naver.lineplay</string>\n" +
		"\t<key>UISupportedDevices</key>\n\t<array>\n" +
		"\t\t<string>iPhone16,2</string>\n" +
		"\t</array>\n" +
		"</dict>\n</plist>\n")
	out, err := patchInfoPlist(in, IdentityOptions{BundleID: "org.example.beta"})
	if err != nil {
		t.Fatalf("patchInfoPlist: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "\t<key>CFBundleIdentifier</key>\n\t<string>org.example.beta</string>\n") || strings.Contains(s, "jp.naver.lineplay") {
		t.Fatalf("CFBundleIdentifier not replaced:\n%s", s)
	}
	if _, err := patchInfoPlist(in, IdentityOptions{BundleID: "bad"}); err == nil {
		t.Fatal("invalid bundle ID accepted")
	}
}

func TestBuildPackageWithBundleIDRealBaseline(t *testing.T) {
	ipaPath := findBaselineIPAPath()
	if ipaPath == "" {
		t.Skip("baseline IPA not present")
	}
	source, err := os.ReadFile(ipaPath)
	if err != nil {
		t.Fatal(err)
	}
	dylib := syntheticGuestAuthDylib(RequiredDylibID, allRequiredExports(0x200), 5)
	endpoint := []byte(`{"v":1,"host":"cherry.example.org"}`)
	res, err := BuildPackageWithOptions(source, dylib, endpoint, nil, IdentityOptions{BundleID: "org.example.beta"})
	if err != nil {
		t.Fatalf("BuildPackageWithOptions bundle ID: %v", err)
	}
	if res.Report.PackageSHA != res.Report.RepeatSHA {
		t.Fatal("bundle ID IPA build is not deterministic")
	}
	zr, err := zip.NewReader(bytes.NewReader(res.Package), int64(len(res.Package)))
	if err != nil {
		t.Fatal(err)
	}
	infoMember, err := findUniqueMember(zr, infoPlistZipPath)
	if err != nil {
		t.Fatal(err)
	}
	infoBody, err := readZipMember(infoMember, maxInfoPlistBytes)
	if err != nil {
		t.Fatal(err)
	}
	// URL-scheme entries may still name jp.naver.lineplay; only the identifier changes.
	if !strings.Contains(string(infoBody), "\t<key>CFBundleIdentifier</key>\n\t<string>org.example.beta</string>\n") ||
		strings.Contains(string(infoBody), "\t<key>CFBundleIdentifier</key>\n\t<string>jp.naver.lineplay</string>\n") {
		t.Fatal("packaged Info.plist does not carry the new bundle ID")
	}
}
