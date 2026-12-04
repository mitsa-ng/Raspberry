package qol

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"all", Known},
		{"none", nil},
		{"", nil},
		{"shop-scrollbar", []string{"shop-scrollbar"}},
		{"profile-head-photo,shop-scrollbar", []string{"shop-scrollbar", "profile-head-photo"}},
		{" shop-scrollbar , shop-scrollbar ", []string{"shop-scrollbar"}},
	} {
		got, err := Parse(tc.in)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"bogus", "shop-scrollbar,", "ALL", "shop-scrollbar,nope"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestAsset(t *testing.T) {
	if Asset(nil) != nil {
		t.Fatal("empty selection must produce no resource")
	}
	if got := string(Asset([]string{"shop-scrollbar"})); got != "shop-scrollbar\n" {
		t.Fatalf("asset = %q", got)
	}
}
