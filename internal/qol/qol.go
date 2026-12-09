// Package qol lists Raspberry's optional quality-of-life patches.
//
// Compatibility patches are always applied. QoL patches are selected with
// --qol and travel to the runtime as the raspberry/qol resource, one id per
// line; the runtime installs only listed ids and never fails startup over them.
package qol

import (
	"fmt"
	"strings"
)

// Known holds every QoL patch id, in resource order. See docs/qol.md.
var Known = []string{
	"shop-scrollbar",       // Closet page bar on the Interior, Fashion, Face, Minipet, Remodeling, Model House and Dye base-item shop grids, the Room Edit and Garden Edit lists, the avatar-creation picker and the Circle Skin Shop
	"item-download",        // Settings → Manage Storage: download all item resources from the server
	"animal-outfit-layers", // human clothes drawn over the animal body instead of under it
	"profile-head-photo",   // diary Edit Profile: tap the head to pick the profile picture from the album
}

// Default is the --qol value when the flag is not given.
const Default = "all"

// Parse turns a --qol value into ids in Known order: "all" selects every
// patch, "none" or "" selects none, otherwise a comma-separated list.
func Parse(s string) ([]string, error) {
	switch strings.TrimSpace(s) {
	case "all":
		return append([]string(nil), Known...), nil
	case "none", "":
		return nil, nil
	}
	want := map[string]bool{}
	for _, id := range strings.Split(s, ",") {
		id = strings.TrimSpace(id)
		if !isKnown(id) {
			return nil, fmt.Errorf("unknown --qol patch %q (known: %s, all, none)", id, strings.Join(Known, ", "))
		}
		want[id] = true
	}
	var ids []string
	for _, id := range Known {
		if want[id] {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// Asset returns the raspberry/qol resource bytes, or nil when ids is empty.
func Asset(ids []string) []byte {
	if len(ids) == 0 {
		return nil
	}
	return []byte(strings.Join(ids, "\n") + "\n")
}

func isKnown(id string) bool {
	for _, k := range Known {
		if id == k {
			return true
		}
	}
	return false
}
