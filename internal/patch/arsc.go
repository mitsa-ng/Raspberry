package patch

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// ErrArsc means resources.arsc is malformed or its package is not the expected
// one. Errors never include table bytes.
var ErrArsc = errors.New("patch: bad resources.arsc")

const (
	arscTypeTable   = 0x0002 // RES_TABLE_TYPE
	arscTypePackage = 0x0200 // RES_TABLE_PACKAGE_TYPE
	arscPkgNameOff  = 12     // char16 name[128] follows id
	arscPkgNameLen  = 128    // UTF-16 units, including the NUL terminator
)

// RenameResourcePackage replaces the package name in the single
// RES_TABLE_PACKAGE chunk of resources.arsc, which must be oldName. Android's
// Resources.getIdentifier(name, type, context.getPackageName()) matches this
// name, so it must follow the application ID. Every other byte is unchanged.
func RenameResourcePackage(arsc []byte, oldName, newName string) ([]byte, error) {
	if len(arsc) < 12 || binary.LittleEndian.Uint16(arsc) != arscTypeTable ||
		binary.LittleEndian.Uint16(arsc[2:]) != 12 || le32(arsc, 4) != uint32(len(arsc)) || le32(arsc, 8) != 1 {
		return nil, ErrArsc
	}
	pkgOff := -1
	for off := 12; off < len(arsc); {
		c, err := chunkAt(arsc, off)
		if err != nil {
			return nil, ErrArsc
		}
		if c.typ == arscTypePackage {
			if pkgOff >= 0 {
				return nil, ErrArsc
			}
			pkgOff = off
		}
		off += c.size
	}
	if pkgOff < 0 || binary.LittleEndian.Uint16(arsc[pkgOff+2:]) < arscPkgNameOff+2*arscPkgNameLen {
		return nil, ErrArsc
	}
	nameOff := pkgOff + arscPkgNameOff
	var units []uint16
	for i := 0; ; i++ {
		if i == arscPkgNameLen {
			return nil, ErrArsc // no terminator within the field
		}
		u := binary.LittleEndian.Uint16(arsc[nameOff+2*i:])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	if string(utf16.Decode(units)) != oldName {
		return nil, ErrArsc
	}
	newUnits := utf16.Encode([]rune(newName))
	if len(newUnits) == 0 || len(newUnits) >= arscPkgNameLen {
		return nil, ErrArsc
	}
	out := append([]byte(nil), arsc...)
	field := out[nameOff : nameOff+2*arscPkgNameLen]
	clear(field)
	for i, u := range newUnits {
		binary.LittleEndian.PutUint16(field[2*i:], u)
	}
	return out, nil
}
