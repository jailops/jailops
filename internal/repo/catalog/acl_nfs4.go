package catalog

import (
	"encoding/binary"
	"errors"
)

// The NFSv4 ACL of a FreeBSD file as the catalog stores it ("freebsd:acl:nfs4"): the header of the kernel's struct acl
// (acl_maxcnt, acl_cnt, acl_spare[4]) followed by the acl_cnt entries in use, each 16 bytes (ae_tag, ae_id, ae_perm as
// uint32, ae_entry_type, ae_flags as uint16), in the byte order of the machine, which is little-endian on every
// platform JailOps runs on. Only an ACL that says more than the file's mode is stored: every file on ZFS has an ACL, and
// one that the mode alone produces would cost every catalog entry a blob for nothing. The code here is portable so that
// it is tested everywhere; attrs_freebsd.go makes the system calls.

const (
	aclMaxEntries = 254 // ACL_MAX_ENTRIES
	aclHeaderSize = 4 + 4 + 16
	aclEntrySize  = 16
	// aclStructSize is sizeof(struct acl), what the kernel reads and writes.
	aclStructSize = aclHeaderSize + aclMaxEntries*aclEntrySize

	aclTagUserObj  = 0x01 // ACL_USER_OBJ (owner@)
	aclTagGroupObj = 0x04 // ACL_GROUP_OBJ (group@)
	aclTagEveryone = 0x40 // ACL_EVERYONE (everyone@)

	aclTypeAllow = 0x0100 // ACL_ENTRY_TYPE_ALLOW
	aclTypeDeny  = 0x0200 // ACL_ENTRY_TYPE_DENY

	aclExecute          = 0x0001
	aclReadData         = 0x0008
	aclWriteData        = 0x0010
	aclAppendData       = 0x0020
	aclReadNamedAttrs   = 0x0040
	aclWriteNamedAttrs  = 0x0080
	aclReadAttributes   = 0x0200
	aclWriteAttributes  = 0x0400
	aclReadACL          = 0x1000
	aclWriteACL         = 0x2000
	aclWriteOwner       = 0x4000
	aclSynchronize      = 0x8000
	aclEntryNoFlags     = 0
	aclUndefinedIDValue = 0xffffffff
)

type nfs4Entry struct {
	tag, id, perm uint32
	typ, flags    uint16
}

// nfs4Compact turns the kernel's struct acl into what the catalog stores: the header and the entries in use.
func nfs4Compact(raw []byte) ([]byte, error) {
	if len(raw) < aclHeaderSize {
		return nil, errors.New("NFSv4 ACL: short buffer")
	}
	n := binary.LittleEndian.Uint32(raw[4:8])
	if n > aclMaxEntries || aclHeaderSize+int(n)*aclEntrySize > len(raw) {
		return nil, errors.New("NFSv4 ACL: bad entry count")
	}
	return append([]byte(nil), raw[:aclHeaderSize+int(n)*aclEntrySize]...), nil
}

// nfs4Expand turns a stored ACL back into a struct acl for the kernel, with acl_maxcnt set as the kernel demands.
func nfs4Expand(stored []byte) ([]byte, error) {
	if len(stored) < aclHeaderSize || (len(stored)-aclHeaderSize)%aclEntrySize != 0 {
		return nil, errors.New("NFSv4 ACL blob has the wrong size")
	}
	n := binary.LittleEndian.Uint32(stored[4:8])
	if n == 0 || n > aclMaxEntries || int(n) != (len(stored)-aclHeaderSize)/aclEntrySize {
		return nil, errors.New("NFSv4 ACL blob has a wrong entry count")
	}
	buf := make([]byte, aclStructSize)
	copy(buf, stored)
	binary.LittleEndian.PutUint32(buf[0:4], aclMaxEntries)
	return buf, nil
}

func nfs4Entries(stored []byte) []nfs4Entry {
	n := int(binary.LittleEndian.Uint32(stored[4:8]))
	out := make([]nfs4Entry, 0, n)
	for i := 0; i < n; i++ {
		e := stored[aclHeaderSize+i*aclEntrySize:]
		out = append(out, nfs4Entry{tag: binary.LittleEndian.Uint32(e[0:4]), id: binary.LittleEndian.Uint32(e[4:8]),
			perm: binary.LittleEndian.Uint32(e[8:12]), typ: binary.LittleEndian.Uint16(e[12:14]), flags: binary.LittleEndian.Uint16(e[14:16])})
	}
	return out
}

// nfs4Trivial reports whether the ACL (in the stored form) is exactly the one the kernel derives from the mode
// (acl_nfs4_trivial_from_mode in sys/kern/subr_acl_nfs4.c, which libc's acl_is_trivial_np and ls(1)'s "+" use too):
// such an ACL carries nothing a chmod on restore does not recreate.
func nfs4Trivial(stored []byte, mode uint32) bool {
	return nfs4Equal(nfs4Entries(stored), nfs4TrivialFromMode(mode))
}

func nfs4TrivialFromMode(mode uint32) []nfs4Entry {
	base := uint32(aclReadACL | aclReadAttributes | aclReadNamedAttrs | aclSynchronize)
	user := base | aclWriteACL | aclWriteOwner | aclWriteAttributes | aclWriteNamedAttrs
	group, everyone := base, base
	bits := func(r, w, x uint32) uint32 {
		var p uint32
		if mode&r != 0 {
			p |= aclReadData
		}
		if mode&w != 0 {
			p |= aclWriteData | aclAppendData
		}
		if mode&x != 0 {
			p |= aclExecute
		}
		return p
	}
	user |= bits(0o400, 0o200, 0o100)
	group |= bits(0o040, 0o020, 0o010)
	everyone |= bits(0o004, 0o002, 0o001)
	// permissions denied to the owner but granted to someone else, and to the group but granted to everyone
	userDeny := (group | everyone) &^ user
	groupDeny := everyone &^ group
	userAllowFirst := groupDeny &^ userDeny
	var out []nfs4Entry
	add := func(tag, perm uint32, typ uint16) {
		out = append(out, nfs4Entry{tag: tag, id: aclUndefinedIDValue, perm: perm, typ: typ, flags: aclEntryNoFlags})
	}
	if userAllowFirst != 0 {
		add(aclTagUserObj, userAllowFirst, aclTypeAllow)
	}
	if userDeny != 0 {
		add(aclTagUserObj, userDeny, aclTypeDeny)
	}
	if groupDeny != 0 {
		add(aclTagGroupObj, groupDeny, aclTypeDeny)
	}
	add(aclTagUserObj, user, aclTypeAllow)
	add(aclTagGroupObj, group, aclTypeAllow)
	add(aclTagEveryone, everyone, aclTypeAllow)
	return out
}

// nfs4Equal compares like libc's _acl_differs: tag, permissions, type and flags, and the id only of the entries that
// name a user or a group (owner@, group@ and everyone@ have none).
func nfs4Equal(a, b []nfs4Entry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.tag != y.tag || x.perm != y.perm || x.typ != y.typ || x.flags != y.flags {
			return false
		}
		if x.tag != aclTagUserObj && x.tag != aclTagGroupObj && x.tag != aclTagEveryone && x.id != y.id {
			return false
		}
	}
	return true
}
