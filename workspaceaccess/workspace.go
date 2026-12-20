// Package workspaceaccess grants the fixed command UID access to the
// SSH account's externally supplied workspace without changing ownership.
package workspaceaccess

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const SandboxUID uint32 = 65532

type aclEntry struct {
	defaultScope bool
	tag          string
	qualifier    string
	perms        uint8
}

// Prepare grants the fixed sandbox UID access to home when it is a
// caller-owned workspace distinct from the account passwd home. The database
// path is resolved relative to the current directory, as SQLite does.
func Prepare(home, databasePath string, targetUID uint32) error {
	if targetUID != SandboxUID {
		return nil
	}
	if home == "" {
		return nil
	}
	ownerUID := uint32(os.Getuid())
	current, err := user.LookupId(strconv.FormatUint(uint64(ownerUID), 10))
	if err != nil {
		return fmt.Errorf("look up SSH account home: %w", err)
	}
	passwdHome, err := filepath.Abs(current.HomeDir)
	if err != nil {
		return fmt.Errorf("resolve SSH account home: %w", err)
	}
	workspace, err := filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("resolve workspace HOME: %w", err)
	}
	workspace = filepath.Clean(workspace)
	if workspace == filepath.Clean(passwdHome) {
		// Never ACL the SSH account's ordinary home; it contains the default
		// database and private SSH material.
		return nil
	}
	resolvedWorkspace, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return fmt.Errorf("resolve workspace HOME symlinks: %w", err)
	}
	if filepath.Clean(resolvedWorkspace) != workspace {
		return errors.New("workspace HOME must not contain symlink components")
	}
	info, err := os.Stat(workspace)
	if err != nil {
		return fmt.Errorf("stat workspace HOME: %w", err)
	}
	if !info.IsDir() {
		return errors.New("workspace HOME is not a directory")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != ownerUID {
		return errors.New("workspace HOME must be owned by the current SSH account")
	}
	return Grant(workspace, ownerUID, targetUID, databasePath)
}

// Grant applies access and default ACLs within root, and execute-only ACLs on
// caller-owned ancestors when needed for traversal. The database and any hard
// links to it (including SQLite sidecars) are excluded.
func Grant(root string, ownerUID, targetUID uint32, databasePath string) error {
	if targetUID != SandboxUID {
		return fmt.Errorf("workspace ACLs are limited to UID %d", SandboxUID)
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve workspace root: %w", err)
	}
	root = filepath.Clean(root)
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve workspace root symlinks: %w", err)
	}
	if filepath.Clean(resolved) != root {
		return errors.New("workspace root must not contain symlink components")
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stat workspace root: %w", err)
	}
	if !rootInfo.IsDir() {
		return errors.New("workspace root is not a directory")
	}
	if stat, ok := rootInfo.Sys().(*syscall.Stat_t); !ok || stat.Uid != ownerUID {
		return errors.New("workspace root is not owned by the SSH account")
	}
	if err := ensureDatabaseOutsideWorkspace(databasePath, root); err != nil {
		return err
	}
	protected, err := databaseInodes(databasePath)
	if err != nil {
		return err
	}
	if err := ensureAncestorTraversal(root, ownerUID, targetUID); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk workspace %q: %w", path, walkErr)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil // Never follow workspace symlinks.
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect workspace path %q: %w", path, err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("cannot inspect ownership of workspace path %q", path)
		}
		if stat.Uid != ownerUID {
			return nil // Only change ACLs on SSH_USER-owned entries.
		}
		for _, protectedInfo := range protected {
			if os.SameFile(info, protectedInfo) {
				return nil
			}
		}
		isDir := info.IsDir()
		mode := uint8(6)
		if isDir || (info.Mode().Perm()&0111 != 0 && path != filepath.Join(root, ".bashrc")) {
			mode |= 1
		}
		return grantACL(path, targetUID, mode, isDir)
	})
}

func ensureDatabaseOutsideWorkspace(databasePath, workspace string) error {
	if databasePath == "" {
		return errors.New("SQLite database path is empty")
	}
	absolute, err := filepath.Abs(databasePath)
	if err != nil {
		return fmt.Errorf("resolve SQLite database path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return fmt.Errorf("resolve SQLite database path symlinks: %w", err)
	}
	inside, err := pathWithin(workspace, resolved)
	if err != nil {
		return fmt.Errorf("compare workspace and database paths: %w", err)
	}
	if inside {
		return errors.New("SQLite database is inside the workspace; refusing to grant sandbox access")
	}
	return nil
}

func databaseInodes(databasePath string) ([]os.FileInfo, error) {
	paths := []string{databasePath, databasePath + "-wal", databasePath + "-shm", databasePath + "-journal"}
	var result []os.FileInfo
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect SQLite database path %q: %w", path, err)
		}
		result = append(result, info)
	}
	return result, nil
}

func pathWithin(parent, child string) (bool, error) {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false, err
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))), nil
}

func ensureAncestorTraversal(root string, ownerUID, targetUID uint32) error {
	for path := filepath.Dir(root); ; path = filepath.Dir(path) {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect workspace ancestor %q: %w", path, err)
		}
		entries, err := readACL(path)
		if err != nil {
			return fmt.Errorf("read ACL for workspace ancestor %q: %w", path, err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("cannot inspect workspace ancestor %q ownership", path)
		}
		if effectivePermissions(entries, stat, targetUID)&1 == 0 {
			if stat.Uid != ownerUID {
				return fmt.Errorf("sandbox UID %d cannot traverse workspace ancestor %q and it is not owned by SSH_USER", targetUID, path)
			}
			updated := updateScope(entries, false, targetUID, 1)
			if err := writeACL(path, updated); err != nil {
				return fmt.Errorf("grant execute-only traversal on workspace ancestor %q: %w", path, err)
			}
		}
		if path == string(filepath.Separator) {
			break
		}
	}
	return nil
}

func grantACL(path string, targetUID uint32, access uint8, isDir bool) error {
	entries, err := readACL(path)
	if err != nil {
		return err
	}
	updated := updateScope(entries, false, targetUID, access)
	if isDir {
		if hasDefaultScope(entries) {
			updated = updateScope(updated, true, targetUID, 7)
		} else {
			group := entryPerm(entries, false, "group", "")
			mask, hasMask := entryPermOK(entries, false, "mask", "")
			if hasMask {
				group &= mask
			}
			def := []aclEntry{
				{defaultScope: true, tag: "user", perms: entryPerm(entries, false, "user", "")},
				{defaultScope: true, tag: "group", perms: group},
				{defaultScope: true, tag: "other", perms: entryPerm(entries, false, "other", "")},
			}
			updated = append(updated, updateScope(def, true, targetUID, 7)...)
		}
	}
	return writeACL(path, updated)
}

func readACL(path string) ([]aclEntry, error) {
	cmd := exec.Command("getfacl", "-cpnE", "--", path)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("getfacl %q: %w", path, err)
	}
	entries, err := parseACL(string(output))
	if err != nil {
		return nil, fmt.Errorf("parse ACL for %q: %w", path, err)
	}
	return entries, nil
}

func writeACL(path string, entries []aclEntry) error {
	lines := make([]string, 0, len(entries))
	for _, entry := range sortACL(entries) {
		prefix := ""
		if entry.defaultScope {
			prefix = "default:"
		}
		lines = append(lines, prefix+entry.tag+":"+entry.qualifier+":"+formatPerms(entry.perms))
	}
	cmd := exec.Command("setfacl", "--set-file=-", "--", path)
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("setfacl %q: %w: %s", path, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func parseACL(text string) ([]aclEntry, error) {
	var entries []aclEntry
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		isDefault := false
		if parts[0] == "default" {
			isDefault = true
			parts = parts[1:]
		}
		if len(parts) != 3 {
			return nil, fmt.Errorf("invalid ACL entry %q", line)
		}
		perms, err := parsePerms(parts[2])
		if err != nil {
			return nil, err
		}
		entries = append(entries, aclEntry{defaultScope: isDefault, tag: parts[0], qualifier: parts[1], perms: perms})
	}
	if _, ok := entryPermOK(entries, false, "user", ""); !ok {
		return nil, errors.New("ACL is missing user:: entry")
	}
	if _, ok := entryPermOK(entries, false, "group", ""); !ok {
		return nil, errors.New("ACL is missing group:: entry")
	}
	if _, ok := entryPermOK(entries, false, "other", ""); !ok {
		return nil, errors.New("ACL is missing other:: entry")
	}
	return entries, nil
}

func updateScope(entries []aclEntry, defaultScope bool, targetUID uint32, desired uint8) []aclEntry {
	oldMask, hasMask := entryPermOK(entries, defaultScope, "mask", "")
	group, _ := entryPermOK(entries, defaultScope, "group", "")
	if !hasMask {
		oldMask = group
	}
	updated := make([]aclEntry, 0, len(entries)+2)
	targetName := strconv.FormatUint(uint64(targetUID), 10)
	foundTarget := false
	for _, entry := range entries {
		if entry.defaultScope != defaultScope {
			updated = append(updated, entry)
			continue
		}
		if entry.tag == "mask" && entry.qualifier == "" {
			continue
		}
		if entry.tag == "user" && entry.qualifier == targetName {
			entry.perms = desired
			foundTarget = true
		} else if entry.tag == "group" || (entry.tag == "user" && entry.qualifier != "") {
			// Preserve the effective rights of all existing group-class entries
			// while expanding the mask to include the sandbox UID's permissions.
			entry.perms &= oldMask
		}
		updated = append(updated, entry)
	}
	if !foundTarget {
		updated = append(updated, aclEntry{defaultScope: defaultScope, tag: "user", qualifier: targetName, perms: desired})
	}
	newMask := uint8(0)
	for _, entry := range updated {
		if entry.defaultScope == defaultScope && (entry.tag == "group" || (entry.tag == "user" && entry.qualifier != "")) {
			newMask |= entry.perms
		}
	}
	updated = append(updated, aclEntry{defaultScope: defaultScope, tag: "mask", perms: newMask})
	return sortACL(updated)
}

func effectivePermissions(entries []aclEntry, stat *syscall.Stat_t, targetUID uint32) uint8 {
	mask, hasMask := entryPermOK(entries, false, "mask", "")
	if !hasMask {
		mask = entryPerm(entries, false, "group", "")
	}
	if perms, ok := entryPermOK(entries, false, "user", strconv.FormatUint(uint64(targetUID), 10)); ok {
		return perms & mask
	}
	if stat.Uid == targetUID {
		return entryPerm(entries, false, "user", "")
	}
	groupMatch := uint32(stat.Gid) == targetUID
	var groupPerms uint8
	if groupMatch {
		groupPerms = entryPerm(entries, false, "group", "")
	}
	if perms, ok := entryPermOK(entries, false, "group", strconv.FormatUint(uint64(targetUID), 10)); ok {
		groupMatch = true
		groupPerms |= perms
	}
	if groupMatch {
		return groupPerms & mask
	}
	return entryPerm(entries, false, "other", "")
}

func hasDefaultScope(entries []aclEntry) bool {
	for _, entry := range entries {
		if entry.defaultScope {
			return true
		}
	}
	return false
}

func entryPerm(entries []aclEntry, defaultScope bool, tag, qualifier string) uint8 {
	perms, ok := entryPermOK(entries, defaultScope, tag, qualifier)
	if !ok {
		return 255
	}
	return perms
}

func entryPermOK(entries []aclEntry, defaultScope bool, tag, qualifier string) (uint8, bool) {
	for _, entry := range entries {
		if entry.defaultScope == defaultScope && entry.tag == tag && entry.qualifier == qualifier {
			return entry.perms, true
		}
	}
	return 0, false
}

func parsePerms(value string) (uint8, error) {
	if len(value) != 3 {
		return 0, fmt.Errorf("invalid ACL permissions %q", value)
	}
	var perms uint8
	for i, bit := range []uint8{4, 2, 1} {
		if value[i] == "rwx"[i] {
			perms |= bit
		} else if value[i] != '-' {
			return 0, fmt.Errorf("invalid ACL permissions %q", value)
		}
	}
	return perms, nil
}

func formatPerms(perms uint8) string {
	value := []byte("---")
	for i, bit := range []uint8{4, 2, 1} {
		if perms&bit != 0 {
			value[i] = "rwx"[i]
		}
	}
	return string(value)
}

func sortACL(entries []aclEntry) []aclEntry {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.defaultScope != b.defaultScope {
			return !a.defaultScope
		}
		rank := func(entry aclEntry) int {
			switch entry.tag {
			case "user":
				if entry.qualifier == "" {
					return 0
				}
				return 1
			case "group":
				if entry.qualifier == "" {
					return 2
				}
				return 3
			case "mask":
				return 4
			default:
				return 5
			}
		}
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		return a.qualifier < b.qualifier
	})
	return entries
}
