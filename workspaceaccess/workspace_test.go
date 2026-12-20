package workspaceaccess

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func requireACLTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"getfacl", "setfacl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is unavailable", tool)
		}
	}
}

func writeTestFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("workspace test\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func getACL(t *testing.T, path string) string {
	t.Helper()
	output, err := exec.Command("getfacl", "-cpnE", "--", path).CombinedOutput()
	if err != nil {
		t.Fatalf("getfacl %s: %v: %s", path, err, output)
	}
	return string(output)
}

func TestGrantWorkspaceACLsAndPreserveExistingGroupRights(t *testing.T) {
	requireACLTools(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	bashrc := filepath.Join(root, ".bashrc")
	writeTestFile(t, bashrc, 0700)
	database := filepath.Join(base, "hippopotamus.db")
	writeTestFile(t, database, 0600)

	// The mask hides group write before the change. Adding the named sandbox
	// user must not make that write effective for the pre-existing group entry.
	if output, err := exec.Command("setfacl", "-m", "g:4242:rw-", "-m", "m::r--", "--", bashrc).CombinedOutput(); err != nil {
		t.Fatalf("seed file ACL: %v: %s", err, output)
	}
	if output, err := exec.Command("setfacl", "-m", "d:g:4242:rw-", "-m", "d:m::r--", "--", root).CombinedOutput(); err != nil {
		t.Fatalf("seed default ACL: %v: %s", err, output)
	}
	if err := Grant(root, uint32(os.Getuid()), SandboxUID, database); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	fileACL := getACL(t, bashrc)
	if !strings.Contains(fileACL, "user:"+strconv.Itoa(int(SandboxUID))+":rw-\n") {
		t.Fatalf("regular .bashrc ACL should grant read/write but not execute:\n%s", fileACL)
	}
	if !strings.Contains(fileACL, "group:4242:r--\n") {
		t.Fatalf("existing named-group effective permissions were not preserved:\n%s", fileACL)
	}
	if !strings.Contains(fileACL, "mask::rw-\n") {
		t.Fatalf("sandbox ACL mask missing required read/write:\n%s", fileACL)
	}
	rootACL := getACL(t, root)
	if !strings.Contains(rootACL, "user:"+strconv.Itoa(int(SandboxUID))+":rwx\n") ||
		!strings.Contains(rootACL, "default:user:"+strconv.Itoa(int(SandboxUID))+":rwx\n") {
		t.Fatalf("workspace directory access/default ACL missing:\n%s", rootACL)
	}
	if !strings.Contains(rootACL, "default:group:4242:r--\n") {
		t.Fatalf("pre-existing default group rights were not preserved:\n%s", rootACL)
	}
	parentACL := getACL(t, base)
	if !strings.Contains(parentACL, "user:"+strconv.Itoa(int(SandboxUID))+":--x\n") {
		t.Fatalf("workspace ancestor should grant execute-only traversal:\n%s", parentACL)
	}
	if strings.Contains(getACL(t, database), "user:"+strconv.Itoa(int(SandboxUID))+":") {
		t.Fatal("database ACL was modified")
	}
	futureFile := filepath.Join(root, "future.txt")
	file, err := os.OpenFile(futureFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0666)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	futureInfo, err := os.Stat(futureFile)
	if err != nil {
		t.Fatal(err)
	}
	futureStat, ok := futureInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("cannot inspect new file ownership")
	}
	futureACL, err := readACL(futureFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := effectivePermissions(futureACL, futureStat, SandboxUID); got != 6 {
		t.Fatalf("new workspace file effective permissions = %03b, want read/write without execute", got)
	}
	futureDir := filepath.Join(root, "future-dir")
	if err := os.Mkdir(futureDir, 0777); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(getACL(t, futureDir), "default:user:"+strconv.Itoa(int(SandboxUID))+":rwx") {
		t.Fatal("new workspace directory did not inherit sandbox default ACL")
	}

	// A restrictive create mode can mask a default ACL. The next shell
	// invocation refreshes the existing entry before exec.
	privateFile := filepath.Join(root, "private.txt")
	file, err = os.OpenFile(privateFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(root, "private-dir")
	if err := os.Mkdir(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	assertEffective := func(path string, want uint8) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("cannot inspect workspace entry ownership")
		}
		entries, err := readACL(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := effectivePermissions(entries, stat, SandboxUID); got != want {
			t.Fatalf("%s: effective permissions = %03b, want %03b", path, got, want)
		}
	}
	assertEffective(privateFile, 0)
	assertEffective(privateDir, 0)
	if err := Grant(root, uint32(os.Getuid()), SandboxUID, database); err != nil {
		t.Fatalf("refresh ACLs after restrictive creation modes: %v", err)
	}
	assertEffective(privateFile, 6)
	assertEffective(privateDir, 7)
}

func TestGrantRefusesDatabaseInsideWorkspace(t *testing.T) {
	requireACLTools(t)
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(root, "hippopotamus.db")
	writeTestFile(t, database, 0600)
	if err := Grant(root, uint32(os.Getuid()), SandboxUID, database); err == nil {
		t.Fatal("Grant accepted a database inside the workspace")
	}
	if strings.Contains(getACL(t, root), "user:"+strconv.Itoa(int(SandboxUID))+":") {
		t.Fatal("workspace ACL was applied despite the database conflict")
	}
}

func TestGrantDoesNotFollowWorkspaceSymlinks(t *testing.T) {
	requireACLTools(t)
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(base, "hippopotamus.db")
	writeTestFile(t, database, 0600)
	outside := filepath.Join(base, "outside.txt")
	writeTestFile(t, outside, 0600)
	if err := os.Symlink(outside, filepath.Join(root, "outside-link")); err != nil {
		t.Fatal(err)
	}
	if err := Grant(root, uint32(os.Getuid()), SandboxUID, database); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if strings.Contains(getACL(t, outside), "user:"+strconv.Itoa(int(SandboxUID))+":") {
		t.Fatal("workspace symlink target received a sandbox ACL")
	}
}

func TestGrantRejectsDatabaseSymlinkInsideWorkspace(t *testing.T) {
	requireACLTools(t)
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(base, "hippopotamus.db")
	writeTestFile(t, database, 0600)
	databaseLink := filepath.Join(root, "database-link")
	if err := os.Symlink(database, databaseLink); err != nil {
		t.Fatal(err)
	}
	if err := Grant(root, uint32(os.Getuid()), SandboxUID, databaseLink); err == nil {
		t.Fatal("Grant accepted a database path located inside the workspace")
	}
	if strings.Contains(getACL(t, root), "user:"+strconv.Itoa(int(SandboxUID))+":") {
		t.Fatal("workspace ACL was applied despite the database symlink conflict")
	}
}

func TestGrantSkipsDatabaseHardLinks(t *testing.T) {
	requireACLTools(t)
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(base, "hippopotamus.db")
	writeTestFile(t, database, 0600)
	link := filepath.Join(root, "database-link")
	if err := os.Link(database, link); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	wal := database + "-wal"
	writeTestFile(t, wal, 0600)
	walLink := filepath.Join(root, "database-wal-link")
	if err := os.Link(wal, walLink); err != nil {
		t.Skipf("sidecar hard links unavailable: %v", err)
	}
	regular := filepath.Join(root, "notes.txt")
	writeTestFile(t, regular, 0600)

	if err := Grant(root, uint32(os.Getuid()), SandboxUID, database); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	for _, protectedLink := range []string{link, walLink} {
		if strings.Contains(getACL(t, protectedLink), "user:"+strconv.Itoa(int(SandboxUID))+":") {
			t.Fatalf("database or sidecar hard link %s received a sandbox ACL", protectedLink)
		}
	}
	if !strings.Contains(getACL(t, regular), "user:"+strconv.Itoa(int(SandboxUID))+":rw-\n") {
		t.Fatal("ordinary workspace file did not receive the sandbox ACL")
	}
}

func TestEffectivePermissionsUsesNamedUserAndPrimaryGroup(t *testing.T) {
	entries, err := parseACL("user::rwx\ngroup::---\ngroup:65532:r-x\nmask::r-x\nother::---\n")
	if err != nil {
		t.Fatal(err)
	}
	stat := &syscall.Stat_t{Uid: 1000, Gid: 65532}
	if got := effectivePermissions(entries, stat, SandboxUID); got != 5 {
		t.Fatalf("effective primary-group permissions = %03b, want 101", got)
	}
	entries = append(entries, aclEntry{tag: "user", qualifier: "65532", perms: 6})
	if got := effectivePermissions(entries, stat, SandboxUID); got != 4 {
		t.Fatalf("named-user permissions should take precedence and be masked: got %03b, want 100", got)
	}
}
