// Tests for LineWriter and LooseParent.

package dr

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Written in pieces of every size, a line always comes out whole, so a secret across a boundary is still found.
func TestLineWriterNeverCutsALine(t *testing.T) {
	text := "first\r\n" + strings.Repeat("x", 65530) + canary + strings.Repeat("y", 100) + "\n\nlast without end"
	for _, size := range []int{1, 7, 4096, 65536, len(text)} {
		var got []string
		w := &LineWriter{Emit: func(l string) { got = append(got, l) }}
		for p := []byte(text); len(p) > 0; {
			n := min(size, len(p))
			w.Write(p[:n])
			p = p[n:]
		}
		w.Flush()
		if len(got) != 4 || got[0] != "first" || !strings.Contains(got[1], canary) || got[2] != "" || got[3] != "last without end" {
			t.Fatalf("pieces of %d: %d lines", size, len(got))
		}
	}
}

// A line that never ends is not kept in memory and not shown in part; the next line is normal again.
func TestLineWriterLeavesOutEndlessLines(t *testing.T) {
	var got []string
	w := &LineWriter{Emit: func(l string) { got = append(got, l) }}
	for i := 0; i < 40; i++ {
		w.Write([]byte(strings.Repeat("z", 64<<10)))
		if len(w.buf) > MaxLine {
			t.Fatal("keeps more than MaxLine")
		}
	}
	w.Write([]byte(canary + "\nnext\n"))
	w.Flush()
	if len(got) != 2 || strings.Contains(got[0], "z") || strings.Contains(got[0], canary) || got[1] != "next" {
		t.Fatalf("%d lines", len(got))
	}
}

// Who could swap the scripts folder? Needs root to make folders of other users.
func TestLooseParent(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	base, err := os.MkdirTemp("/var", "loose") // not under /tmp, so every folder above is root's
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0o755)
	pool := filepath.Join(base, "pool")
	dir := filepath.Join(pool, "dr")
	os.MkdirAll(dir, 0o755)
	if up := LooseParent(dir); up != "" {
		t.Errorf("only root can write anywhere, got %q", up)
	}
	os.Chmod(pool, 0o777)
	if up := LooseParent(dir); up != pool {
		t.Errorf("a pool everyone can write: got %q", up)
	}
	os.Chmod(pool, 0o777|os.ModeSticky)
	if up := LooseParent(dir); up != "" {
		t.Errorf("sticky, and the scripts folder is root's: got %q", up)
	}
	os.Chmod(pool, 0o755)
	os.Chown(pool, 99, 100)
	if up := LooseParent(dir); up != pool {
		t.Errorf("a pool that belongs to another user: got %q", up)
	}
	if err := syscall.Mount("t", dir, "tmpfs", 0, ""); err != nil {
		t.Skip("no right to mount here, own dataset not tested")
	}
	defer syscall.Unmount(dir, 0)
	if up := LooseParent(dir); up != "" {
		t.Errorf("own dataset: got %q", up)
	}
	// the reason why that is safe
	if err := os.Rename(dir, dir+"-away"); err == nil {
		t.Error("a mounted folder could be renamed")
	}
}

func TestLineWriterFollowsProgress(t *testing.T) {
	for _, size := range []int{1, 3, 100} {
		var got []string
		w := &LineWriter{Emit: func(l string) { got = append(got, l) }}
		for p := []byte("10%\r20%\rdone\r\nnext\n"); len(p) > 0; {
			n := min(size, len(p))
			w.Write(p[:n])
			p = p[n:]
		}
		w.Flush()
		if strings.Join(got, "|") != "10%|20%|done|next" {
			t.Fatalf("pieces of %d: %q", size, got)
		}
	}
}

// Only a real mount counts: a btrfs subvolume has a device number of its own too, but can be renamed like any folder.
func TestIsMounted(t *testing.T) {
	info := "36 35 98:0 / / rw - ext4 /dev/a rw\n40 36 0:50 / /mnt/my\\040pool/dr rw,noatime shared:1 - zfs tank/dr rw\n"
	for p, want := range map[string]bool{"/mnt/my pool/dr": true, "/mnt/my pool": false, "/mnt/my pool/dr/x": false} {
		if got := isMounted(info, p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}
