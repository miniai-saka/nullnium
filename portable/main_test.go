package main

import (
	"path/filepath"
	"testing"
)

func TestRejectArchiveTraversal(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"../outside", "/outside", "a/../../outside", "C:\\outside", "a:stream", "a\x00b"} {
		if _, err := safePath(root, name); err == nil {
			t.Errorf("accepted unsafe path %q", name)
		}
	}
	if path, err := safePath(root, "locales/en-US.pak"); err != nil || path != filepath.Join(root, "locales", "en-US.pak") {
		t.Fatal("valid path rejected")
	}
}
