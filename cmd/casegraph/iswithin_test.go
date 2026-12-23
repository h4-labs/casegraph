package main

import (
	"path/filepath"
	"testing"
)

func TestIsWithinDir(t *testing.T) {
	base := t.TempDir()
	out := filepath.Join(base, "out")
	sibling := filepath.Join(base, "out2")
	child := filepath.Join(out, "sub", "summary.json")

	if !isWithinDir(out, out) {
		t.Fatal("expected dir to be within itself")
	}
	if !isWithinDir(child, out) {
		t.Fatal("expected child to be within out")
	}
	if isWithinDir(sibling, out) {
		t.Fatal("sibling prefix out2 must NOT match out")
	}
	if isWithinDir(filepath.Join(sibling, "a.json"), out) {
		t.Fatal("file inside sibling out2 must NOT match out")
	}
	if isWithinDir(base, out) {
		t.Fatal("parent must NOT match child")
	}
	if isWithinDir("", out) || isWithinDir(child, "") {
		t.Fatal("empty paths must return false")
	}
	// Relative child/parent paths resolve cleanly.
	if !isWithinDir(filepath.Join(".", "casegraph-out", "a.json"), "casegraph-out") {
		t.Fatal("expected relative child inside relative out-dir to match")
	}
	if isWithinDir(filepath.Join(".", "casegraph-out-bak", "a.json"), "casegraph-out") {
		t.Fatal("expected relative sibling not to match")
	}
}
