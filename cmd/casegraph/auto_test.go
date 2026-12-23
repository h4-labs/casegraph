package main

import (
	"reflect"
	"testing"
)

func TestReorderAutoArgs(t *testing.T) {
	in := []string{"./target", "--out-dir", "out", "--playbook", "supply-chain-ci", "--fail-on-chain", "HIGH", "--run-tools=false"}
	got := reorderAutoArgs(in)
	want := []string{"--out-dir", "out", "--playbook", "supply-chain-ci", "--fail-on-chain", "HIGH", "--run-tools=false", "./target"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
