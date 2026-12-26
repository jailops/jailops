package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionAndCheckConfig(t *testing.T) {
	for _, a := range []string{"version", "--version", "-version"} {
		if run([]string{a}) != 0 {
			t.Fatal(a)
		}
	}
	if run([]string{"-check-config", "-config", "../../packaging/jailopsd.yaml"}) != 0 {
		t.Fatal("the sample configuration does not pass")
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("pool: tank\nnope: 1\n"), 0o600)
	if run([]string{"-check-config", "-config", bad}) == 0 {
		t.Fatal("a bad configuration passed")
	}
	if run([]string{"extra-arg"}) != 2 {
		t.Fatal("unexpected arguments")
	}
}

func TestRestoreStateArguments(t *testing.T) {
	var out, errb strings.Builder
	for _, args := range [][]string{{}, {"a", "b"}, {"-from-node", "a", "b"}, {"-nope", "dir"}} {
		out.Reset()
		errb.Reset()
		if code := restoreState(args, &out, &errb); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
	if code := restoreState([]string{"-h"}, &out, &errb); code != 0 || !strings.Contains(errb.String(), "jailopsd is stopped") {
		t.Errorf("help: %d %s", code, errb.String())
	}
	// flags after the directory are read too
	cfg := filepath.Join(t.TempDir(), "jailopsd.yaml")
	_ = os.WriteFile(cfg, []byte("pool: tank\ndata_dir: "+filepath.Join(t.TempDir(), "none")+"\n"), 0o600)
	errb.Reset()
	if code := restoreState([]string{"/nonexistent/bundle", "-config", cfg, "-replace"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "data_dir") {
		t.Errorf("exit %d: %s", code, errb.String())
	}
}
