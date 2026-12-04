package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanFailsBeforeCredentialReadWhenServerOwnedMixedLanesAreAbsent(t *testing.T) {
	arguments := []string{
		"--profile-file=../../tests/phase8-load-profiles.json", "--profile=plan",
		"--credential-file=/definitely/not/read", "--plan-authorization=I_AUTHORIZE_THE_FULL_PHASE8_PLAN_FOR_THIS_IMMUTABLE_RELEASE",
		"--source-revision=" + strings.Repeat("a", 40),
		"--migration-release-sha256=" + strings.Repeat("b", 64),
		"--image-set-sha256=" + strings.Repeat("c", 64),
		"--deployment-manifest-sha256=" + strings.Repeat("d", 64),
		"--environment-manifest-sha256=" + strings.Repeat("e", 64),
		"--driver-source-sha256=" + strings.Repeat("f", 64),
	}
	var stdout, stderr bytes.Buffer
	if code := run(arguments, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "required server-owned lane is unavailable") ||
		strings.Contains(stderr.String(), "credential") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestEvidenceWriterNeverOverwritesAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeEvidence(path, &bytes.Buffer{}, []byte(`{"new":true}`)); err == nil {
		t.Fatal("existing evidence was overwritten")
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "original" {
		t.Fatalf("existing evidence changed: %q err=%v", content, err)
	}
}
