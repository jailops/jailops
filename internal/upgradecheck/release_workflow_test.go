package upgradecheck

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release publishes an SBOM of every archive and the build provenance of every asset (docs/ci-supply-chain.md). Only
// the job that publishes may write, mint an OIDC token and write attestations; it attests on a tag only (an attestation is
// public and permanent), every file GoReleaser checksummed and checksums.txt itself, and publishes the draft release after
// the attestations. Every action is pinned to a commit, and syft to a sha256.
func TestTheReleaseAttestsItsAssets(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	type step struct {
		Name string            `yaml:"name"`
		If   string            `yaml:"if"`
		Uses string            `yaml:"uses"`
		Run  string            `yaml:"run"`
		Env  map[string]string `yaml:"env"`
		With map[string]string `yaml:"with"`
	}
	var wf struct {
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Permissions map[string]string `yaml:"permissions"`
			Steps       []step            `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("workflow permissions %v, want contents: read only", wf.Permissions)
	}
	const onTag = "github.ref_type == 'tag'"
	pinned := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	sha256 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	var seenRelease bool
	for name, j := range wf.Jobs {
		release := name == "release"
		seenRelease = seenRelease || release
		for _, p := range []string{"contents", "id-token", "attestations"} {
			if got := j.Permissions[p] == "write"; got != release {
				t.Errorf("job %s: %s write is %v, want %v (the release job alone)", name, p, got, release)
			}
		}
		goreleaser, published := -1, -1
		var checksummed, checksums, syft bool
		for i, s := range j.Steps {
			if s.Uses != "" && !pinned.MatchString(s.Uses) {
				t.Errorf("%s is not pinned to a commit", s.Uses)
			}
			if s.Env["SYFT_VERSION"] != "" {
				syft = sha256.MatchString(s.Env["SYFT_SHA256"]) && strings.Contains(s.Run, `echo "$SYFT_SHA256 `) &&
					strings.Contains(s.Run, "| sha256sum -c -")
			}
			if strings.HasPrefix(s.Uses, "goreleaser/goreleaser-action@") {
				goreleaser = i
			}
			if strings.Contains(s.Run, "gh release edit") && strings.Contains(s.Run, "--draft=false") {
				published = i
				if s.If != onTag {
					t.Errorf("step %q publishes without the guard if: %s", s.Name, onTag)
				}
			}
			if strings.HasPrefix(s.Uses, "actions/attest@") {
				if s.If != onTag {
					t.Errorf("step %q attests without the guard if: %s", s.Name, onTag)
				}
				if goreleaser < 0 || published >= 0 {
					t.Errorf("step %q must run after GoReleaser and before the release is published", s.Name)
				}
				checksummed = checksummed || s.With["subject-checksums"] == "dist/checksums.txt"
				checksums = checksums || s.With["subject-path"] == "dist/checksums.txt"
			}
		}
		if release && !(checksummed && checksums && published >= 0 && syft) {
			t.Errorf("the release job: attests checksums.txt's files %v, checksums.txt %v, publishes the draft %v, syft pinned by sha256 %v",
				checksummed, checksums, published >= 0, syft)
		}
	}
	if !seenRelease {
		t.Error("release.yml has no job named release")
	}

	g, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		SBOMs []struct {
			Artifacts string   `yaml:"artifacts"`
			Documents []string `yaml:"documents"`
			Args      []string `yaml:"args"`
		} `yaml:"sboms"`
		Release struct {
			Draft                bool `yaml:"draft"`
			ReplaceExistingDraft bool `yaml:"replace_existing_draft"`
		} `yaml:"release"`
	}
	if err := yaml.Unmarshal(g, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.SBOMs) != 1 || cfg.SBOMs[0].Artifacts != "archive" || strings.Join(cfg.SBOMs[0].Documents, "") != "{{ .ArtifactName }}.cdx.json" ||
		!strings.Contains(strings.Join(cfg.SBOMs[0].Args, " "), "cyclonedx-json=$document") {
		t.Errorf("sboms %+v, want one CycloneDX ARCHIVE.cdx.json per archive", cfg.SBOMs)
	}
	if !cfg.Release.Draft || !cfg.Release.ReplaceExistingDraft {
		t.Errorf("release %+v: GoReleaser must leave a draft, and a re-run must replace it", cfg.Release)
	}
}
