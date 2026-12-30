package upgradecheck

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release publishes an SBOM of every archive and the build provenance of every asset (docs/ci-supply-chain.md). Only
// the job that publishes may mint an OIDC token and write attestations; every action is pinned to a commit.
func TestTheReleaseAttestsItsAssets(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Permissions map[string]string `yaml:"permissions"`
			Steps       []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("workflow permissions %v, want contents: read only", wf.Permissions)
	}
	pinned := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	for name, j := range wf.Jobs {
		release := name == "release"
		for _, p := range []string{"id-token", "attestations"} {
			if got := j.Permissions[p] == "write"; got != release {
				t.Errorf("job %s: %s write is %v, want %v (the release job alone)", name, p, got, release)
			}
		}
		goreleaser, attested := -1, false
		for i, s := range j.Steps {
			if s.Uses != "" && !pinned.MatchString(s.Uses) {
				t.Errorf("%s is not pinned to a commit", s.Uses)
			}
			if strings.HasPrefix(s.Uses, "goreleaser/goreleaser-action@") {
				goreleaser = i
			}
			if strings.HasPrefix(s.Uses, "actions/attest-build-provenance@") {
				if goreleaser < 0 || goreleaser > i {
					t.Error("the provenance step runs before GoReleaser made the files")
				}
				for _, want := range []string{"dist/*.tar.gz", "dist/*.deb", "dist/*.rpm", "dist/*.apk", "dist/*.cdx.json", "dist/checksums.txt"} {
					if !strings.Contains(s.With["subject-path"], want) {
						t.Errorf("the provenance does not cover %s", want)
					}
				}
				attested = true
			}
		}
		if release && !attested {
			t.Error("the release job makes no build provenance")
		}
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
	}
	if err := yaml.Unmarshal(g, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.SBOMs) != 1 || cfg.SBOMs[0].Artifacts != "archive" || strings.Join(cfg.SBOMs[0].Documents, "") != "{{ .ArtifactName }}.cdx.json" ||
		!strings.Contains(strings.Join(cfg.SBOMs[0].Args, " "), "cyclonedx-json=$document") {
		t.Errorf("sboms %+v, want one CycloneDX ARCHIVE.cdx.json per archive", cfg.SBOMs)
	}
}
