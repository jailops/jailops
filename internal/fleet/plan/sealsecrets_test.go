package plan

import (
	"context"
	"testing"

	"jailops.net/jailops/sdk/api"
)

// A value that looks like a stand-in but carries no digest is an error, not a crash.
func TestSealSecretsRefusesAMalformedStandIn(t *testing.T) {
	spec := api.JailSpec{Env: map[string]string{"FOO": secretRefPrefix + "bar"}}
	if _, err := SealSecrets(context.Background(), nil, nil, "main", spec); err == nil {
		t.Fatal("a stand-in without a digest was sealed")
	}
}
