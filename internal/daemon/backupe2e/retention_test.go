package backupe2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/node"
	"jailops.net/jailops/internal/node/nodetest"
	"jailops.net/jailops/sdk/api"
)

// retentionRig is a host with a key, a jail with data, a node target and the policy nightly with the given retention,
// against a node whose own retention is nodeDefault.
func retentionRig(t *testing.T, nodeDefault, policy api.RetentionPolicy) (run func(), plan func() node.RetentionGroup, env *nodetest.Env) {
	t.Helper()
	e, mnt, env, addr := setupNode(t, nodetest.Options{Configure: func(c *node.Config) { c.RetentionDefault = nodeDefault }}, nil)
	c := ctxT(t)
	bk := e.Admin.Backups()
	if _, err := bk.CreateKey(c); err != nil {
		t.Fatal(err)
	}
	jop, err := e.Admin.Jails().Create(c, dtest.WebJail("web"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jop.Wait(c); err != nil {
		t.Fatal(err)
	}
	lay, _ := e.D.Service().BackupJails(c)
	for _, j := range lay {
		for _, d := range j.Layout.Datasets {
			if strings.HasSuffix(d.Name, "/web/root") {
				_ = os.WriteFile(filepath.Join(mnt.dir(d.Name), "rc.conf"), []byte("rows"), 0o644)
			}
		}
	}
	if _, err := bk.Targets().Create(c, api.BackupTarget{Metadata: api.ObjectMeta{Name: "vault"}, Spec: api.BackupTargetSpec{Kind: "node", Address: addr, Fingerprint: strings.Repeat("0", 64)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := bk.Policies().Create(c, api.BackupPolicy{Metadata: api.ObjectMeta{Name: "nightly"}, Spec: api.BackupPolicySpec{
		Selector: map[string]string{"all": ""}, Targets: []string{"vault"}, Schedule: "0 3 * * *", Retention: policy}}); err != nil {
		t.Fatal(err)
	}
	run = func() {
		t.Helper()
		op, err := bk.Run(c, "nightly")
		if err != nil {
			t.Fatal(err)
		}
		runs, err := op.Wait(c)
		if err != nil || len(runs) != 1 || !runs[0].OK {
			t.Fatalf("%+v %v", runs, err)
		}
		env.Clock.Advance(24 * time.Hour) // the node's commit time, which retention goes by
	}
	plan = func() node.RetentionGroup {
		t.Helper()
		res, _, err := env.Node.Retention(c, node.RetentionOptions{DryRun: true}, "test")
		if err != nil || len(res.Groups) != 1 {
			t.Fatalf("%+v %v", res, err)
		}
		return res.Groups[0]
	}
	return run, plan, env
}

// A backup policy's retention is applied by the node to the backups the policy made: keep-last 2 over four runs keeps
// two and deletes two, on a node that has no retention of its own.
func TestPolicyRetentionKeepLast(t *testing.T) {
	run, plan, _ := retentionRig(t, api.RetentionPolicy{}, api.RetentionPolicy{Last: 2})
	for range 4 {
		run()
	}
	if g := plan(); len(g.Keep) != 2 || len(g.Delete) != 2 {
		t.Fatalf("keep %d, delete %d (policy %+v from %s): want keep 2, delete 2", len(g.Keep), len(g.Delete), g.Policy, g.Source)
	}
}

// A policy that keeps more than the node's own retention (keep-daily 90 for a legal keep period, on a node that keeps
// daily 14; here 10 and 3, which is the same rule in fewer runs) loses nothing to the node's.
func TestPolicyRetentionKeepsMoreThanTheNode(t *testing.T) {
	run, plan, _ := retentionRig(t, api.RetentionPolicy{Daily: 3}, api.RetentionPolicy{Daily: 10})
	for range 6 {
		run()
	}
	if g := plan(); len(g.Keep) != 6 || len(g.Delete) != 0 {
		t.Fatalf("keep %d, delete %d: a policy with keep-daily 10 lost daily backups to the node's keep-daily 3", len(g.Keep), len(g.Delete))
	}
}

// The node's own retention is a floor no host can lower: a host that is taken over cannot have its older backups deleted
// by asking for less. keep-last 2 on a node that keeps daily 14 keeps the four daily backups.
func TestPolicyRetentionCannotLowerTheNodes(t *testing.T) {
	run, plan, _ := retentionRig(t, api.RetentionPolicy{Daily: 14}, api.RetentionPolicy{Last: 2})
	for range 4 {
		run()
	}
	if g := plan(); len(g.Keep) != 4 || len(g.Delete) != 0 {
		t.Fatalf("keep %d, delete %d: the policy lowered the node's retention", len(g.Keep), len(g.Delete))
	}
}
