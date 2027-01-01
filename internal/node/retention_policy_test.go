package node_test

import (
	"bytes"
	"testing"
	"time"

	"jailops.net/jailops/internal/node"
	"jailops.net/jailops/internal/node/nodetest"
	"jailops.net/jailops/internal/node/wire"
	"jailops.net/jailops/sdk/api"
)

// Two policies back up one jail: each keeps its own snapshots by its own retention (the newest one it sent), the
// snapshots no policy set a retention for fall under the node's, and the retention survives a reconcile of a lost index.
func TestRetentionOfSeveralPoliciesAndReconcile(t *testing.T) {
	e, _ := spyEnv(t, nil)
	h := e.Host(t, "h")
	f := nodetest.NewFixture(t, 31)
	g := f.Group("h", "j")
	var ids []string
	upload := func(n int, r *wire.Retention) {
		b := f.NewBackup(t, g, snapID(e, n), []nodetest.Chunk{f.NewChunk(t)})
		b.Retention = r
		b.Upload(t, e.Node, h, "")
		ids = append(ids, b.Snapshot)
		e.Clock.Advance(time.Hour)
	}
	daily := &wire.Retention{Policy: "shop/nightly", Last: 5}
	for i := range 3 {
		upload(i+1, &wire.Retention{Policy: "shop/nightly", Last: 1}) // the policy was changed to keep 5 later
	}
	upload(4, daily)
	upload(5, &wire.Retention{Policy: "shop/hourly", Last: 1})
	upload(6, &wire.Retention{Policy: "shop/hourly", Last: 1})
	upload(7, nil) // a run of a policy without retention: the node's own, which keeps everything here
	plan := func() node.RetentionGroup {
		t.Helper()
		res, _, err := e.Node.Retention(ctx, node.RetentionOptions{DryRun: true}, "admin")
		if err != nil || len(res.Groups) != 1 {
			t.Fatalf("%+v %v", res, err)
		}
		return res.Groups[0]
	}
	check := func(when string) {
		t.Helper()
		g := plan()
		var del []string
		for _, d := range g.Delete {
			del = append(del, d.Snapshot)
		}
		// nightly keeps its four (last 5, its newest retention), hourly its newest, the node the snapshot without one
		if len(g.Keep) != 6 || len(del) != 1 || del[0] != ids[4] {
			t.Fatalf("%s: keep %d %+v, delete %v", when, len(g.Keep), g.Keep, del)
		}
		if len(g.Policies) != 2 || g.Policies[0].Policy != "shop/hourly" || g.Policies[1].Retention != (api.RetentionPolicy{Last: 5}) {
			t.Fatalf("%s: policies %+v", when, g.Policies)
		}
	}
	check("after the commits")
	if err := e.DB.ClearIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Node.Reconcile(ctx, "root"); err != nil {
		t.Fatal(err)
	}
	check("after a reconcile")
}

// A commit carries a retention a host could have meant, or it is refused.
func TestACommitWithABadRetentionIsRefused(t *testing.T) {
	e, _ := spyEnv(t, nil)
	h := e.Host(t, "h")
	f := nodetest.NewFixture(t, 32)
	g := f.Group("h", "j")
	for i, r := range []*wire.Retention{{Policy: "", Last: 1}, {Policy: "p", Daily: -1}, {Policy: "p\n", Last: 1}} {
		b := f.NewBackup(t, g, snapID(e, i+1), []nodetest.Chunk{f.NewChunk(t)})
		si, err := e.Node.Begin(ctx, h, g, b.Snapshot, "")
		if err != nil {
			t.Fatal(err)
		}
		if !si.AcceptsRetention {
			t.Fatal("the node does not say it keeps the retention of a commit")
		}
		_, _ = e.Node.PutManifest(ctx, h, si.ID, bytes.NewReader(b.Manifest), int64(len(b.Manifest)))
		_, _, _ = e.Node.PutIndex(ctx, h, si.ID, bytes.NewReader(b.Index), int64(len(b.Index)))
		_, err = e.Node.Commit(ctx, h, si.ID, node.CommitRequest{IndexDigest: b.IndexDigest, ManifestDigest: b.ManifestDigest, Retention: r})
		if !api.IsCode(err, api.CodeInvalid) {
			t.Fatalf("retention %+v: %v", r, err)
		}
		_ = e.Node.Abort(ctx, h, si.ID)
	}
}
