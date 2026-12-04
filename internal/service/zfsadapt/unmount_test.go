package zfsadapt

import (
	"context"
	"errors"
	"testing"
	"time"

	"jailops.net/jailops/sdk/api"
)

// quickRetries makes the wait between the tries short for the test, and puts it back after.
func quickRetries(t *testing.T) {
	t.Helper()
	wait := unmountWait
	t.Cleanup(func() { unmountWait = wait })
	unmountWait = time.Millisecond
}

func TestABusyUnmountIsTriedAgain(t *testing.T) {
	quickRetries(t)
	calls := 0
	a := &Adapter{UnmountFn: func(context.Context, string) error {
		calls++
		if calls < 4 {
			return api.Errorf(api.CodeBusy, "pool or dataset is busy")
		}
		return nil
	}}
	if err := a.Unmount(context.Background(), "tank/x"); err != nil || calls != 4 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	// other errors are not retried
	calls = 0
	a.UnmountFn = func(context.Context, string) error { calls++; return api.Errorf(api.CodeInvalid, "no") }
	if err := a.Unmount(context.Background(), "tank/x"); err == nil || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	// busy for good: the error comes back after the tries
	tries := unmountTries
	t.Cleanup(func() { unmountTries = tries })
	unmountTries, calls = 3, 0
	a.UnmountFn = func(context.Context, string) error { calls++; return api.Errorf(api.CodeBusy, "busy") }
	if err := a.Unmount(context.Background(), "tank/x"); !api.IsCode(err, api.CodeBusy) || calls != 3 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

// The caller's time running out during a try (a stop's unmount budget) leaves the answer at "busy", the refusal of the
// try before, not the deadline: the stop warns that the datasets stay mounted instead of failing. A first try that
// runs out of time is the deadline.
func TestATryCutByTheDeadlineIsStillBusy(t *testing.T) {
	quickRetries(t)
	calls := 0
	a := &Adapter{UnmountFn: func(context.Context, string) error {
		calls++
		if calls < 3 {
			return api.Errorf(api.CodeBusy, "cannot unmount '/pool/x': pool or dataset is busy")
		}
		return context.DeadlineExceeded
	}}
	if err := a.Unmount(context.Background(), "tank/x"); !api.IsCode(err, api.CodeBusy) || calls != 3 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	a.UnmountFn = func(context.Context, string) error { return context.DeadlineExceeded }
	if err := a.Unmount(context.Background(), "tank/x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a first try cut by the deadline: %v", err)
	}
}

// A cancel during the tries (a daemon that shuts down, an aborted destroy) is the cancel, not the busy refusal of the
// try before: in a try and in the wait between two.
func TestACancelDuringTheTriesIsTheCancel(t *testing.T) {
	quickRetries(t)
	calls := 0
	a := &Adapter{UnmountFn: func(context.Context, string) error {
		calls++
		if calls < 3 {
			return api.Errorf(api.CodeBusy, "cannot unmount '/pool/x': pool or dataset is busy")
		}
		return context.Canceled
	}}
	if err := a.Unmount(context.Background(), "tank/x"); !errors.Is(err, context.Canceled) || calls != 3 {
		t.Fatalf("a cancel in a try: calls=%d err=%v", calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.UnmountFn = func(context.Context, string) error {
		cancel()
		return api.Errorf(api.CodeBusy, "cannot unmount '/pool/x': pool or dataset is busy")
	}
	if err := a.Unmount(ctx, "tank/x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancel in the wait: %v", err)
	}
}
