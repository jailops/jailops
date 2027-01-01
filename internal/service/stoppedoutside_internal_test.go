package service

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"jailops.net/jailops/internal/lifecycle"
	"jailops.net/jailops/sdk/api"
)

// The reason StoppedOutside replaces only Stopped: a jail whose configuration does not render keeps Invalid, which
// says what to fix.
func TestOutsideConditionKeepsInvalid(t *testing.T) {
	at := time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)
	got := outsideCondition([]api.Condition{{Type: "Ready", Status: api.ConditionFalse, Reason: "Invalid", Message: "no such network"}}, at)
	if len(got) != 1 || got[0].Reason != "Invalid" {
		t.Fatalf("%+v", got)
	}
	got = outsideCondition([]api.Condition{{Type: "Ready", Status: api.ConditionFalse, Reason: api.ConditionStopped}}, at)
	if len(got) != 1 || got[0].Reason != "StoppedOutside" {
		t.Fatalf("%+v", got)
	}
}

// A storage that is deleted while it cannot be read is not named by doctor any more.
func TestDroppedStorageIsNotUnavailable(t *testing.T) {
	s := &Service{storages: map[string]*storageInfo{}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.addStorage("bulk", api.StorageSpec{Dataset: "bulk/jailops"}, "bulk/jailops", "/bulk/jailops")
	s.noteStorages([]lifecycle.Storage{{Name: "bulk", Root: "bulk/jailops"}}, map[string]error{"bulk": errors.New(`pool "bulk" is not imported`)})
	s.dropStorage("bulk")
	if u := s.unavailableStorages(); len(u) != 0 {
		t.Fatalf("a deleted storage is still unavailable: %v", u)
	}
}
