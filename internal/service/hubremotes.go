package service

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"jailops.net/jailops/internal/auth"
	"jailops.net/jailops/sdk/api"
)

// A remote says which host it is (its host_uuid), so it could say it is another one. The hub therefore learns a
// remote's host uuid once, over the connection to the certificate the operator pinned, keeps it with the registry entry
// and forwards to that remote for that uuid only: a uuid that another remote or this hub already has is refused, a
// remote that later presents another uuid gets nothing until the operator accepts the change (docs/security-model.md).

var hostUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// remoteIdentity holds, per remote (hub uuid/remote object uuid), the refusal of a remote whose presented host uuid
// differs from the registered one; remoteClock the last refusal of a forwarded request for the hub's clock.
var remoteIdentity, remoteClock sync.Map

// checkRemoteUUID checks a host uuid for the remote name: a UUID that is neither this hub's nor any other remote's
// name, object uuid or host uuid.
func (s *Service) checkRemoteUUID(name, uuid string) error {
	if !hostUUIDRe.MatchString(uuid) {
		return invalid("the host uuid of remote %s must be a UUID, not %q", name, uuid)
	}
	if uuid == s.d.HostUUID {
		return api.Errorf(api.CodeAlreadyExists, "host uuid %s is this hub's own", uuid)
	}
	objs, err := s.remKind.list()
	if err != nil {
		return err
	}
	for _, o := range objs {
		if o.Meta.Name != name && (o.Spec.HostUUID == uuid || o.Meta.UUID == uuid || o.Meta.Name == uuid) {
			return api.Errorf(api.CodeAlreadyExists, "host uuid %s is already remote %s", uuid, o.Meta.Name).
				WithHint("a host is registered once; check which of the two is the host you meant")
		}
	}
	return nil
}

// confirmRemoteUUID compares what a probed remote presents with the registered host uuid. An entry without one (the
// remote did not trust the hub yet when it was added, or it was added before the hub kept it) learns it now, once.
func (s *Service) confirmRemoteUUID(ctx context.Context, o object[api.RemoteSpec], presented string) error {
	key := s.d.HostUUID + "/" + o.Meta.UUID
	switch {
	case presented == "" || presented == o.Spec.HostUUID:
		// an empty answer: the remote does not trust the hub's certificate yet and says nothing about itself
		remoteIdentity.Delete(key)
		return nil
	case o.Spec.HostUUID == "":
		err := s.checkRemoteUUID(o.Meta.Name, presented)
		if err == nil {
			spec := o.Spec
			spec.HostUUID = presented
			_, err = s.remKind.update(ctx, o.Meta.Name, o.Meta.Generation, o.Meta.Labels, nil, spec)
		}
		if err != nil {
			s.log.Warn("the host uuid of a remote is not kept", "remote", o.Meta.Name, "err", err)
			return err
		}
		s.log.Info("remote identity kept", "remote", o.Meta.Name, "host_uuid", presented)
		remoteIdentity.Delete(key)
		return nil
	}
	e := api.Errorf(api.CodePreconditionFailed, "remote %s presents host uuid %q, but the hub registered it as %s: nothing is forwarded to it", o.Meta.Name, presented, o.Spec.HostUUID).
		WithHint(fmt.Sprintf("if the host was reinstalled on purpose, accept its new identity with 'jailops host set %s --host-uuid UUID'", o.Meta.Name))
	remoteIdentity.Store(key, e)
	return e
}

// NoteRemoteAnswer records how a remote answered a forwarded request: refused for the hub's clock (err is that
// refusal), or not (err nil). The hub's doctor reports the remotes whose last answer was such a refusal.
func (s *Service) NoteRemoteAnswer(rem api.Remote, err error) {
	key := s.d.HostUUID + "/" + rem.Metadata.UUID
	if err == nil || !auth.IsClockSkew(err) {
		remoteClock.Delete(key)
		return
	}
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	remoteClock.Store(key, fmt.Sprintf("%s refused the hub's clock at %s (%s)", rem.Metadata.Name, s.now().UTC().Format("2006-01-02 15:04:05Z"), msg))
}

// doctorHubRemotes reports, on a hub, the remotes that forwarding cannot use: another host uuid than registered, or a
// clock too far from the hub's.
func (s *Service) doctorHubRemotes(c *checkSet) {
	if !s.d.Hub {
		return
	}
	objs, err := s.remKind.list()
	if err != nil {
		c.add("hub.remotes", api.DoctorFail, err.Error(), "")
		return
	}
	var identity, clock []string
	for _, o := range objs {
		key := s.d.HostUUID + "/" + o.Meta.UUID
		if v, ok := remoteIdentity.Load(key); ok {
			identity = append(identity, v.(*api.Error).Message)
		}
		if v, ok := remoteClock.Load(key); ok {
			clock = append(clock, v.(string))
		}
	}
	sort.Strings(identity)
	sort.Strings(clock)
	switch {
	case len(identity) > 0:
		c.add("hub.remotes", api.DoctorWarn, strings.Join(append(identity, clock...), "; "),
			"if a host was reinstalled on purpose, accept its new identity with 'jailops host set NAME --host-uuid UUID'; otherwise find out what answers at its address")
	case len(clock) > 0:
		c.add("hub.remotes", api.DoctorWarn, "clock skew: "+strings.Join(clock, "; "),
			fmt.Sprintf("the clocks of the hub and its hosts may differ by up to %s: run ntpd on each", auth.ClaimSkew))
	default:
		c.add("hub.remotes", api.DoctorOK, fmt.Sprintf("%d remote(s): each answers as the host it was registered as, and none refused the hub's clock", len(objs)), "")
	}
}
