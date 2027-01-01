package service

import (
	"context"

	"jailops.net/jailops/sdk/api"
)

type expectUUIDKey struct{}

// WithExpectedUUID says which incarnation of an object the caller read (the UUID of its ETag): a change or delete of an
// object with another UUID fails with a conflict. The generation of an object counts from 1 again when an object of the
// same name is created anew, so a generation alone cannot tell the object a caller read from the one that replaced it.
func WithExpectedUUID(ctx context.Context, uuid string) context.Context {
	if uuid == "" {
		return ctx
	}
	return context.WithValue(ctx, expectUUIDKey{}, uuid)
}

// checkIncarnation fails with a conflict when the caller named a UUID and the object has another one.
func checkIncarnation(ctx context.Context, what, name, have string) error {
	want, _ := ctx.Value(expectUUIDKey{}).(string)
	if want == "" || want == have {
		return nil
	}
	return api.Errorf(api.CodePreconditionFailed, "%s %q is not the object you read: it was created again since (uuid %s, you read %s)", what, name, have, want).
		WithHint("read it again before you change or delete it").WithDetail("uuid", have)
}

// checkPrecondition is the If-Match check of a change or delete: the incarnation (the UUID of the ETag) and the
// generation. A path that touches the host (destroys a dataset, removes a route, sets a property) calls it before the
// first such step, so a refused precondition always means that nothing changed.
func checkPrecondition(ctx context.Context, what, name string, m api.ObjectMeta, expect int64) error {
	if err := checkIncarnation(ctx, what, name, m.UUID); err != nil {
		return err
	}
	if expect != AnyGeneration && expect != m.Generation {
		return api.Errorf(api.CodePreconditionFailed, "%s %q changed: current generation is %d", what, name, m.Generation).
			WithHint("read it again and re-apply your change").WithDetail("generation", itoa64(m.Generation))
	}
	return nil
}

// recheckPrecondition repeats the If-Match check inside an operation, under its locks, before the first destructive step:
// the check of the request ran before the locks were taken, and in between the object may have changed, or been deleted
// and created again under its name. seen is the object the request checked; the operation acts on that incarnation only,
// and on the generation the request named.
func recheckPrecondition(ctx context.Context, what, name string, seen, cur api.ObjectMeta, expect int64) error {
	return checkPrecondition(WithExpectedUUID(ctx, seen.UUID), what, name, cur, expect)
}

// checkMetaText runs the checks of every stored object on the labels and the comment of a request, for the kinds kept
// outside the state store (tokens, users): a request those would refuse is refused here too, not taken and dropped.
func checkMetaText(m api.ObjectMeta, spec any) error {
	if err := api.ValidLabels(m.Labels); err != nil {
		return err
	}
	return api.CheckComment(spec)
}
