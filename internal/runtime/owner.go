package runtime

import "context"

type createOwnerKey struct{}

// WithCreateOwner carries the owner a create's sandbox row will have (the
// service's ownerRefForCreateOrRecreate: a user token's account, the
// placement's owner on a recreate, empty for an operator's) to the
// runtime. A confidential Nitro VM measures it with the sandbox's ID into
// PCR18 (internal/runtime/firecracker nitro_guest.go), so a verifier can
// tell whose sandbox it is.
func WithCreateOwner(ctx context.Context, owner string) context.Context {
	return context.WithValue(ctx, createOwnerKey{}, owner)
}

// CreateOwner is the owner WithCreateOwner put on ctx; empty without one.
func CreateOwner(ctx context.Context) string {
	owner, _ := ctx.Value(createOwnerKey{}).(string)
	return owner
}
