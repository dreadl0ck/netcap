package analyst

import "errors"

// Rejection is a request the analyst refuses for a fixed, path-free reason
// that is safe to show to the user.
type Rejection struct{ reason string }

func (r *Rejection) Error() string { return r.reason }

// Reject returns a Rejection with reason.
func Reject(reason string) error { return &Rejection{reason} }

// RejectionReason returns the user-facing reason of err, if it is a Rejection.
func RejectionReason(err error) (string, bool) {
	var r *Rejection
	if errors.As(err, &r) {
		return r.reason, true
	}
	return "", false
}
