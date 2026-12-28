package core

// OffTargetError reports a redirect to a host the user did not ask to audit.
type OffTargetError struct{ Host string }

func (e *OffTargetError) Error() string {
	return "redirect leaves the target, not followed (" + e.Host + ")"
}
