//go:build !linux

package egress

func limit(Rule) (State, error) { return None, ErrUnsupported }
