package svhttp

import (
	"testing"
	"time"
)

func TestNewServerUsesSecureTimeoutDefaults(t *testing.T) {
	s := NewServer()

	if s.readHeaderTimeout != defaultReadHeaderTimeout {
		t.Fatalf("expected read header timeout %s, got %s", defaultReadHeaderTimeout, s.readHeaderTimeout)
	}
	if s.readTimeout != defaultReadTimeout {
		t.Fatalf("expected read timeout %s, got %s", defaultReadTimeout, s.readTimeout)
	}
	if s.writeTimeout != defaultWriteTimeout {
		t.Fatalf("expected write timeout %s, got %s", defaultWriteTimeout, s.writeTimeout)
	}
	if s.idleTimeout != defaultIdleTimeout {
		t.Fatalf("expected idle timeout %s, got %s", defaultIdleTimeout, s.idleTimeout)
	}
}

func TestWithUnlimitedReadTimeoutSetsZero(t *testing.T) {
	s := NewServer(WithUnlimitedReadTimeout())

	if s.readTimeout != 0 {
		t.Fatalf("expected read timeout to be 0, got %s", s.readTimeout)
	}
}

func TestWithUnlimitedWriteTimeoutSetsZero(t *testing.T) {
	s := NewServer(WithUnlimitedWriteTimeout())

	if s.writeTimeout != 0 {
		t.Fatalf("expected write timeout to be 0, got %s", s.writeTimeout)
	}
}

func TestWithReadTimeoutAndWithWriteTimeoutOverrideDefaults(t *testing.T) {
	s := NewServer(
		WithReadTimeout(45*time.Second),
		WithWriteTimeout(55*time.Second),
	)

	if s.readTimeout != 45*time.Second {
		t.Fatalf("expected read timeout to be 45s, got %s", s.readTimeout)
	}
	if s.writeTimeout != 55*time.Second {
		t.Fatalf("expected write timeout to be 55s, got %s", s.writeTimeout)
	}
}
