package quarantine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
)

type selectedListener struct{}

func (selectedListener) Accept() (net.Conn, error) { return nil, errors.New("not implemented") }
func (selectedListener) Close() error              { return nil }
func (selectedListener) Addr() net.Addr            { return &net.TCPAddr{Port: 1235} }

func TestConfiguredListenPortRangeDefaults(t *testing.T) {
	// Arrange.
	for _, name := range []string{listenPortStartEnv, listenPortEndEnv} {
		value, wasSet := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if wasSet {
				_ = os.Setenv(name, value)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}

	// Act.
	got, err := ListenPortRangeFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	// Assert.
	want := ListenPortRange{Start: 49152, End: 65535}
	if got != want {
		t.Fatalf("default range = %+v, want %+v", got, want)
	}
}

func TestConfiguredListenPortRange(t *testing.T) {
	// Arrange.
	t.Setenv(listenPortStartEnv, "1234")
	t.Setenv(listenPortEndEnv, "1236")

	// Act.
	got, err := ListenPortRangeFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	// Assert.
	if got != (ListenPortRange{Start: 1234, End: 1236}) {
		t.Fatalf("configured range = %+v, want 1234-1236", got)
	}
}

func TestConfiguredListenPortRangeRejectsInvalidValues(t *testing.T) {
	// Arrange.
	t.Setenv(listenPortStartEnv, "8081")
	t.Setenv(listenPortEndEnv, "8080")

	// Act and assert.
	if _, err := ListenPortRangeFromEnv(); err == nil || !strings.Contains(err.Error(), "must not exceed") {
		t.Fatalf("ListenPortRangeFromEnv() error = %v, want start/end validation error", err)
	}

	t.Setenv(listenPortStartEnv, "not-a-port")
	if _, err := ListenPortRangeFromEnv(); err == nil || !strings.Contains(err.Error(), listenPortStartEnv) {
		t.Fatalf("ListenPortRangeFromEnv() error = %v, want invalid integer error", err)
	}
}

func TestValidateListenPortRangeRejectsOutOfBounds(t *testing.T) {
	// Arrange.
	for _, tc := range []struct {
		name       string
		start, end int
	}{
		{name: "zero start", start: 0, end: 1},
		{name: "end over maximum", start: 1, end: 65536},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Act and assert.
			if _, err := validateListenPortRange(tc.start, tc.end); err == nil {
				t.Fatal("expected invalid port range error")
			}
		})
	}
}

func TestListenWithinPortRangeUsesFirstAvailablePort(t *testing.T) {
	// Arrange.
	portRange := ListenPortRange{Start: 1234, End: 1236}
	var attempts []int
	wantListener := selectedListener{}
	// Act.
	listener, err := listenWithinPortRange(portRange, func(port int) (net.Listener, error) {
		attempts = append(attempts, port)
		if port < 1235 {
			return nil, fmt.Errorf("port %d is occupied", port)
		}
		return wantListener, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Assert.
	if listener != wantListener {
		t.Fatalf("selected listener = %v, want %v", listener, wantListener)
	}
	if !reflect.DeepEqual(attempts, []int{1234, 1235}) {
		t.Fatalf("attempted ports = %v, want [1234 1235]", attempts)
	}
}

func TestListenWithinPortRangeReportsExhaustion(t *testing.T) {
	// Arrange.
	portRange := ListenPortRange{Start: 9000, End: 9002}
	var attempts []int
	// Act.
	_, err := listenWithinPortRange(portRange, func(port int) (net.Listener, error) {
		attempts = append(attempts, port)
		return nil, errors.New("address already in use")
	})
	// Assert.
	if err == nil || !strings.Contains(err.Error(), "9000-9002") || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("listenWithinPortRange() error = %v, want exhausted-range error", err)
	}
	if !reflect.DeepEqual(attempts, []int{9000, 9001, 9002}) {
		t.Fatalf("attempted ports = %v, want [9000 9001 9002]", attempts)
	}
}

func TestListenWithinPortRangeRejectsInvalidRangeBeforeListening(t *testing.T) {
	// Arrange.
	called := false
	// Act.
	_, err := listenWithinPortRange(ListenPortRange{Start: 8081, End: 8080}, func(int) (net.Listener, error) {
		called = true
		return nil, nil
	})
	// Assert.
	if err == nil {
		t.Fatal("expected invalid range error")
	}
	if called {
		t.Fatal("listener callback called for invalid range")
	}
}
