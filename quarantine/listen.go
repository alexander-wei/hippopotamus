package quarantine

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

const (
	defaultListenPortStart = 49152
	defaultListenPortEnd   = 65535
	listenPortStartEnv     = "HIPPO_QUARANTINE_PORT_START"
	listenPortEndEnv       = "HIPPO_QUARANTINE_PORT_END"
)

// ListenPortRange is the inclusive range of ports used by the quarantiner.
type ListenPortRange struct {
	Start int
	End   int
}

// ListenPortRangeFromEnv reads the quarantiner listen-port range from the
// environment, applying defaults when either variable is unset.
func ListenPortRangeFromEnv() (ListenPortRange, error) {
	start, err := configuredPortValue(listenPortStartEnv, defaultListenPortStart)
	if err != nil {
		return ListenPortRange{}, err
	}
	end, err := configuredPortValue(listenPortEndEnv, defaultListenPortEnd)
	if err != nil {
		return ListenPortRange{}, err
	}
	return validateListenPortRange(start, end)
}

func configuredPortValue(name string, fallback int) (int, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback, nil
	}
	port, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer port: %w", name, err)
	}
	return port, nil
}

func validateListenPortRange(start, end int) (ListenPortRange, error) {
	if start < 1 || start > 65535 {
		return ListenPortRange{}, fmt.Errorf("quarantiner listen start port %d must be between 1 and 65535", start)
	}
	if end < 1 || end > 65535 {
		return ListenPortRange{}, fmt.Errorf("quarantiner listen end port %d must be between 1 and 65535", end)
	}
	if start > end {
		return ListenPortRange{}, fmt.Errorf("quarantiner listen start port %d must not exceed end port %d", start, end)
	}
	return ListenPortRange{Start: start, End: end}, nil
}

func listenWithinPortRange(portRange ListenPortRange, listen func(int) (net.Listener, error)) (net.Listener, error) {
	validatedRange, err := validateListenPortRange(portRange.Start, portRange.End)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for port := validatedRange.Start; port <= validatedRange.End; port++ {
		listener, err := listen(port)
		if err == nil {
			return listener, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return nil, fmt.Errorf("no available port in range %d-%d", validatedRange.Start, validatedRange.End)
	}
	return nil, fmt.Errorf("no available port in range %d-%d: %w", validatedRange.Start, validatedRange.End, lastErr)
}
