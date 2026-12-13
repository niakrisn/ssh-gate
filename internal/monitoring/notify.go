package monitoring

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"ssh-gate/internal/lifecycle"
)

// Notifier belongs to the single daemon event loop. READY is a one-time
// startup signal. Subsequent loss and recovery only change STATUS.
type Notifier struct {
	ready, stopped bool
	previous       string
}

func (n *Notifier) Update(ready bool, groups []lifecycle.State) error {
	if n.stopped {
		return nil
	}
	var status strings.Builder
	if ready {
		status.WriteString("Ready")
	} else {
		status.WriteString("Not ready")
	}
	for _, g := range groups {
		if !g.Ready {
			fmt.Fprintf(&status, ", %s %s", g.Name, g.Phase)
		}
	}
	message := "STATUS=" + status.String()
	if ready && !n.ready {
		message = "READY=1\n" + message
	}
	if n.previous == status.String() && (!ready || n.ready) {
		return nil
	}
	if err := sendNotify(message); err != nil {
		return err
	}
	n.previous = status.String()
	n.ready = n.ready || ready
	return nil
}

func (n *Notifier) Stop() error {
	if n.stopped {
		return nil
	}
	n.stopped = true
	return sendNotify("STOPPING=1\nSTATUS=Stopping")
}

func sendNotify(message string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	if strings.HasPrefix(path, "@") {
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		return err
	}
	_, err = c.Write([]byte(message))
	return err
}
