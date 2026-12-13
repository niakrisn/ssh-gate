package monitoring

import (
	"net"
	"strings"
	"testing"
	"time"

	"ssh-gate/internal/lifecycle"
)

func TestDaemonNotifier(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("NOTIFY_SOCKET", "notify.sock")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "notify.sock", Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var n Notifier
	update := func(ready bool) {
		phase := "ready"
		if !ready {
			phase = "recovering"
		}
		if err := n.Update(ready, []lifecycle.State{{Name: "proxy", Phase: phase, Ready: ready}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"STATUS=Not ready, proxy recovering", "READY=1\nSTATUS=Ready", "STATUS=Not ready, proxy recovering", "STATUS=Ready", "STOPPING=1\nSTATUS=Stopping"} {
		if strings.HasPrefix(want, "STOPPING") {
			if err := n.Stop(); err != nil {
				t.Fatal(err)
			}
			update(true)
		} else {
			ready := strings.Contains(want, "STATUS=Ready")
			update(ready)
			update(ready)
		}
		var b [2048]byte
		l.SetReadDeadline(time.Now().Add(time.Second))
		size, err := l.Read(b[:])
		if err != nil || string(b[:size]) != want {
			t.Fatal(string(b[:size]), want, err)
		}
	}
	l.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := l.Read(make([]byte, 2048)); err == nil {
		t.Fatal("received an update after stopping")
	}
}
