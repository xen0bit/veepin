package softether

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeFrames stands in for the TLS session: ReadFrame hands out the queued
// frames, then fails with end once they run out.
type fakeFrames struct {
	frames chan []byte
	end    error
}

func (f *fakeFrames) ReadFrame() ([]byte, error) {
	frame, ok := <-f.frames
	if !ok {
		return nil, f.end
	}
	return frame, nil
}
func (f *fakeFrames) WriteFrame([]byte) error { return nil }
func (f *fakeFrames) Close() error            { return nil }

// downTAP refuses writes with EIO, as Linux does while the interface is down,
// until up is called. Reads block until Close.
type downTAP struct {
	mu      sync.Mutex
	isUp    bool
	written [][]byte
	closed  chan struct{}
	once    sync.Once
}

func newDownTAP() *downTAP { return &downTAP{closed: make(chan struct{})} }

func (t *downTAP) up() { t.mu.Lock(); t.isUp = true; t.mu.Unlock() }

func (t *downTAP) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.isUp {
		return 0, syscall.EIO
	}
	t.written = append(t.written, append([]byte(nil), p...))
	return len(p), nil
}

func (t *downTAP) Read([]byte) (int, error) { <-t.closed; return 0, io.EOF }
func (t *downTAP) Close() error             { t.once.Do(func() { close(t.closed) }); return nil }

func (t *downTAP) got() [][]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.written
}

// A frame that arrives before the caller has brought the TAP up is dropped,
// and the session carries on: it is the window between Dial and the host's
// configuration, not a dead tunnel.
func TestAFrameTheDownTAPRefusesIsDroppedNotFatal(t *testing.T) {
	frames := &fakeFrames{frames: make(chan []byte, 2), end: io.EOF}
	tap := newDownTAP()
	s := &Session{cs: frames, tap: tap, done: make(chan struct{})}
	s.pump()
	defer s.Close()

	early := []byte("broadcast before the TAP is up")
	frames.frames <- early
	waitFor(t, func() bool { return s.Drops() == 1 })
	select {
	case <-s.done:
		t.Fatal("the session ended over a frame the TAP refused")
	default:
	}

	tap.up()
	later := []byte("a frame once it is up")
	frames.frames <- later
	waitFor(t, func() bool { return len(tap.got()) == 1 })
	if !bytes.Equal(tap.got()[0], later) {
		t.Fatalf("TAP got %q, want %q", tap.got()[0], later)
	}
	if s.Drops() != 1 {
		t.Fatalf("Drops = %d, want 1", s.Drops())
	}
}

// Dropping refused frames must not hide a carrier that has failed: that still
// ends the session.
func TestACarrierThatFailsStillEndsTheSession(t *testing.T) {
	frames := &fakeFrames{frames: make(chan []byte), end: errors.New("tls: connection reset")}
	s := &Session{cs: frames, tap: newDownTAP(), done: make(chan struct{})}
	s.pump()
	defer s.Close()

	close(frames.frames)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the session outlived its carrier")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}
