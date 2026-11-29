package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Synthetic fixtures only: derived secrets, documentation addresses, an in-process server.

var quick = limits{global: 16, perSource: 8, roomDevices: 2, roomHosts: 4, maxStrikes: 4,
	callWait: 5 * time.Second, pollWait: 5 * time.Second, maxBackoff: time.Minute, forget: 2 * time.Minute}

// pair returns a synthetic host secret and the room id it opens, both hex.
func pair(label string) (secret, room string) {
	s := sha256.Sum256([]byte("synthetic relay test secret: " + label))
	r := sha256.Sum256(s[:])
	return hex.EncodeToString(s[:]), hex.EncodeToString(r[:])
}

func bearer(secret string) string { return "Bearer " + secret }

// serve must be called after the broker is fully configured.
func serve(t *testing.T, b *broker) string {
	t.Helper()
	b.source = func(r *http.Request) string {
		if s := r.Header.Get("X-Test-Source"); s != "" {
			return s
		}
		return "local"
	}
	s := httptest.NewServer(b)
	t.Cleanup(s.Close)
	return s.URL
}

type result struct {
	status int
	body   string
	header http.Header
}

func send(ctx context.Context, method, url, auth, src string, body []byte) (result, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return result{}, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if src != "" {
		req.Header.Set("X-Test-Source", src)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return result{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return result{resp.StatusCode, string(data), resp.Header}, nil
}

func do(t *testing.T, method, url, auth, src string, body []byte) result {
	t.Helper()
	r, err := send(context.Background(), method, url, auth, src, body)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// later runs a request in the background; a transport error arrives as status 0.
func later(ctx context.Context, method, url, auth, src string, body []byte) chan result {
	out := make(chan result, 1)
	go func() {
		r, _ := send(ctx, method, url, auth, src, body)
		out <- r
	}()
	return out
}

func waitFor(t *testing.T, b *broker, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.Lock()
		done := ok()
		b.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type clock struct {
	sync.Mutex
	t time.Time
}

func (c *clock) now() time.Time {
	c.Lock()
	defer c.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.Lock()
	c.t = c.t.Add(d)
	c.Unlock()
}

func TestRoundTrip(t *testing.T) {
	base := serve(t, newBroker(quick))
	secret, room := pair("round trip")
	url := base + "/v2/" + room + "/"
	recv := later(context.Background(), "POST", url+"call", "", "phone", []byte("opaque call"))
	next := do(t, "GET", url+"next", bearer(secret), "mac", nil)
	if next.status != 200 || next.body != "opaque call" {
		t.Fatalf("bad forward: %d", next.status)
	}
	id := next.header.Get("X-Exchange")
	if len(id) != 32 {
		t.Fatal("missing exchange id")
	}
	if do(t, "POST", url+strings.Repeat("0", 32), bearer(secret), "mac", []byte("no")).status != 410 {
		t.Fatal("unmatched reply")
	}
	if do(t, "POST", url+id, bearer(secret), "mac", []byte("opaque answer")).status != 204 {
		t.Fatal("reply refused")
	}
	if got := <-recv; got.status != 200 || got.body != "opaque answer" {
		t.Fatalf("bad return: %d", got.status)
	}
	if do(t, "POST", url+id, bearer(secret), "mac", []byte("duplicate")).status != 410 {
		t.Fatal("accepted a second reply")
	}
	if do(t, "POST", url+"call", "", "phone", make([]byte, 16385)).status != 400 {
		t.Fatal("accepted oversized input")
	}
	if do(t, "POST", url+"call", "", "phone", nil).status != 400 {
		t.Fatal("accepted an empty call")
	}
}

func TestHostRoleNeedsTheSecret(t *testing.T) {
	b := newBroker(quick)
	base := serve(t, b)
	secret, room := pair("auth")
	stranger, _ := pair("another room")
	url := base + "/v2/" + room + "/"
	recv := later(context.Background(), "POST", url+"call", "", "phone", []byte("for the host only"))
	waitFor(t, b, "pending call", func() bool { rm := b.rooms[room]; return rm != nil && rm.pending != nil })
	refused := map[string]string{
		"no credential":            "",
		"the room id itself":       bearer(room),
		"another room's secret":    bearer(stranger),
		"truncated secret":         bearer(secret[:62]),
		"not hex":                  bearer(strings.Repeat("z", 64)),
		"wrong scheme":             "Basic " + secret,
		"secret with trailing data": bearer(secret + "00"),
	}
	for name, auth := range refused {
		r := do(t, "GET", url+"next", auth, "phone", nil)
		if r.status != 401 || r.body != "" || r.header.Get("X-Exchange") != "" {
			t.Fatalf("%s read the room: %d", name, r.status)
		}
	}
	next := do(t, "GET", url+"next", bearer(secret), "mac", nil)
	if next.status != 200 || next.body != "for the host only" {
		t.Fatalf("refused readers must not consume the call: %d", next.status)
	}
	id := next.header.Get("X-Exchange")
	for name, auth := range refused {
		if do(t, "POST", url+id, auth, "phone", []byte("forged")).status != 401 {
			t.Fatalf("%s answered for the host", name)
		}
		if do(t, "DELETE", url+id, auth, "phone", nil).status != 401 {
			t.Fatalf("%s dropped the host's call", name)
		}
	}
	if do(t, "POST", url+id, bearer(secret), "mac", []byte("genuine")).status != 204 {
		t.Fatal("host reply refused")
	}
	if got := <-recv; got.status != 200 || got.body != "genuine" {
		t.Fatalf("caller got %d", got.status)
	}
}

func TestOldWireAndUnknownRoutesAreGone(t *testing.T) {
	base := serve(t, newBroker(quick))
	secret, room := pair("old wire")
	for _, c := range []struct{ method, path string }{
		{"GET", "/v1/" + room + "/next"},
		{"POST", "/v1/" + room + "/call"},
		{"POST", "/v1/" + room + "/" + strings.Repeat("0", 32)},
		{"GET", "/v2/" + room[:62] + "/next"},
		{"GET", "/v2/" + strings.Repeat("z", 64) + "/next"},
		{"POST", "/v2/" + room + "/next"},
		{"GET", "/v2/" + room + "/call"},
		{"PUT", "/v2/" + room + "/" + strings.Repeat("0", 32)},
		{"GET", "/v2/" + room + "/next/extra"},
	} {
		if r := do(t, c.method, base+c.path, bearer(secret), "mac", []byte("x")); r.status != 404 {
			t.Fatalf("%s %s: %d", c.method, c.path, r.status)
		}
	}
}

func TestAdmissionIsBoundedPerRoomSourceAndGlobally(t *testing.T) {
	b := newBroker(limits{global: 7, perSource: 3, roomDevices: 2, roomHosts: 2, maxStrikes: 4})
	type seat struct {
		src, name string
		rm        *room
		host      bool
	}
	var seats []seat
	admit := func(src, name string, host bool) int {
		rm, status := b.enter(src, name, host)
		if rm != nil {
			seats = append(seats, seat{src, name, rm, host})
		}
		return status
	}
	if admit("s1", "a", false) != 0 || admit("s2", "a", false) != 0 {
		t.Fatal("refused within limits")
	}
	if admit("s3", "a", false) != 429 {
		t.Fatal("room device cap not enforced")
	}
	if admit("s3", "a", true) != 0 {
		t.Fatal("a full device side must not shut out the host")
	}
	if admit("s4", "a", true) != 0 || admit("s5", "a", true) != 429 {
		t.Fatal("room host cap not enforced")
	}
	if admit("s1", "b", false) != 0 || admit("s1", "c", false) != 0 {
		t.Fatal("refused within the source limit")
	}
	if admit("s1", "d", false) != 429 {
		t.Fatal("source cap not enforced")
	}
	if admit("s6", "d", false) != 0 || admit("s7", "e", false) != 503 {
		t.Fatal("global cap not enforced")
	}
	for _, s := range seats {
		b.leave(s.src, s.name, s.rm, s.host)
	}
	if b.active != 0 || len(b.sources) != 0 || len(b.rooms) != 0 {
		t.Fatalf("state leaked: %d %d %d", b.active, len(b.sources), len(b.rooms))
	}
	if admit("s1", "d", false) != 0 {
		t.Fatal("not admitted after release")
	}
}

func TestHostReserve(t *testing.T) {
	b := newBroker(limits{global: 2, hostReserve: 1, perSource: 4, roomDevices: 2, roomHosts: 2})
	if _, rc := b.enter("s", "room", false); rc != 0 { t.Fatal(rc) }
	if _, rc := b.enter("other", "room2", false); rc != 503 { t.Fatal(rc) }
	if _, rc := b.enter("host", "room", true); rc != 0 { t.Fatal(rc) }
}

func TestSourceCapOverHTTPAndReleaseOnDisconnect(t *testing.T) {
	l := quick
	l.perSource = 2
	b := newBroker(l)
	base := serve(t, b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var held []chan result
	for _, label := range []string{"one", "two"} {
		_, room := pair(label)
		held = append(held, later(ctx, "POST", base+"/v2/"+room+"/call", "", "greedy", []byte("x")))
	}
	waitFor(t, b, "two held calls", func() bool { return b.sources["greedy"] == 2 })
	_, room := pair("three")
	if r := do(t, "POST", base+"/v2/"+room+"/call", "", "greedy", []byte("x")); r.status != 429 || r.header.Get("Retry-After") == "" {
		t.Fatalf("a source past its share got %d", r.status)
	}
	held = append(held, later(ctx, "POST", base+"/v2/"+room+"/call", "", "fair", []byte("x")))
	waitFor(t, b, "another source admitted", func() bool { return b.sources["fair"] == 1 })
	cancel()
	for _, c := range held {
		<-c
	}
	waitFor(t, b, "slots released", func() bool { return b.active == 0 && len(b.sources) == 0 && len(b.rooms) == 0 })
}

func TestNewestPollWinsAndGetsTheCall(t *testing.T) {
	b := newBroker(quick)
	base := serve(t, b)
	secret, room := pair("polls")
	url := base + "/v2/" + room + "/"
	began := time.Now()
	first := later(context.Background(), "GET", url+"next", bearer(secret), "mac", nil)
	var older *waiter
	waitFor(t, b, "first poll", func() bool {
		if rm := b.rooms[room]; rm != nil {
			older = rm.poll
		}
		return older != nil
	})
	second := later(context.Background(), "GET", url+"next", bearer(secret), "mac", nil)
	if r := <-first; r.status != 204 || time.Since(began) >= quick.pollWait {
		t.Fatalf("the older poll must yield at once: %d", r.status)
	}
	waitFor(t, b, "second poll waiting", func() bool {
		rm := b.rooms[room]
		return rm != nil && rm.poll != nil && rm.poll != older
	})
	caller := later(context.Background(), "POST", url+"call", "", "phone", []byte("for the newest poll"))
	got := <-second
	if got.status != 200 || got.body != "for the newest poll" {
		t.Fatalf("newest poll got %d", got.status)
	}
	if do(t, "POST", url+got.header.Get("X-Exchange"), bearer(secret), "mac", []byte("ok")).status != 204 {
		t.Fatal("reply refused")
	}
	if r := <-caller; r.body != "ok" {
		t.Fatalf("caller got %d", r.status)
	}
}

func TestPollWaitsWhileACallIsBeingAnswered(t *testing.T) {
	l := quick
	l.pollWait = 200 * time.Millisecond
	base := serve(t, newBroker(l))
	secret, room := pair("taken")
	url := base + "/v2/" + room + "/"
	caller := later(context.Background(), "POST", url+"call", "", "phone", []byte("once"))
	taken := do(t, "GET", url+"next", bearer(secret), "mac", nil)
	if taken.status != 200 {
		t.Fatalf("call not delivered: %d", taken.status)
	}
	began := time.Now()
	again := do(t, "GET", url+"next", bearer(secret), "mac", nil)
	if again.status != 204 || again.header.Get("X-Exchange") != "" || time.Since(began) < 150*time.Millisecond {
		t.Fatalf("a taken call must not be handed out twice or spin the poll: %d", again.status)
	}
	if do(t, "POST", url+"call", "", "other phone", []byte("queue jump")).status != 409 {
		t.Fatal("a room holds one call at a time")
	}
	if do(t, "POST", url+taken.header.Get("X-Exchange"), bearer(secret), "mac", []byte("done")).status != 204 {
		t.Fatal("reply refused")
	}
	if r := <-caller; r.body != "done" {
		t.Fatalf("caller got %d", r.status)
	}
}

func TestUnreadableCallIsReleasedAndBacksOff(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	b := newBroker(quick)
	b.now = c.now
	base := serve(t, b)
	secret, room := pair("release")
	url := base + "/v2/" + room + "/"
	deliver := func(src, body string) (chan result, string) {
		t.Helper()
		recv := later(context.Background(), "POST", url+"call", "", src, []byte(body))
		next := do(t, "GET", url+"next", bearer(secret), "mac", nil)
		if next.status != 200 || next.body != body {
			t.Fatalf("call from %s not delivered: %d", src, next.status)
		}
		return recv, next.header.Get("X-Exchange")
	}

	recv, id := deliver("noisy", "unreadable")
	if do(t, "DELETE", url+id, "", "noisy", nil).status != 401 {
		t.Fatal("release needs the host role")
	}
	if do(t, "DELETE", url+strings.Repeat("0", 32), bearer(secret), "mac", nil).status != 410 {
		t.Fatal("released an exchange that does not exist")
	}
	if do(t, "DELETE", url+id, bearer(secret), "mac", nil).status != 204 {
		t.Fatal("host could not release")
	}
	if got := <-recv; got.status != 422 || got.header.Get("Retry-After") != "1" {
		t.Fatalf("released caller got %d after %q", got.status, got.header.Get("Retry-After"))
	}
	if do(t, "DELETE", url+id, bearer(secret), "mac", nil).status != 410 {
		t.Fatal("released twice")
	}
	if do(t, "POST", url+id, bearer(secret), "mac", []byte("late")).status != 410 {
		t.Fatal("answered a released call")
	}

	if r := do(t, "POST", url+"call", "", "noisy", []byte("again")); r.status != 429 || r.header.Get("Retry-After") != "1" {
		t.Fatalf("no backoff for the same source and room: %d", r.status)
	}
	// The room is free at once for everyone else, and the backoff is for this room only.
	recv, id = deliver("phone", "readable")
	if do(t, "POST", url+id, bearer(secret), "mac", []byte("answer")).status != 204 || (<-recv).body != "answer" {
		t.Fatal("another source was held up")
	}
	elsewhereSecret, elsewhere := pair("elsewhere")
	other := base + "/v2/" + elsewhere + "/"
	recv = later(context.Background(), "POST", other+"call", "", "noisy", []byte("fine here"))
	next := do(t, "GET", other+"next", bearer(elsewhereSecret), "mac", nil)
	if next.status != 200 || do(t, "POST", other+next.header.Get("X-Exchange"), bearer(elsewhereSecret), "mac", []byte("ok")).status != 204 || (<-recv).body != "ok" {
		t.Fatal("backoff leaked into another room")
	}

	c.add(1100 * time.Millisecond)
	recv, id = deliver("noisy", "unreadable again")
	if do(t, "DELETE", url+id, bearer(secret), "mac", nil).status != 204 {
		t.Fatal("host could not release")
	}
	if got := <-recv; got.status != 422 || got.header.Get("Retry-After") != "2" {
		t.Fatalf("backoff did not double: %q", got.header.Get("Retry-After"))
	}
	c.add(1100 * time.Millisecond)
	if do(t, "POST", url+"call", "", "noisy", []byte("too soon")).status != 429 {
		t.Fatal("second backoff ended early")
	}
	c.add(time.Second)
	recv, id = deliver("noisy", "readable now")
	if do(t, "POST", url+id, bearer(secret), "mac", []byte("welcome back")).status != 204 || (<-recv).body != "welcome back" {
		t.Fatal("source still shut out after its backoff")
	}
}

func TestStrikeTableIsBoundedCappedAndForgets(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	b := newBroker(quick)
	b.now = c.now
	b.Lock()
	defer b.Unlock()
	for i := 0; i < 50; i++ {
		b.punish("source" + strconv.Itoa(i) + " room")
		c.add(time.Millisecond)
	}
	if len(b.struck) > quick.maxStrikes {
		t.Fatalf("strike table grew to %d", len(b.struck))
	}
	var d time.Duration
	for i := 0; i < 40; i++ {
		d = b.punish("persistent room")
	}
	if d != quick.maxBackoff || b.backoff("persistent room") != quick.maxBackoff {
		t.Fatalf("backoff not capped: %v", d)
	}
	c.add(quick.maxBackoff + quick.forget + time.Second)
	if b.backoff("persistent room") != 0 {
		t.Fatal("backoff outlived its time")
	}
	if _, kept := b.struck["persistent room"]; kept {
		t.Fatal("a quiet source was not forgotten")
	}
	if b.punish("persistent room") != time.Second {
		t.Fatal("a forgotten source must start over")
	}
}

func TestClientOf(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
	if got := clientOf(r, false); got != "127.0.0.1" {
		t.Fatalf("trusted a forwarded header without being told to: %s", got)
	}
	if got := clientOf(r, true); got != "198.51.100.7" {
		t.Fatalf("must use the entry the proxy appended, not a client-supplied one: %s", got)
	}
	r.Header.Set("X-Forwarded-For", "not an address")
	if got := clientOf(r, true); got != "127.0.0.1" {
		t.Fatalf("accepted a malformed forwarded header: %s", got)
	}
	r.RemoteAddr = "192.0.2.1:5000"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := clientOf(r, true); got != "192.0.2.1" {
		t.Fatalf("a direct peer chose its own source: %s", got)
	}
	r.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:443"
	if got := clientOf(r, false); got != "2001:db8:1:2::" {
		t.Fatalf("IPv6 not grouped by /64: %s", got)
	}
}
