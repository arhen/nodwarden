// Command relay joins two outbound HTTPS clients. It has no vault or signing keys.
// Bind the loopback service behind a TLS reverse proxy; do not log request bodies or the
// Authorization header.
//
// Wire v2. A room id is the SHA-256 of a random secret that only the host (the Mac) holds.
//
//	POST   /v2/<room>/call        device role: knows the room id only; waits for the reply
//	GET    /v2/<room>/next        host role: long-polls for one call
//	POST   /v2/<room>/<exchange>  host role: answers the call it took
//	DELETE /v2/<room>/<exchange>  host role: drops a call it could not open
//
// The host role needs "Authorization: Bearer <hex secret>" with sha256(secret) == room. The
// check is stateless: nobody registers a room, so there is no first-come race for the role,
// and the room id an invitation carries cannot read or answer calls. The secret is a relay
// credential only; it is never a key-agreement or signing key. v1 paths are gone (404).
//
// Limits: total requests in flight, requests in flight per source, and per room separately
// for each role, so a holder of the room id cannot crowd out the host's poll or reply. A
// source whose call the host drops as unreadable backs off for that room, doubling to a cap.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type call struct {
	body  []byte
	id    string
	key   string      // source and room, for backoff if the host drops it
	taken bool        // handed to the host, not yet answered
	reply chan []byte // exactly one send; nil means the host dropped the call unread
}

type waiter struct {
	wake       chan struct{}
	superseded bool
}

type room struct {
	pending *call
	poll    *waiter
	devices int // device-role requests in flight
	hosts   int // host-role requests in flight
}

type strike struct {
	count int
	until time.Time
}

type limits struct {
	global, perSource, roomDevices, roomHosts, maxStrikes, hostReserve int
	callWait, pollWait, maxBackoff, forget                time.Duration
}

var defaults = limits{global: 128, hostReserve: 16, perSource: 16, roomDevices: 2, roomHosts: 4, maxStrikes: 1024,
	callWait: 14 * time.Second, pollWait: 10 * time.Second, maxBackoff: time.Minute, forget: 2 * time.Minute}

// Every map is bounded: rooms and sources hold entries only for requests in flight (at most
// `global`), struck holds at most `maxStrikes`.
type broker struct {
	sync.Mutex
	limits
	active  int
	sources map[string]int
	rooms   map[string]*room
	struck  map[string]*strike
	now     func() time.Time
	source  func(*http.Request) string
}

func newBroker(l limits) *broker {
	return &broker{limits: l, sources: map[string]int{}, rooms: map[string]*room{}, struck: map[string]*strike{},
		now: time.Now, source: func(r *http.Request) string { return clientOf(r, false) }}
}

// clientOf names the client for per-source limits. Behind the documented reverse proxy every
// peer is loopback; with forwarded set, the last X-Forwarded-For entry (the one that proxy
// appended) is used instead. Earlier entries are client-supplied and ignored, and the header
// is ignored entirely for a peer that is not loopback. IPv6 clients are grouped by /64.
func clientOf(r *http.Request, forwarded bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if forwarded && ip != nil && ip.IsLoopback() {
		if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
			list := strings.Split(v[len(v)-1], ",")
			if f := net.ParseIP(strings.TrimSpace(list[len(list)-1])); f != nil {
				ip = f
			}
		}
	}
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// isHost proves the host role: the bearer must be the preimage of the room id.
func isHost(r *http.Request, id []byte) bool {
	const scheme = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) != len(scheme)+64 || h[:len(scheme)] != scheme {
		return false
	}
	secret, err := hex.DecodeString(h[len(scheme):])
	if err != nil {
		return false
	}
	sum := sha256.Sum256(secret)
	return subtle.ConstantTimeCompare(sum[:], id) == 1
}

// enter admits one request, or returns the status that refuses it.
func (b *broker) enter(src, name string, host bool) (*room, int) {
	b.Lock()
	defer b.Unlock()
	if b.active >= b.global || !host && b.active >= b.global-b.hostReserve {
		return nil, http.StatusServiceUnavailable
	}
	if b.sources[src] >= b.perSource {
		return nil, http.StatusTooManyRequests
	}
	rm := b.rooms[name]
	if rm == nil {
		rm = &room{}
	}
	if host && rm.hosts >= b.roomHosts || !host && rm.devices >= b.roomDevices {
		return nil, http.StatusTooManyRequests
	}
	if host {
		rm.hosts++
	} else {
		rm.devices++
	}
	b.rooms[name] = rm
	b.sources[src]++
	b.active++
	return rm, 0
}

func (b *broker) leave(src, name string, rm *room, host bool) {
	b.Lock()
	defer b.Unlock()
	b.active--
	b.sources[src]--
	if b.sources[src] <= 0 {
		delete(b.sources, src)
	}
	if host {
		rm.hosts--
	} else {
		rm.devices--
	}
	if rm.hosts == 0 && rm.devices == 0 {
		delete(b.rooms, name)
	}
}

// backoff is how long this source must still wait before calling this room. Lock held.
func (b *broker) backoff(key string) time.Duration {
	s := b.struck[key]
	if s == nil {
		return 0
	}
	now := b.now()
	if d := s.until.Sub(now); d > 0 {
		return d
	}
	if now.Sub(s.until) > b.forget {
		delete(b.struck, key)
	}
	return 0
}

// punish records an unreadable call: 1 s, doubling to maxBackoff, forgotten after a quiet
// spell. When the table is full the entry closest to ending is dropped. Lock held.
func (b *broker) punish(key string) time.Duration {
	now := b.now()
	s := b.struck[key]
	if s == nil || now.Sub(s.until) > b.forget {
		if s == nil && len(b.struck) >= b.maxStrikes {
			var soonest string
			var at time.Time
			first := true
			for k, v := range b.struck {
				if first || v.until.Before(at) {
					soonest, at, first = k, v.until, false
				}
			}
			delete(b.struck, soonest)
		}
		s = &strike{}
		b.struck[key] = s
	}
	if s.count < 30 {
		s.count++
	}
	d := time.Second << (s.count - 1)
	if d > b.maxBackoff {
		d = b.maxBackoff
	}
	s.until = now.Add(d)
	return d
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	if d < time.Second {
		d = time.Second
	}
	w.Header().Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(p) != 3 || p[0] != "v2" || len(p[1]) != 64 {
		w.WriteHeader(404)
		return
	}
	id, err := hex.DecodeString(p[1])
	if err != nil {
		w.WriteHeader(404)
		return
	}
	name := hex.EncodeToString(id)
	host := false
	switch {
	case p[2] == "call" && r.Method == http.MethodPost:
	case p[2] == "next" && r.Method == http.MethodGet,
		len(p[2]) == 32 && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		host = true
	default:
		w.WriteHeader(404)
		return
	}
	if host && !isHost(r, id) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(401)
		return
	}
	src := b.source(r)
	key := src + " " + name
	if !host {
		b.Lock()
		wait := b.backoff(key)
		b.Unlock()
		if wait > 0 {
			retryAfter(w, wait)
			w.WriteHeader(429)
			return
		}
	}
	rm, refused := b.enter(src, name, host)
	if rm == nil {
		retryAfter(w, time.Second)
		w.WriteHeader(refused)
		return
	}
	defer b.leave(src, name, rm, host)
	read := func() ([]byte, bool) {
		d, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if e != nil || len(d) == 0 {
			w.WriteHeader(400)
			return nil, false
		}
		return d, true
	}
	switch {
	case p[2] == "call":
		body, ok := read()
		if !ok {
			return
		}
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			w.WriteHeader(500)
			return
		}
		c := &call{body: body, id: hex.EncodeToString(random[:]), key: key, reply: make(chan []byte, 1)}
		b.Lock()
		if rm.pending != nil {
			b.Unlock()
			w.WriteHeader(409)
			return
		}
		rm.pending = c
		if rm.poll != nil {
			close(rm.poll.wake)
			rm.poll = nil
		}
		b.Unlock()
		defer func() {
			b.Lock()
			if rm.pending == c {
				rm.pending = nil
			}
			b.Unlock()
		}()
		timer := time.NewTimer(b.callWait)
		defer timer.Stop()
		select {
		case data := <-c.reply:
			if data == nil {
				b.Lock()
				wait := b.backoff(key)
				b.Unlock()
				retryAfter(w, wait)
				w.WriteHeader(422)
				return
			}
			w.Write(data)
		case <-timer.C:
			w.WriteHeader(504)
		case <-r.Context().Done():
		}
	case p[2] == "next":
		b.Lock()
		if rm.poll != nil {
			// Only the host gets here, so a second poll is the same host again: the newer
			// connection wins and the older one returns empty.
			rm.poll.superseded = true
			close(rm.poll.wake)
			rm.poll = nil
		}
		if rm.pending == nil || rm.pending.taken {
			me := &waiter{wake: make(chan struct{})}
			rm.poll = me
			b.Unlock()
			timer := time.NewTimer(b.pollWait)
			select {
			case <-me.wake:
			case <-timer.C:
			case <-r.Context().Done():
			}
			timer.Stop()
			b.Lock()
			if rm.poll == me {
				rm.poll = nil
			}
			if me.superseded || r.Context().Err() != nil {
				b.Unlock()
				w.WriteHeader(204)
				return
			}
		}
		c := rm.pending
		if c == nil || c.taken {
			b.Unlock()
			w.WriteHeader(204)
			return
		}
		c.taken = true
		b.Unlock()
		w.Header().Set("X-Exchange", c.id)
		w.Write(c.body)
	case r.Method == http.MethodPost:
		body, ok := read()
		if !ok {
			return
		}
		b.Lock()
		defer b.Unlock()
		c := rm.pending
		if c == nil || !c.taken || c.id != p[2] {
			w.WriteHeader(410)
			return
		}
		rm.pending = nil
		c.reply <- body
		w.WriteHeader(204)
	default:
		// The host could not open this call: free the room now instead of blocking it until
		// the caller times out, and slow that source down for this room.
		b.Lock()
		defer b.Unlock()
		c := rm.pending
		if c == nil || !c.taken || c.id != p[2] {
			w.WriteHeader(410)
			return
		}
		rm.pending = nil
		b.punish(c.key)
		c.reply <- nil
		w.WriteHeader(204)
	}
}

func main() {
	forwarded := flag.Bool("forwarded", false, "limit per client using the last X-Forwarded-For entry; set only behind a reverse proxy that appends it")
	flag.Parse()
	b := newBroker(defaults)
	b.source = func(r *http.Request) string { return clientOf(r, *forwarded) }
	s := http.Server{Addr: "127.0.0.1:8736", Handler: b, ReadTimeout: 8 * time.Second, WriteTimeout: 18 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	log.Fatal(s.ListenAndServe())
}
