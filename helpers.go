package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unsafe"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go"
	"github.com/smallnest/ringbuffer"
	"github.com/valyala/bytebufferpool"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/crypto/ssh"
)

// fastrand returns a pseudorandom uint32.
//
//go:noescape
//go:linkname fastrand runtime.cheaprand
func fastrand() uint32

// fastrand returns a pseudorandom uint64.
//
//go:noescape
//go:linkname fastrand64 runtime.fastrand64
func fastrand64() uint64

// fastrandn returns a pseudorandom uint32 in [0,n).
//
//go:noescape
//go:linkname fastrandn runtime.cheaprandn
func fastrandn(x uint32) uint32

func b2s(b []byte) string {
	return *(*string)(unsafe.Pointer(&b))
}

func s2b(s string) (b []byte) {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func btoi[B ~bool](x B) int {
	if x {
		return 1
	}
	return 0
}

func first[T, U any](t T, _ ...U) T {
	return t
}

func must[T, U any](t T, u ...U) T {
	v := any(u[len(u)-1])
	switch v := v.(type) {
	case bool:
		if !v {
			panic(v)
		}
	case error:
		if v != nil {
			panic(v)
		}
	}
	return t
}

func filter[T any](items []T, pred func(T) bool) []T {
	var result []T
	for _, item := range items {
		if pred(item) {
			result = append(result, item)
		}
	}
	return result
}

func filtermap[T any, R any](items []T, mapper func(T) (R, bool)) []R {
	result := make([]R, 0, len(items))
	for _, item := range items {
		if v, ok := mapper(item); ok {
			result = append(result, v)
		}
	}
	return result
}

var IsLittleEndian = func() bool {
	var i uint16 = 0x1234
	return *(*byte)(unsafe.Pointer(&i)) == 0x34
}()

// AppendToLower appends the ASCII-lowercased version of string s to dst,
// and returns the resulting slice.
//
// This function performs in-place, allocation-free ASCII lowercasing.
// Only ASCII uppercase letters A–Z are converted to lowercase;
// all other bytes are copied verbatim.
//
// It is optimized for DNS domain names, which are case-insensitive and
// often arrive in mixed-case (e.g., from Google 8.8.8.8 recursion). This
// function assumes ASCII-only input and avoids Unicode handling.
//
// Example usage:
//
//	domain := b2s(AppendToLower(make([]byte, 0, 256), req.Message.Domain))
//
// Performance: If dst has sufficient capacity (as above), no heap allocations
// occur. This makes it suitable for high-performance DNS parsing pipelines.
//
// Safety: The returned []byte aliases dst. It is safe to use with b2s for
// zero-copy conversion only if the buffer is not modified afterward.
// Behavior is undefined for non-ASCII input.
func AppendToLower(dst []byte, s string) []byte {
	if len(s) == 0 {
		return dst
	}
	n := len(dst)
	dst = append(dst, s...)
	m := n + len(s) - 1

	_ = dst[m]
	for i := n; i <= m; i++ {
		c := dst[i]
		if 'A' <= c && c <= 'Z' {
			dst[i] = c + ('a' - 'A')
		}
	}

	return dst
}

/*
	  b := AppendableBytes(make([]byte, 0, 1024))
	  b = b.Str("GET ").Str(req.RequestURI).Str(" HTTP/1.1\r\n")
	  for key, values := range req.Header {
		for _, value := range values {
			b = b.Str(key).Str(": ").Str(value).Str("\r\n")
	  	}
	  }
	  b = b.Str("\r\n")
*/
type AppendableBytes []byte

func (b AppendableBytes) Str(s string) AppendableBytes {
	return append(b, s...)
}

func (b AppendableBytes) Bytes(s []byte) AppendableBytes {
	return append(b, s...)
}

func (b AppendableBytes) Byte(c byte) AppendableBytes {
	return append(b, c)
}

func (b AppendableBytes) Base64(data []byte) AppendableBytes {
	return base64.StdEncoding.AppendEncode(b, data)
}

func (b AppendableBytes) Hex(data []byte) AppendableBytes {
	return hex.AppendEncode(b, data)
}

func (b AppendableBytes) NetIPAddr(ip netip.Addr) AppendableBytes {
	return ip.AppendTo(b)
}

func (b AppendableBytes) NetIPAddrPort(addr netip.AddrPort) AppendableBytes {
	return addr.AppendTo(b)
}

func (b AppendableBytes) Uint64(i uint64, base int) AppendableBytes {
	return strconv.AppendUint(b, i, base)
}

func (b AppendableBytes) Int64(i int64, base int) AppendableBytes {
	return strconv.AppendInt(b, i, base)
}

func (b AppendableBytes) Pad(c byte, base int) AppendableBytes {
	n := (base - len(b)%base) % base
	if n == 0 {
		return b
	}
	if n <= 32 {
		b = append(b, make([]byte, 32)...)
		b = b[:len(b)+n-32]
	} else {
		b = append(b, make([]byte, n)...)
	}
	if c != 0 {
		m := len(b) - 1
		_ = b[m]
		for i := m - n + 1; i <= m; i++ {
			b[i] = c
		}
	}
	return b
}

// AppendSplitLines splits the input string by lines and appends them to the dst slice.
func AppendSplitLines(dst []string, input string) []string {
	var i int
	for {
		i = strings.IndexByte(input, '\n')
		if i > 0 {
			_ = input[i]
			if input[i-1] != '\r' {
				dst = append(dst, input[:i])
			} else {
				dst = append(dst, input[:i-1])
			}
			input = input[i+1:]
		} else if i == 0 {
			dst = append(dst, "")
			input = input[i+1:]
		} else {
			break
		}
	}

	if len(input) > 0 {
		if i = len(input) - 1; input[i] == '\r' {
			dst = append(dst, input[:i])
		} else {
			dst = append(dst, input)
		}
	}

	return dst
}

func AppendTemplate(dst []byte, template string, startTag, endTag byte, m map[string]any, stripSpace bool) []byte {
	j := 0
	for i := 0; i < len(template); i++ {
		switch template[i] {
		case startTag:
			dst = append(dst, template[j:i]...)
			j = i
		case endTag:
			v, ok := m[template[j+1:i]]
			if !ok {
				dst = append(dst, template[j:i]...)
				j = i
				continue
			}
			switch v := v.(type) {
			case string:
				dst = append(dst, v...)
			case []byte:
				dst = append(dst, v...)
			case int:
				dst = strconv.AppendInt(dst, int64(v), 10)
			case int8:
				dst = strconv.AppendInt(dst, int64(v), 10)
			case int16:
				dst = strconv.AppendInt(dst, int64(v), 10)
			case int32:
				dst = strconv.AppendInt(dst, int64(v), 10)
			case int64:
				dst = strconv.AppendInt(dst, v, 10)
			case uint:
				dst = strconv.AppendUint(dst, uint64(v), 10)
			case uint8:
				dst = strconv.AppendUint(dst, uint64(v), 10)
			case uint16:
				dst = strconv.AppendUint(dst, uint64(v), 10)
			case uint32:
				dst = strconv.AppendUint(dst, uint64(v), 10)
			case uint64:
				dst = strconv.AppendUint(dst, v, 10)
			case float32:
				dst = strconv.AppendFloat(dst, float64(v), 'f', -1, 64)
			case float64:
				dst = strconv.AppendFloat(dst, v, 'f', -1, 64)
			default:
				dst = fmt.Append(dst, v)
			}
			j = i + 1
		case '\r', '\n':
			if stripSpace {
				dst = append(dst, template[j:i]...)
				for j = i; j < len(template); j++ {
					b := template[j]
					if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
						break
					}
				}
				i = j
			}
		}
	}
	dst = append(dst, template[j:]...)
	return dst
}

// AppendReadFrom efficiently reads all data from r and appends it to dst.
//
// This function implements a memory-efficient alternative to append(dst, io.ReadAll(r)...)
// by reusing the existing capacity of dst and growing the buffer using an exponential
// doubling strategy to minimize allocations.
//
// Parameters:
//   - dst: The destination slice to append to. Can be nil, empty, or contain existing data.
//   - r:   The io.Reader to read all data from.
//
// Returns:
//   - []byte: The resulting slice containing original dst data followed by all read data.
//   - int64:  The number of bytes read from r (excluding the original length of dst).
//   - error:  Any error encountered during reading. io.EOF is not returned as an error.
//
// The function guarantees that:
//   - All existing data in dst is preserved at the beginning of the result
//   - Memory allocations are minimized through capacity reuse and doubling growth
//   - The returned byte count matches exactly what was read from the reader
//   - Behavior is consistent with standard library io.ReaderFrom interface patterns
//
// Example:
//
//	data := make([]byte, 0, 1500)
//	data, _, err = AppendReadFrom(data, conn)
func AppendReadFrom(dst []byte, r io.Reader) ([]byte, int64, error) {
	nStart := int64(len(dst))
	nMax := int64(cap(dst))
	n := nStart
	if nMax == 0 {
		nMax = 64
		dst = make([]byte, nMax)
	} else {
		dst = dst[:nMax]
	}
	for {
		if n == nMax {
			nMax *= 2
			bNew := make([]byte, nMax)
			copy(bNew, dst)
			dst = bNew
		}
		nn, err := r.Read(dst[n:])
		n += int64(nn)
		if err != nil {
			dst = dst[:n]
			n -= nStart
			if err == io.EOF {
				return dst, n, nil
			}
			return dst, n, err
		}
	}
}

func AESCBCBase64Decrypt(text string, ekey []byte, ikey []byte) ([]byte, error) {
	if n := len(text) % 4; n > 0 {
		text += string([]byte{'=', '=', '='}[:4-n])
	}

	ciphertext, err := base64.URLEncoding.DecodeString(text)
	if err != nil {
		return nil, err
	}

	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("crypto/cipher: input not full blocks")
	}

	block, err := aes.NewCipher(ekey)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(ciphertext))
	copy(plaintext, ciphertext)

	mode := cipher.NewCBCDecrypter(block, ikey)
	mode.CryptBlocks(plaintext, plaintext)

	plaintext = bytes.TrimRightFunc(plaintext, func(r rune) bool { return !unicode.IsPrint(r) })

	return plaintext, nil
}

func AppendAESCBCBase64Encryption(dst []byte, text []byte, key, iv []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}

	n := len(text)
	if i := n % aes.BlockSize; i != 0 {
		n += aes.BlockSize - i
	}

	ciphertext := make([]byte, n)
	copy(ciphertext, text)

	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, ciphertext)

	old := len(dst)
	need := base64.URLEncoding.EncodedLen(len(ciphertext))
	for cap(dst)-len(dst) < need {
		dst = append(dst[:cap(dst)], 0)
	}
	base64.URLEncoding.Encode(dst[old:], ciphertext)

	if dst[old+need-1] == '=' {
		need--
	}
	if dst[old+need-1] == '=' {
		need--
	}

	return dst[:old+need]
}

func Chacha20NewStreamCipher(passphrase []byte, nonce uint64) (cipher *chacha20.Cipher, err error) {
	var key []byte
	key, err = hkdf.Key(sha256.New, passphrase, nil, "20151012", 32)
	if err != nil {
		return
	}
	var b [12]byte
	binary.LittleEndian.PutUint64(b[0:], nonce)
	cipher, err = chacha20.NewUnauthenticatedCipher(key, b[:])
	return
}

var _ net.Conn = (*Chacha20NetConn)(nil)

type Chacha20NetConn struct {
	Conn   net.Conn
	Writer *chacha20.Cipher
	Reader *chacha20.Cipher
}

func (c *Chacha20NetConn) NetConn() net.Conn {
	return c.Conn
}

func (c *Chacha20NetConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if c.Reader != nil && n > 0 {
		c.Reader.XORKeyStream(b[:n], b[:n])
	}
	return
}

func (c *Chacha20NetConn) Write(b []byte) (n int, err error) {
	if c.Writer != nil {
		bb := bytebufferpool.Get()
		defer bytebufferpool.Put(bb)
		bb.Reset()
		bb.Write(b)
		c.Writer.XORKeyStream(bb.B, bb.B)
		n, err = c.Conn.Write(bb.B)
	} else {
		n, err = c.Conn.Write(b)
	}
	return
}

func (c *Chacha20NetConn) Close() (err error) {
	return c.Conn.Close()
}

func (c *Chacha20NetConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *Chacha20NetConn) RemoteAddr() net.Addr {
	return c.Conn.RemoteAddr()
}

func (c *Chacha20NetConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *Chacha20NetConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

func (c *Chacha20NetConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *Chacha20NetConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

type IdleTimeoutConn struct {
	Conn        net.Conn
	IdleTimeout time.Duration

	readat, writeat int64
}

func (c *IdleTimeoutConn) Read(b []byte) (n int, err error) {
	if c.IdleTimeout > 0 {
		now := time.Now()
		if ts := now.Unix(); ts > c.readat {
			c.Conn.SetReadDeadline(now.Add(c.IdleTimeout))
			c.readat = ts
		}
	}
	return c.Conn.Read(b)
}

func (c *IdleTimeoutConn) Write(b []byte) (n int, err error) {
	if c.IdleTimeout > 0 {
		now := time.Now()
		if ts := now.Unix(); ts > c.writeat {
			c.Conn.SetWriteDeadline(now.Add(c.IdleTimeout))
			c.writeat = ts
		}
	}
	return c.Conn.Write(b)
}

func (c *IdleTimeoutConn) Close() error {
	return c.Conn.Close()
}

func (c *IdleTimeoutConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *IdleTimeoutConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *IdleTimeoutConn) RemoteAddr() net.Addr {
	return c.Conn.RemoteAddr()
}

func (c *IdleTimeoutConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

func (c *IdleTimeoutConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *IdleTimeoutConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

func (c *IdleTimeoutConn) NetConn() net.Conn {
	return c.Conn
}

func GetNetConnFromServerPreAuthConn(conn ssh.ServerPreAuthConn) (net.Conn, error) {
	s := fmt.Sprintf("%#v", conn)
	if !(strings.HasPrefix(s, "&ssh.connection{transport:(*ssh.handshakeTransport)(") &&
		strings.Contains(s, "sshConn:ssh.sshConn{conn:")) {
		return nil, fmt.Errorf("GetNetConnFromServerPreAuthConn: unsupported ssh connection: %s", s)
	}

	data := (*[2]unsafe.Pointer)(unsafe.Pointer(&conn))[1]
	if data == nil {
		return nil, fmt.Errorf("GetNetConnFromServerPreAuthConn: got an nil *ssh.connection data: %s", s)
	}

	// see https://github.com/golang/crypto/blob/master/ssh/connection.go#L103C1-L103C23
	type sshconnection struct {
		transport any
		sshConn   struct {
			conn net.Conn
		}
	}

	return (*sshconnection)(data).sshConn.conn, nil
}

type HTTPFlushWriter struct {
	http.ResponseWriter
	*http.ResponseController
}

func (w HTTPFlushWriter) Write(p []byte) (n int, err error) {
	n, err = w.ResponseWriter.Write(p)
	if err != nil {
		return 0, err
	}
	//nolint:bodyclose
	err = w.ResponseController.Flush()
	if err != nil {
		return 0, err
	}
	return
}

var _ net.Conn = (*HTTPRequestStream)(nil)

type HTTPRequestStream struct {
	io.ReadCloser
	http.ResponseWriter
	*http.ResponseController
	raddr *net.TCPAddr
	laddr *net.TCPAddr
}

func (stream HTTPRequestStream) Write(p []byte) (n int, err error) {
	n, err = stream.ResponseWriter.Write(p)
	if err != nil {
		return 0, err
	}
	//nolint:bodyclose
	err = stream.ResponseController.Flush()
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (stream HTTPRequestStream) RemoteAddr() net.Addr {
	if stream.raddr == nil {
		return &net.TCPAddr{}
	}
	return stream.raddr
}

func (stream HTTPRequestStream) LocalAddr() net.Addr {
	if stream.laddr == nil {
		return &net.TCPAddr{}
	}
	return stream.laddr
}

func (stream HTTPRequestStream) SetDeadline(t time.Time) error {
	return nil
}

func (stream HTTPRequestStream) SetReadDeadline(t time.Time) error {
	return nil
}

func (stream HTTPRequestStream) SetWriteDeadline(t time.Time) error {
	return nil
}

var _ net.Conn = (*QuicStreamConn)(nil)

type QuicStreamConn struct {
	stream *quic.Stream
	conn   *quic.Conn
	idle   time.Duration

	// internal absolute timestamp
	deadline atomic.Int64
}

func (c *QuicStreamConn) Read(b []byte) (int, error) {
	c.touch()
	return c.stream.Read(b)
}

func (c *QuicStreamConn) Write(b []byte) (int, error) {
	c.touch()
	return c.stream.Write(b)
}

func (c *QuicStreamConn) touch() {
	if c.idle <= 0 {
		return
	}
	now := time.Now()
	ts := now.Unix()
	last := c.deadline.Load()
	if ts <= last || !c.deadline.CompareAndSwap(last, ts) {
		return
	}
	_ = c.stream.SetDeadline(now.Add(c.idle))
}

func (c *QuicStreamConn) Close() error {
	c.stream.CancelRead(0)
	return c.stream.Close()
}

func (c *QuicStreamConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *QuicStreamConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *QuicStreamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *QuicStreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *QuicStreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

func (c *QuicStreamConn) QuicConn() *quic.Conn {
	return c.conn
}

type TCPListener struct {
	*net.TCPListener
	KeepAlivePeriod time.Duration
	ReadBufferSize  int
	WriteBufferSize int
	TLSConfig       *tls.Config
	PSK             []byte
	MirrorHeader    bool
}

func (ln TCPListener) Accept() (c net.Conn, err error) {
	tc, err := ln.AcceptTCP()
	if err != nil {
		return
	}
	if ln.KeepAlivePeriod > 0 {
		tc.SetKeepAliveConfig(net.KeepAliveConfig{
			Enable:   true,
			Idle:     ln.KeepAlivePeriod,
			Interval: ln.KeepAlivePeriod,
		})
	}
	if ln.ReadBufferSize > 0 {
		tc.SetReadBuffer(ln.ReadBufferSize)
	}
	if ln.WriteBufferSize > 0 {
		tc.SetWriteBuffer(ln.WriteBufferSize)
	}

	c = tc

	if ln.MirrorHeader {
		c = &MirrorHeaderConn{Conn: c}
	}

	switch {
	case ln.TLSConfig != nil:
		c = tls.Server(c, ln.TLSConfig)
	case len(ln.PSK) > 0:
		sha1sum := sha1.Sum(ln.PSK)
		nonce := binary.LittleEndian.Uint64(sha1sum[:8])
		c = &Chacha20NetConn{
			Conn:   c,
			Writer: must(Chacha20NewStreamCipher(ln.PSK, nonce)),
			Reader: must(Chacha20NewStreamCipher(ln.PSK, nonce)),
		}
	}

	return
}

type MirrorHeaderConn struct {
	net.Conn
	header []byte
}

func (c *MirrorHeaderConn) NetConn() net.Conn {
	return c.Conn
}

func (c *MirrorHeaderConn) Header() []byte {
	return c.header
}

func (c *MirrorHeaderConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if c.header == nil {
		c.header = make([]byte, 0, 1500)
	}
	if err == nil && n > 0 && len(c.header) < 1500 {
		c.header = append(c.header, b[:n]...)
	}

	return
}

var _ net.Listener = (*MemoryListener)(nil)

type MemoryListener struct {
	Address  string
	Listener net.Listener

	once      sync.Once
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	closeErr  error
	done      chan struct{}
	queue     chan net.Conn
	accepts   sync.WaitGroup
	senders   sync.WaitGroup
}

func (ln *MemoryListener) init() {
	ln.done = make(chan struct{})
	ln.queue = make(chan net.Conn, 2048)
	if ln.Listener == nil {
		return
	}
	ln.accepts.Add(1)
	go ln.acceptLoop()
}

func (ln *MemoryListener) acceptLoop() {
	defer ln.accepts.Done()
	for {
		c, err := ln.Listener.Accept()
		if err != nil {
			if c != nil {
				_ = c.Close()
			}
			select {
			case <-ln.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-ln.done:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		select {
		case ln.queue <- c:
		case <-ln.done:
			_ = c.Close()
			return
		}
	}
}

func (ln *MemoryListener) Accept() (net.Conn, error) {
	ln.once.Do(ln.init)
	select {
	case <-ln.done:
		return nil, net.ErrClosed
	case c := <-ln.queue:
		select {
		case <-ln.done:
			_ = c.Close()
			return nil, net.ErrClosed
		default:
			return c, nil
		}
	}
}

func (ln *MemoryListener) Addr() net.Addr {
	if ln.Listener != nil {
		return ln.Listener.Addr()
	}
	addrport, err := netip.ParseAddrPort(ln.Address)
	if err != nil {
		return &net.TCPAddr{}
	}
	return net.TCPAddrFromAddrPort(addrport)
}

func (ln *MemoryListener) Close() error {
	ln.once.Do(ln.init)
	ln.closeOnce.Do(func() {
		ln.mu.Lock()
		ln.closed = true
		close(ln.done)
		ln.mu.Unlock()

		if ln.Listener != nil {
			ln.closeErr = ln.Listener.Close()
		}

		ln.senders.Wait()
		ln.accepts.Wait()

		for {
			select {
			case c := <-ln.queue:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return ln.closeErr
}

func (ln *MemoryListener) SendConn(c net.Conn) error {
	if c == nil {
		return errors.New("memory listener: nil conn")
	}

	ln.once.Do(ln.init)

	ln.mu.Lock()
	if ln.closed {
		ln.mu.Unlock()
		return net.ErrClosed
	}
	ln.senders.Add(1)
	ln.mu.Unlock()
	defer ln.senders.Done()

	select {
	case ln.queue <- c:
		return nil
	case <-ln.done:
		return net.ErrClosed
	}
}

func (ln *MemoryListener) OpenConn() (net.Conn, error) {
	pr1, pw1 := ringbuffer.New(8192).Pipe()
	pr2, pw2 := ringbuffer.New(8192).Pipe()

	addrport, err := netip.ParseAddrPort(ln.Address)
	if err != nil {
		_ = pr1.Close()
		_ = pw1.Close()
		_ = pr2.Close()
		_ = pw2.Close()
		return nil, fmt.Errorf("memory listener: invalid address %q: %w", ln.Address, err)
	}
	addr := net.TCPAddrFromAddrPort(addrport)

	conn1 := &memoryConn{pr1, pw2, addr, addr}
	conn2 := &memoryConn{pr2, pw1, addr, addr}

	if err := ln.SendConn(conn1); err != nil {
		_ = conn1.Close()
		_ = conn2.Close()
		return nil, err
	}

	return conn2, nil
}

var _ net.Conn = (*memoryConn)(nil)

type memoryConn struct {
	reader *ringbuffer.PipeReader
	writer *ringbuffer.PipeWriter
	laddr  net.Addr
	raddr  net.Addr
}

func (mc *memoryConn) Read(p []byte) (n int, err error) {
	return mc.reader.Read(p)
}

func (mc *memoryConn) Write(p []byte) (n int, err error) {
	return mc.writer.Write(p)
}

func (mc *memoryConn) Close() error {
	return cmp.Or(mc.writer.Close(), mc.reader.Close())
}

func (mc *memoryConn) CloseRead() error {
	return mc.reader.Close()
}

func (mc *memoryConn) CloseWrite() error {
	return mc.writer.Close()
}

func (mc *memoryConn) LocalAddr() net.Addr {
	return mc.laddr
}

func (mc *memoryConn) RemoteAddr() net.Addr {
	return mc.raddr
}

// ringbuffer cannot interrupt an in-flight read or write, so memory
// connections are bounded by their owners closing them.
func (mc *memoryConn) SetDeadline(t time.Time) error {
	return nil
}

func (mc *memoryConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (mc *memoryConn) SetWriteDeadline(t time.Time) error {
	return nil
}

type ConnWithData struct {
	net.Conn
	Data []byte
}

func (c *ConnWithData) NetConn() net.Conn {
	return c.Conn
}

func (c *ConnWithData) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *ConnWithData) Read(b []byte) (int, error) {
	if c.Data == nil {
		if c.Conn == nil {
			return 0, io.EOF
		}
		return c.Conn.Read(b)
	}

	n := copy(b, c.Data)
	if n < len(c.Data) {
		c.Data = c.Data[n:]
	} else {
		c.Data = nil
	}

	return n, nil
}

type noReadFrom struct{}

func (noReadFrom) ReadFrom(io.Reader) (int64, error) {
	panic("can't happen")
}

type PreReadConn struct {
	noWriteTo
	noReadFrom
	net.Conn

	rede bool
	data []byte
}

func (c *PreReadConn) NetConn() net.Conn {
	return c.Conn
}

func (c *PreReadConn) Read(b []byte) (int, error) {
	if c.rede {
		if c.data == nil {
			if c.Conn == nil {
				return 0, io.EOF
			}
			return c.Conn.Read(b)
		}
		n := copy(b, c.data)
		if n < len(c.data) {
			c.data = c.data[n:]
		} else {
			c.data = nil
		}
		return n, nil
	} else {
		n, err := c.Conn.Read(b)
		if n > 0 {
			c.data = append(c.data, b[:n]...)
		}
		return n, err
	}
}

func (c *PreReadConn) Rede() {
	c.rede = true
}

func (c *ConnWithData) Write(b []byte) (int, error) {
	if c.Conn == nil {
		return 0, errors.ErrUnsupported
	}
	return c.Conn.Write(b)
}

type ConnWithBuffers struct {
	net.Conn
	Buffers net.Buffers
}

func (c *ConnWithBuffers) Read(b []byte) (int, error) {
	if c.Buffers == nil {
		return c.Conn.Read(b)
	}

	var total int
	for {
		n := copy(b, c.Buffers[0])
		total += n

		if n < len(c.Buffers[0]) {
			// b is full
			c.Buffers[0] = c.Buffers[0][n:]
			break
		}

		c.Buffers = c.Buffers[1:]
		if len(c.Buffers) == 0 {
			c.Buffers = nil
			break
		}

		b = b[n:]
		if len(b) == 0 {
			break
		}
	}

	return total, nil
}

type ConnOps struct {
	TCPConn  *net.TCPConn
	QuicConn *quic.Conn
	sockopt  struct {
		sync.Mutex
		TcpNotsentLowat  atomic.Int64
		TcpMaxPacingRate atomic.Int64
	}
}

func (ci *ConnOps) SetTcpNotsentLowat(n int) error {
	if ci == nil || ci.TCPConn == nil {
		return errors.ErrUnsupported
	}
	if ci.sockopt.TcpNotsentLowat.Load() == int64(n) {
		return nil
	}
	ci.sockopt.Lock()
	defer ci.sockopt.Unlock()
	if ci.sockopt.TcpNotsentLowat.Load() == int64(n) {
		return nil
	}
	if err := ci.setTcpNotsentLowat(n); err != nil {
		return err
	}
	ci.sockopt.TcpNotsentLowat.Store(int64(n))
	return nil
}

func (ci *ConnOps) SetTcpMaxPacingRate(rate int) error {
	if ci == nil || ci.TCPConn == nil {
		return errors.ErrUnsupported
	}
	if ci.sockopt.TcpMaxPacingRate.Load() == int64(rate) {
		return nil
	}
	ci.sockopt.Lock()
	defer ci.sockopt.Unlock()
	if ci.sockopt.TcpMaxPacingRate.Load() == int64(rate) {
		return nil
	}
	if err := ci.setTcpMaxPacingRate(rate); err != nil {
		return err
	}
	ci.sockopt.TcpMaxPacingRate.Store(int64(rate))
	return nil
}

func (ci *ConnOps) SupportTCP() bool {
	return ci != nil && ci.TCPConn != nil
}

func (ci *ConnOps) SupportQUIC() bool {
	return ci != nil && ci.QuicConn != nil
}

func (ci *ConnOps) GetQuicStats() (stats *quic.ConnectionStats, err error) {
	if ci != nil && ci.QuicConn != nil {
		stats = new(ci.QuicConn.ConnectionStats())
	}
	return
}

var _ log.ObjectMarshaler = (HTTPHeaderMarshalLogObject)(nil)
var _ slog.LogValuer = (HTTPHeaderMarshalLogObject)(nil)

type HTTPHeaderMarshalLogObject http.Header

func redactHeader(name, value string) string {
	if value == "" {
		return ""
	}
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Liner-Join-Key":
		return "[redacted]"
	}
	return value
}

func (o HTTPHeaderMarshalLogObject) MarshalObject(e *log.Entry) {
	for key, values := range o {
		for _, value := range values {
			e.Str(key, redactHeader(key, value))
		}
	}
}

func (o HTTPHeaderMarshalLogObject) LogValue() slog.Value {
	h := http.Header(o).Clone()
	for key, values := range h {
		for i, value := range values {
			values[i] = redactHeader(key, value)
		}
	}
	return slog.AnyValue(h)
}

func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return "[redacted]"
	}
	if _, ok := u.User.Password(); ok {
		s = strings.Replace(u.String(), u.User.String()+"@", url.User(u.User.Username()).String()+":[redacted]@", 1)
	}
	if u.RawQuery == "" {
		return s
	}
	// Keep the original order, repeated keys and escaping of unrelated values.
	parts := strings.Split(u.RawQuery, "&")
	for i, part := range parts {
		key, _, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name, _ := url.QueryUnescape(key)
		switch strings.ToLower(name) {
		case "psk", "password", "token", "key":
			parts[i] = key + "=[redacted]"
		}
	}
	return strings.Replace(s, "?"+u.RawQuery, "?"+strings.Join(parts, "&"), 1)
}

// IPRange represents a range of IP addresses
type IPRange struct {
	StartInt uint32
	EndInt   uint32
	StartIP  netip.Addr
	EndIP    netip.Addr
	Length   int
}

// GetIPRange calculates the start IP, end IP, and number of IPs in a CIDR range
func GetIPRange(cidr string) (result IPRange, err error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return IPRange{}, err
	}

	startIP := prefix.Addr()
	startIPBytes := startIP.As4()
	startInt := uint32(startIPBytes[0])<<24 | uint32(startIPBytes[1])<<16 | uint32(startIPBytes[2])<<8 | uint32(startIPBytes[3])
	length := 1 << (32 - prefix.Bits()) // Number of IPs in the CIDR block

	// Calculate the end IP by adding the number of IPs in the range to the start IP
	endInt := startInt + uint32(length-1)
	endIP := netip.AddrFrom4([4]byte{
		byte(endInt >> 24),
		byte(endInt >> 16),
		byte(endInt >> 8),
		byte(endInt),
	})

	result = IPRange{
		StartInt: startInt,
		EndInt:   endInt,
		StartIP:  startIP,
		EndIP:    endIP,
		Length:   length,
	}

	return result, nil
}

func LookupEcdsaCiphers(clientHello *tls.ClientHelloInfo) (bool, uint16) {
	for _, cipher := range clientHello.CipherSuites {
		switch cipher {
		case tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256:
			return true, cipher
		case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
			return false, cipher
		case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA:
			return false, 0
		}
	}
	return false, 0
}

func IsTLSGreaseCode(c uint16) bool {
	return c&0x0f0f == 0x0a0a && c&0xff == c>>8
}

func AppendJA3Fingerprint(dst []byte, version uint16, info *tls.ClientHelloInfo) []byte {
	b := AppendableBytes(dst)

	// version
	b = b.Uint64(uint64(version), 10)

	// ciphers
	i := 0
	for _, c := range info.CipherSuites {
		if IsTLSGreaseCode(c) {
			continue
		}
		if i > 0 {
			b = b.Byte('-')
		}
		b = b.Uint64(uint64(c), 10)
		i++
	}
	b = b.Byte(',')

	i = 0
	for _, c := range info.Extensions {
		if IsTLSGreaseCode(c) || c == 0x0015 {
			continue
		}
		if i > 0 {
			b = b.Byte('-')
		}
		b = b.Uint64(uint64(c), 10)
		i++
	}
	b = b.Byte(',')

	// groups
	i = 0
	for _, c := range info.SupportedCurves {
		if IsTLSGreaseCode(uint16(c)) {
			continue
		}
		if i > 0 {
			b = b.Byte('-')
		}
		b = b.Uint64(uint64(c), 10)
		i++
	}
	b = b.Byte(',')

	// formats
	for i, c := range info.SupportedPoints {
		if i > 0 {
			b = b.Byte('-')
		}
		b = b.Uint64(uint64(c), 10)
	}

	return b
}

func AppendJA4Fingerprint(dst []byte, info *tls.ClientHelloInfo) []byte {
	b := AppendableBytes(dst)

	var version uint16
	for _, v := range info.SupportedVersions {
		if !IsTLSGreaseCode(v) {
			version = v
			break
		}
	}

	ciphers := make([]uint16, 0, 32)
	for _, c := range info.CipherSuites {
		if !IsTLSGreaseCode(c) {
			ciphers = append(ciphers, c)
		}
	}

	extensions, extensionsLength := make([]uint16, 0, 32), 0
	for _, e := range info.Extensions {
		if !IsTLSGreaseCode(e) {
			// now remove SNI and ALPN values
			if e != 0x0000 && e != 0x0010 {
				extensions = append(extensions, e)
			}
			extensionsLength++
		}
	}

	if _, ok := info.Conn.RemoteAddr().(*net.UDPAddr); ok {
		b = b.Byte('q')
	} else {
		b = b.Byte('t')
	}
	switch version {
	case tls.VersionTLS13:
		b = b.Str("13")
	case tls.VersionTLS12:
		b = b.Str("12")
	case tls.VersionTLS11:
		b = b.Str("11")
	case tls.VersionTLS10:
		b = b.Str("10")
	default:
		b = b.Str("00")
	}
	if info.ServerName != "" {
		b = b.Byte('d')
	} else {
		b = b.Byte('i')
	}
	if i := uint64(len(ciphers)); i < 10 {
		b = b.Byte('0').Uint64(i, 10)
	} else {
		b = b.Uint64(min(i, 99), 10)
	}
	if i := uint64(extensionsLength); i < 10 {
		b = b.Byte('0').Uint64(i, 10)
	} else {
		b = b.Uint64(min(i, 99), 10)
	}
	if len(info.SupportedProtos) != 0 && len(info.SupportedProtos[0]) > 0 {
		sp := info.SupportedProtos[0]
		u, v := sp[0], sp[len(sp)-1]
		if (('0' <= u && u <= '9') || ('a' <= u && u <= 'z')) && (('0' <= v && v <= '9') || ('a' <= v && v <= 'z')) {
			b = b.Byte(u).Byte(v)
		} else {
			const hex = "0123456789abcdef"
			b = b.Byte(hex[u>>4]).Byte(hex[v&0x0f])
		}
	} else {
		b = b.Str("00")
	}

	b = b.Byte('_')

	buf := AppendableBytes(make([]byte, 0, 256))

	if len(ciphers) != 0 {
		slices.Sort(ciphers)
		buf = buf[:0]
		for _, c := range ciphers {
			switch {
			case c < 0x10:
				buf = buf.Str("000").Uint64(uint64(c), 16)
			case c < 0x100:
				buf = buf.Str("00").Uint64(uint64(c), 16)
			case c < 0x1000:
				buf = buf.Str("0").Uint64(uint64(c), 16)
			default:
				buf = buf.Uint64(uint64(c), 16)
			}
			buf = buf.Byte(',')
		}
		sum := sha256.Sum256(buf[:len(buf)-1])
		b = b.Hex(sum[:6])
	} else {
		b = b.Str("000000000000")
	}

	b = b.Byte('_')

	if len(extensions) != 0 {
		slices.Sort(extensions)
		buf = buf[:0]
		for _, c := range extensions {
			switch {
			case c < 0x10:
				buf = buf.Str("000").Uint64(uint64(c), 16)
			case c < 0x100:
				buf = buf.Str("00").Uint64(uint64(c), 16)
			case c < 0x1000:
				buf = buf.Str("0").Uint64(uint64(c), 16)
			default:
				buf = buf.Uint64(uint64(c), 16)
			}
			buf = buf.Byte(',')
		}
		if len(info.SignatureSchemes) != 0 {
			buf[len(buf)-1] = '_'
			for _, c := range info.SignatureSchemes {
				switch {
				case IsTLSGreaseCode(uint16(c)):
					continue
				case c < 0x10:
					buf = buf.Str("000").Uint64(uint64(c), 16)
				case c < 0x100:
					buf = buf.Str("00").Uint64(uint64(c), 16)
				case c < 0x1000:
					buf = buf.Str("0").Uint64(uint64(c), 16)
				default:
					buf = buf.Uint64(uint64(c), 16)
				}
				buf = buf.Byte(',')
			}
		}
		sum := sha256.Sum256(buf[:len(buf)-1])
		b = b.Hex(sum[:6])
	} else {
		b = b.Str("000000000000")
	}

	return b
}

func GetPreferedLocalIP(remote string) (netip.Addr, error) {
	conn, err := net.Dial("udp", net.JoinHostPort(remote, "443"))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	return AddrPortFromNetAddr(conn.LocalAddr()).Addr().Unmap(), nil
}

func GetNetInterfaceByLocalIP(ip netip.Addr) (string, error) {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}

	ifis, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifi := range ifis {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if addr, ok := netip.AddrFromSlice(v.IP); ok && addr.Unmap() == ip {
					return ifi.Name, nil
				}
			case *net.IPAddr:
				if addr, ok := netip.AddrFromSlice(v.IP); ok && addr.Unmap() == ip {
					return ifi.Name, nil
				}
			default:
				prefix, err := netip.ParsePrefix(a.String())
				if err == nil && prefix.Addr().Unmap() == ip {
					return ifi.Name, nil
				}
			}
		}
	}
	return "", fmt.Errorf("local interface not found for %s", ip)
}

func AddrPortFromNetAddr(addr net.Addr) (addrport netip.AddrPort) {
	switch v := addr.(type) {
	case *net.TCPAddr:
		addrport = v.AddrPort()
	case *net.UDPAddr:
		addrport = v.AddrPort()
	default:
		addrport, _ = netip.ParseAddrPort(v.String())
	}
	if addr := addrport.Addr(); addr.Is4In6() {
		addrport = netip.AddrPortFrom(addr.Unmap(), addrport.Port())
	}
	return
}

var _ net.Addr = PlainAddr{}

type PlainAddr struct {
	Addr [16]byte
	Port uint16
}

func (addr PlainAddr) AddrPort() netip.AddrPort {
	var ip netip.Addr
	a := (*[2]uint64)((unsafe.Pointer)(&addr))
	// see https://cs.opensource.google/go/go/+/refs/tags/go1.25.0:src/net/netip/netip.go;l=469
	if a[0] == 0 && a[1]>>32 == 0xffff {
		if IsLittleEndian {
			ip = netip.AddrFrom4([4]byte{addr.Addr[11], addr.Addr[10], addr.Addr[9], addr.Addr[8]})
		} else {
			ip = netip.AddrFrom4([4]byte{addr.Addr[12], addr.Addr[13], addr.Addr[14], addr.Addr[15]})
		}
	} else {
		ip = netip.AddrFrom16(addr.Addr)
	}
	return netip.AddrPortFrom(ip, addr.Port)
}

func (addr PlainAddr) AppendTo(b []byte) []byte {
	a := (*[2]uint64)((unsafe.Pointer)(&addr))
	// see https://cs.opensource.google/go/go/+/refs/tags/go1.25.0:src/net/netip/netip.go;l=469
	if a[0] == 0 && a[1]>>32 == 0xffff {
		b = strconv.AppendUint(b, uint64(addr.Addr[11]), 10)
		b = append(b, '.')
		b = strconv.AppendUint(b, uint64(addr.Addr[10]), 10)
		b = append(b, '.')
		b = strconv.AppendUint(b, uint64(addr.Addr[9]), 10)
		b = append(b, '.')
		b = strconv.AppendUint(b, uint64(addr.Addr[8]), 10)
		b = append(b, ':')
		b = strconv.AppendUint(b, uint64(addr.Port), 10)
	} else {
		b = append(b, '[')
		b = netip.AddrFrom16(addr.Addr).AppendTo(b)
		b = append(b, ']', ':')
		b = strconv.AppendUint(b, uint64(addr.Port), 10)
	}
	return b
}

func (addr PlainAddr) String() string {
	return string(addr.AppendTo(make([]byte, 0, 48)))
}

func (addr PlainAddr) Network() string {
	return ""
}

func PlainAddrFromAddrPort(addrport netip.AddrPort) (addr PlainAddr) {
	addr.Addr = *(*[16]byte)((unsafe.Pointer)(&addrport))
	addr.Port = addrport.Port()
	return
}

func PlainAddrFromTCPAddr(na *net.TCPAddr) (addr PlainAddr) {
	ip, _ := netip.AddrFromSlice(na.IP)
	addr.Addr = *(*[16]byte)((unsafe.Pointer)(&ip))
	addr.Port = uint16(na.Port)
	return
}

func PlainAddrFromUDPAddr(na *net.UDPAddr) (addr PlainAddr) {
	ip, _ := netip.AddrFromSlice(na.IP)
	addr.Addr = *(*[16]byte)((unsafe.Pointer)(&ip))
	addr.Port = uint16(na.Port)
	return
}

func PlainAddrFromNetAddr(na net.Addr) (addr PlainAddr) {
	switch v := na.(type) {
	case *net.TCPAddr:
		addr = PlainAddrFromTCPAddr(v)
	case *net.UDPAddr:
		addr = PlainAddrFromUDPAddr(v)
	case PlainAddr:
		addr = v
	default:
		addr = PlainAddrFromAddrPort(netip.MustParseAddrPort(v.String()))
	}
	return
}

// see https://en.wikipedia.org/wiki/Reserved_IP_addresses
func IsReservedIP(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	switch b[0] {
	case 0:
		return true
	case 10:
		return true
	case 100:
		return b[1] >= 64 && b[1] <= 127
	case 127:
		return true
	case 169:
		return b[1] == 254
	case 172:
		return b[1] >= 16 && b[1] <= 31
	case 192:
		switch b[1] {
		case 0:
			switch b[2] {
			case 0, 2:
				return true
			}
		case 18, 19:
			return true
		case 88:
			return b[2] == 99
		case 168:
			return true
		}
	case 198:
		switch b[1] {
		case 18, 19:
			return true
		case 51:
			return b[2] == 100
		}
	case 203:
		return b[1] == 0 && b[2] == 113
	case 224:
		return true
	case 240:
		return true
	}
	return false
}

// see https://www.cloudflare.com/ips/
func IsCloudflareIP(ip netip.Addr) bool {
	ip = ip.Unmap()

	if ip.Is4() {
		b := ip.As4()
		switch b[0] {
		case 103:
			switch b[1] {
			case 21:
				return b[2] >= 244 && b[2] <= 247
			case 22:
				return b[2] >= 200 && b[2] <= 203
			case 31:
				return b[2] >= 4 && b[2] <= 7
			}
		case 104:
			return b[1] >= 16 && b[1] <= 27
		case 108:
			return b[1] == 162 && b[2] >= 192
		case 131:
			return b[1] == 0 && b[2] >= 72 && b[2] <= 75
		case 141:
			return b[1] == 101 && b[2] >= 64 && b[2] <= 127
		case 162:
			return b[1] >= 158 && b[1] <= 159
		case 172:
			return b[1] >= 64 && b[1] <= 71
		case 173:
			return b[1] == 245 && b[2] >= 48 && b[2] <= 63
		case 188:
			return b[1] == 114 && b[2] >= 96 && b[2] <= 111
		case 190:
			return b[1] == 93 && b[2] >= 240
		case 197:
			return b[1] == 234 && b[2] >= 240 && b[2] <= 243
		case 198:
			return b[1] == 41 && b[2] >= 128
		}
		return false
	}

	if !ip.Is6() {
		return false
	}

	b := ip.As16()
	prefix32 := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	switch prefix32 {
	case 0x2400cb00,
		0x26064700,
		0x2803f800,
		0x2405b500,
		0x24058100,
		0x2c0ff248:
		return true
	}

	if prefix32>>3 == 0x2a0698c0>>3 {
		// slow path
		return true
	}

	return false
}

func IsBogusChinaIP(ip netip.Addr) (ok bool) {
	if ip.Is6() {
		return false
	}

	ip4 := ip.As4()
	n := ((uint(ip4[0])<<8+uint(ip4[1]))<<8+uint(ip4[2]))<<8 + uint(ip4[3])

	_, ok = bogusChinaIP[n]
	return
}

var bogusChinaIP = map[uint]bool{
	((10<<8+10)<<8+10)<<8 + 10:     true,
	((101<<8+226)<<8+10)<<8 + 8:    true,
	((104<<8+239)<<8+213)<<8 + 7:   true,
	((110<<8+249)<<8+209)<<8 + 42:  true,
	((111<<8+11)<<8+208)<<8 + 2:    true,
	((111<<8+175)<<8+221)<<8 + 58:  true,
	((112<<8+132)<<8+230)<<8 + 179: true,
	((113<<8+11)<<8+194)<<8 + 190:  true,
	((113<<8+12)<<8+83)<<8 + 4:     true,
	((113<<8+12)<<8+83)<<8 + 5:     true,
	((114<<8+112)<<8+163)<<8 + 232: true,
	((114<<8+112)<<8+163)<<8 + 254: true,
	((120<<8+192)<<8+83)<<8 + 163:  true,
	((120<<8+209)<<8+138)<<8 + 64:  true,
	((123<<8+125)<<8+81)<<8 + 12:   true,
	((123<<8+126)<<8+249)<<8 + 238: true,
	((123<<8+129)<<8+254)<<8 + 11:  true,
	((123<<8+129)<<8+254)<<8 + 12:  true,
	((123<<8+129)<<8+254)<<8 + 13:  true,
	((123<<8+129)<<8+254)<<8 + 14:  true,
	((123<<8+129)<<8+254)<<8 + 15:  true,
	((123<<8+129)<<8+254)<<8 + 16:  true,
	((123<<8+129)<<8+254)<<8 + 17:  true,
	((123<<8+129)<<8+254)<<8 + 18:  true,
	((123<<8+129)<<8+254)<<8 + 19:  true,
	((124<<8+232)<<8+132)<<8 + 94:  true,
	((125<<8+211)<<8+213)<<8 + 130: true,
	((125<<8+211)<<8+213)<<8 + 131: true,
	((125<<8+211)<<8+213)<<8 + 132: true,
	((125<<8+211)<<8+213)<<8 + 133: true,
	((125<<8+211)<<8+213)<<8 + 134: true,
	((125<<8+76)<<8+239)<<8 + 244:  true,
	((125<<8+76)<<8+239)<<8 + 245:  true,
	((127<<8+0)<<8+0)<<8 + 2:       true,
	((180<<8+153)<<8+103)<<8 + 224: true,
	((180<<8+168)<<8+41)<<8 + 175:  true,
	((183<<8+207)<<8+232)<<8 + 253: true,
	((183<<8+221)<<8+242)<<8 + 172: true,
	((183<<8+221)<<8+250)<<8 + 11:  true,
	((183<<8+224)<<8+40)<<8 + 24:   true,
	((198<<8+105)<<8+254)<<8 + 11:  true,
	((202<<8+100)<<8+220)<<8 + 54:  true,
	((202<<8+100)<<8+68)<<8 + 117:  true,
	((202<<8+102)<<8+110)<<8 + 203: true,
	((202<<8+102)<<8+110)<<8 + 204: true,
	((202<<8+102)<<8+110)<<8 + 205: true,
	((202<<8+106)<<8+1)<<8 + 2:     true,
	((202<<8+106)<<8+199)<<8 + 34:  true,
	((202<<8+106)<<8+199)<<8 + 35:  true,
	((202<<8+106)<<8+199)<<8 + 36:  true,
	((202<<8+106)<<8+199)<<8 + 37:  true,
	((202<<8+106)<<8+199)<<8 + 38:  true,
	((202<<8+98)<<8+24)<<8 + 121:   true,
	((202<<8+98)<<8+24)<<8 + 122:   true,
	((202<<8+98)<<8+24)<<8 + 123:   true,
	((202<<8+98)<<8+24)<<8 + 124:   true,
	((202<<8+98)<<8+24)<<8 + 125:   true,
	((202<<8+99)<<8+254)<<8 + 230:  true,
	((202<<8+99)<<8+254)<<8 + 231:  true,
	((202<<8+99)<<8+254)<<8 + 232:  true,
	((211<<8+136)<<8+113)<<8 + 1:   true,
	((211<<8+137)<<8+130)<<8 + 101: true,
	((211<<8+138)<<8+102)<<8 + 198: true,
	((211<<8+138)<<8+34)<<8 + 204:  true,
	((211<<8+138)<<8+74)<<8 + 132:  true,
	((211<<8+139)<<8+136)<<8 + 73:  true,
	((211<<8+94)<<8+66)<<8 + 147:   true,
	((211<<8+98)<<8+70)<<8 + 195:   true,
	((211<<8+98)<<8+70)<<8 + 226:   true,
	((211<<8+98)<<8+70)<<8 + 227:   true,
	((211<<8+98)<<8+71)<<8 + 195:   true,
	((218<<8+28)<<8+144)<<8 + 36:   true,
	((218<<8+28)<<8+144)<<8 + 37:   true,
	((218<<8+28)<<8+144)<<8 + 38:   true,
	((218<<8+28)<<8+144)<<8 + 39:   true,
	((218<<8+28)<<8+144)<<8 + 40:   true,
	((218<<8+28)<<8+144)<<8 + 41:   true,
	((218<<8+28)<<8+144)<<8 + 42:   true,
	((218<<8+30)<<8+64)<<8 + 194:   true,
	((218<<8+68)<<8+250)<<8 + 117:  true,
	((218<<8+68)<<8+250)<<8 + 118:  true,
	((218<<8+68)<<8+250)<<8 + 119:  true,
	((218<<8+68)<<8+250)<<8 + 120:  true,
	((218<<8+68)<<8+250)<<8 + 121:  true,
	((218<<8+93)<<8+250)<<8 + 18:   true,
	((219<<8+146)<<8+13)<<8 + 36:   true,
	((220<<8+165)<<8+8)<<8 + 172:   true,
	((220<<8+165)<<8+8)<<8 + 174:   true,
	((220<<8+250)<<8+64)<<8 + 18:   true,
	((220<<8+250)<<8+64)<<8 + 19:   true,
	((220<<8+250)<<8+64)<<8 + 20:   true,
	((220<<8+250)<<8+64)<<8 + 21:   true,
	((220<<8+250)<<8+64)<<8 + 22:   true,
	((220<<8+250)<<8+64)<<8 + 225:  true,
	((220<<8+250)<<8+64)<<8 + 226:  true,
	((220<<8+250)<<8+64)<<8 + 227:  true,
	((220<<8+250)<<8+64)<<8 + 228:  true,
	((220<<8+250)<<8+64)<<8 + 23:   true,
	((220<<8+250)<<8+64)<<8 + 24:   true,
	((220<<8+250)<<8+64)<<8 + 25:   true,
	((220<<8+250)<<8+64)<<8 + 26:   true,
	((220<<8+250)<<8+64)<<8 + 27:   true,
	((220<<8+250)<<8+64)<<8 + 28:   true,
	((220<<8+250)<<8+64)<<8 + 29:   true,
	((220<<8+250)<<8+64)<<8 + 30:   true,
	((221<<8+179)<<8+46)<<8 + 190:  true,
	((221<<8+179)<<8+46)<<8 + 194:  true,
	((221<<8+192)<<8+153)<<8 + 41:  true,
	((221<<8+192)<<8+153)<<8 + 42:  true,
	((221<<8+192)<<8+153)<<8 + 43:  true,
	((221<<8+192)<<8+153)<<8 + 44:  true,
	((221<<8+192)<<8+153)<<8 + 45:  true,
	((221<<8+192)<<8+153)<<8 + 46:  true,
	((221<<8+192)<<8+153)<<8 + 49:  true,
	((221<<8+204)<<8+244)<<8 + 36:  true,
	((221<<8+204)<<8+244)<<8 + 37:  true,
	((221<<8+204)<<8+244)<<8 + 38:  true,
	((221<<8+204)<<8+244)<<8 + 39:  true,
	((221<<8+204)<<8+244)<<8 + 40:  true,
	((221<<8+204)<<8+244)<<8 + 41:  true,
	((221<<8+8)<<8+69)<<8 + 27:     true,
	((222<<8+221)<<8+5)<<8 + 204:   true,
	((222<<8+221)<<8+5)<<8 + 252:   true,
	((222<<8+221)<<8+5)<<8 + 253:   true,
	((223<<8+82)<<8+248)<<8 + 117:  true,
	((243<<8+185)<<8+187)<<8 + 3:   true,
	((243<<8+185)<<8+187)<<8 + 30:  true,
	((243<<8+185)<<8+187)<<8 + 39:  true,
	((249<<8+129)<<8+46)<<8 + 48:   true,
	((253<<8+157)<<8+14)<<8 + 165:  true,
	((255<<8+255)<<8+255)<<8 + 255: true,
	((42<<8+123)<<8+125)<<8 + 237:  true,
	((60<<8+19)<<8+29)<<8 + 21:     true,
	((60<<8+19)<<8+29)<<8 + 22:     true,
	((60<<8+19)<<8+29)<<8 + 23:     true,
	((60<<8+19)<<8+29)<<8 + 24:     true,
	((60<<8+19)<<8+29)<<8 + 25:     true,
	((60<<8+19)<<8+29)<<8 + 26:     true,
	((60<<8+19)<<8+29)<<8 + 27:     true,
	((60<<8+191)<<8+124)<<8 + 236:  true,
	((60<<8+191)<<8+124)<<8 + 252:  true,
	((61<<8+131)<<8+208)<<8 + 210:  true,
	((61<<8+131)<<8+208)<<8 + 211:  true,
	((61<<8+139)<<8+8)<<8 + 101:    true,
	((61<<8+139)<<8+8)<<8 + 102:    true,
	((61<<8+139)<<8+8)<<8 + 103:    true,
	((61<<8+139)<<8+8)<<8 + 104:    true,
	((61<<8+183)<<8+1)<<8 + 186:    true,
	((61<<8+191)<<8+206)<<8 + 4:    true,
	((61<<8+54)<<8+28)<<8 + 6:      true,
}

type readFileStatusError struct {
	code   int
	status string
}

func (e readFileStatusError) Error() string {
	return "unexpected http status: " + e.status
}

func ReadFile(s string) ([]byte, error) {
	if s == "-" {
		return io.ReadAll(os.Stdin)
	}

	if runtime.GOOS == "windows" && len(s) > 3 &&
		(('c' <= s[0] && s[0] <= 'z') || ('C' <= s[0] && s[0] <= 'Z')) && s[1] == ':' && (s[2] == '/' || s[2] == '\\') {
		return os.ReadFile(s)
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}

	switch u.Scheme {
	case "":
		return os.ReadFile(s)
	case "http", "https":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s, nil)
		if err != nil {
			return nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusBadRequest {
			return nil, readFileStatusError{resp.StatusCode, resp.Status}
		}
		return io.ReadAll(resp.Body)
	}

	return nil, errors.New("unsupported url: " + s)
}

func SetHTTP2ResponseWriterSentHeader(rw http.ResponseWriter, sent bool) error {
	if rw == nil {
		return errors.New("SetHTTP2ResponseWriterSentHeader got an empty http.ResponseWriter interface")
	}

	data := (*[2]unsafe.Pointer)(unsafe.Pointer(&rw))[1]
	if data == nil {
		return errors.New("SetHTTP2ResponseWriterSentHeader got an empty http.ResponseWriter data")
	}

	type responseWriter struct {
		rws *struct {
			stream        uintptr
			req           *http.Request
			conn          uintptr
			bw            *bufio.Writer // writing to a chunkWriter{this *responseWriterState}
			handlerHeader http.Header   // nil until called
			snapHeader    http.Header   // snapshot of handlerHeader at WriteHeader time
			trailers      []string      // set in writeChunk
			status        int           // status code passed to WriteHeader
			wroteHeader   bool          // WriteHeader called (explicitly or implicitly). Not necessarily sent to user yet.
			sentHeader    bool          // have we sent the header frame?
			handlerDone   bool          // handler has finished
		}
	}

	(*responseWriter)(data).rws.wroteHeader = sent
	(*responseWriter)(data).rws.sentHeader = sent
	(*responseWriter)(data).rws.handlerDone = !sent

	return nil
}

func ParseXML(r io.Reader) (map[string]any, error) {
	decoder := xml.NewDecoder(r)

	var stack []map[string]any
	var current map[string]any
	var root map[string]any

	for {
		tok, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		switch t := tok.(type) {

		case xml.StartElement:
			node := make(map[string]any)

			// attributes
			for _, attr := range t.Attr {
				node["@"+attr.Name.Local] = attr.Value
			}

			if current != nil {
				stack = append(stack, current)

				if existing, ok := current[t.Name.Local]; ok {
					switch v := existing.(type) {
					case []any:
						current[t.Name.Local] = append(v, node)
					default:
						current[t.Name.Local] = []any{v, node}
					}
				} else {
					current[t.Name.Local] = node
				}
			} else {
				// root node
				root = map[string]any{
					t.Name.Local: node,
				}
			}

			current = node

		case xml.EndElement:
			if len(stack) > 0 {
				current = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
			}

		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text != "" && current != nil {
				// merge text
				if old, ok := current["#text"]; ok {
					current["#text"] = old.(string) + text
				} else {
					current["#text"] = text
				}
			}
		}
	}

	return root, nil
}

func GetOCSPStaple(ctx context.Context, transport http.RoundTripper, cert *x509.Certificate) ([]byte, error) {
	if cert == nil {
		return nil, errors.New("null x509 certificate")
	}

	if len(cert.OCSPServer) == 0 {
		return nil, errors.New("no ocsp server in certificate")
	}

	if len(cert.IssuingCertificateURL) == 0 {
		return nil, errors.New("no url to issuing certificate")
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cert.IssuingCertificateURL[0], nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("getting issuer certificate: %w", err)
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, fmt.Errorf("reading issuer certificate: %w", err)
	}

	issuer, err := x509.ParseCertificate(b)
	if err != nil {
		return nil, fmt.Errorf("parsing issuer certificate: %w", err)
	}

	b, err = ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		return nil, err
	}
	r := bytes.NewReader(b)

	resp, err = http.Post(cert.OCSPServer[0], "text/ocsp", r)
	if resp != nil {
		defer resp.Body.Close()
	}

	if err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if _, err := ocsp.ParseResponse(raw, issuer); err != nil {
		return nil, err
	}

	return raw, nil
}

// WildcardMatch from https://github.com/IGLOU-EU/go-wildcard
func WildcardMatch(pattern, s string) bool {
	if pattern == "" {
		return s == pattern
	}
	if pattern == "*" || s == pattern {
		return true
	}

	var lastErotemeByte byte
	var patternIndex, sIndex, lastStar, lastEroteme int
	patternLen := len(pattern)
	sLen := len(s)
	star := -1
	eroteme := -1

Loop:
	if sIndex >= sLen {
		goto checkPattern
	}

	if patternIndex >= patternLen {
		if star != -1 {
			patternIndex = star + 1
			lastStar++
			sIndex = lastStar
			goto Loop
		}
		return false
	}
	switch pattern[patternIndex] {
	case '.':
		// It matches any single character. So, we don't need to check anything.
	case '?':
		// '?' matches one character. Store its position and match exactly one character in the string.
		eroteme = patternIndex
		lastEroteme = sIndex
		lastErotemeByte = s[sIndex]
	case '*':
		// '*' matches zero or more characters. Store its position and increment the pattern index.
		star = patternIndex
		lastStar = sIndex
		patternIndex++
		goto Loop
	default:
		// If the characters don't match, check if there was a previous '?' or '*' to backtrack.
		if pattern[patternIndex] != s[sIndex] {
			if eroteme != -1 {
				patternIndex = eroteme + 1
				sIndex = lastEroteme
				eroteme = -1
				goto Loop
			}

			if star != -1 {
				patternIndex = star + 1
				lastStar++
				sIndex = lastStar
				goto Loop
			}

			return false
		}

		// If the characters match, check if it was not the same to validate the eroteme.
		if eroteme != -1 && lastErotemeByte != s[sIndex] {
			eroteme = -1
		}
	}

	patternIndex++
	sIndex++
	goto Loop

	// Check if the remaining pattern characters are '*' or '?', which can match the end of the string.
checkPattern:
	if patternIndex < patternLen {
		switch pattern[patternIndex] {
		case '*':
			patternIndex++
			goto checkPattern
		case '?':
			if sIndex >= sLen {
				sIndex--
			}
			patternIndex++
			goto checkPattern
		}
	}

	return patternIndex == patternLen
}

type SlogWriter struct {
	Logger *slog.Logger
}

func (w SlogWriter) Write(b []byte) (int, error) {
	if w.Logger != nil {
		w.Logger.Info(b2s(b))
	}
	return len(b), nil
}

type FileLoader[T any] struct {
	mtime int64
	ptr   unsafe.Pointer
	once  sync.Once

	Filename     string
	Unmarshal    func([]byte, any) error
	PollDuration time.Duration
	Logger       *slog.Logger
}

func (f *FileLoader[T]) load() {
	if f.Unmarshal == nil {
		if f.Logger != nil {
			f.Logger.Error("FileLoader: empty unmarshal", "filename", f.Filename)
		}
		return
	}
	data, err := os.ReadFile(f.Filename)
	if err != nil {
		if f.Logger != nil {
			f.Logger.Error("FileLoader: read file failed", "filename", f.Filename, "error", err)
		}
		return
	}
	v := new(T)
	err = f.Unmarshal(data, v)
	if err != nil {
		if f.Logger != nil {
			f.Logger.Error("FileLoader: unmarshal data failed", "filename", f.Filename, "error", err)
		}
		return
	}
	atomic.StorePointer(&f.ptr, (unsafe.Pointer)(v))
}

func (f *FileLoader[T]) Load() *T {
	f.once.Do(func() {
		f.load()
		go func() {
			dur := f.PollDuration
			if dur == 0 {
				dur = time.Minute
			}
			for range time.Tick(dur) {
				fi, err := os.Stat(f.Filename)
				if err != nil {
					if f.Logger != nil {
						f.Logger.Error("FileLoader: stat file error", "filename", f.Filename, "error", err)
					}
					continue
				}
				mtime := fi.ModTime().Unix()
				if mtime != atomic.SwapInt64(&f.mtime, mtime) {
					f.load()
				}
			}
		}()
	})

	return (*T)(atomic.LoadPointer(&f.ptr))
}

type CachingMap[K comparable, V any] struct {
	// double buffering mechanism
	index int64
	maps  [2]map[K]V

	// write queue
	queue chan struct {
		key   K
		value V
	}

	getter   func(K) (V, error)
	maxsize  int
	duration time.Duration
}

func NewCachingMap[K comparable, V any](getter func(K) (V, error), maxsize int, duration time.Duration) *CachingMap[K, V] {
	cm := &CachingMap[K, V]{
		index: 0,
		maps: [2]map[K]V{
			make(map[K]V),
			make(map[K]V),
		},
		queue: make(chan struct {
			key   K
			value V
		}, 1024),
		getter:   getter,
		maxsize:  maxsize,
		duration: duration,
	}
	go func(cm *CachingMap[K, V]) {
		duration := cm.duration
		if duration == 0 {
			duration = time.Minute
		}
		ticker := time.NewTicker(duration)
		for {
			select {
			case kv := <-cm.queue:
				cm.maps[(atomic.LoadInt64(&cm.index)+1)%2][kv.key] = kv.value
			case <-ticker.C:
				atomic.StoreInt64(&cm.index, (atomic.LoadInt64(&cm.index)+1)%2)
				if m := cm.maps[(atomic.LoadInt64(&cm.index)+1)%2]; maxsize <= 0 || len(m) <= maxsize {
					maps.Copy(m, cm.maps[atomic.LoadInt64(&cm.index)])
				} else {
					cm.maps[(atomic.LoadInt64(&cm.index)+1)%2] = make(map[K]V)
				}
			}
		}
	}(cm)
	return cm
}

func (cm *CachingMap[K, V]) Get(key K) (value V, ok bool, err error) {
	// fast path, lock-free
	value, ok = cm.maps[atomic.LoadInt64(&cm.index)][key]
	if ok {
		return
	}

	// slow path
	value, err = cm.getter(key)
	if err == nil {
		cm.queue <- struct {
			key   K
			value V
		}{key, value}
	}

	return
}

func GetMaxProcsFromCgroupV2() int {
	data, err := os.ReadFile("/sys/fs/cgroup/cpu.max")
	if err != nil {
		return 0
	}

	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] == "max" {
		return 0
	}

	quota, err1 := strconv.Atoi(fields[0])
	period, err2 := strconv.Atoi(fields[1])

	if err1 != nil || err2 != nil || period <= 0 {
		return 0
	}

	n := (quota + period - 1) / period

	return n
}
