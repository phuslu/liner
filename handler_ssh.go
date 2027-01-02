package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/template"
	"time"

	"github.com/google/shlex"
	"github.com/libp2p/go-yamux/v5"
	"github.com/phuslu/gosh"
	"github.com/phuslu/log"
	"github.com/phuslu/pamtester"
	"github.com/phuslu/pty"
	"github.com/pkg/sftp"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/ssh"
)

type SshHandler struct {
	Config        SshConfig
	Logger        log.Logger
	DataLogger    log.Logger
	Functions     *Functions
	MemoryDialers *MemoryDialers
	LocalDialer   Dialer

	sshConfig   *ssh.ServerConfig
	userchecker AuthUserChecker
	keyloader   *FileLoader[[]string]
	shellPath   string
	envTemplate *template.Template
	envFileText string
	envFileTmpl *template.Template
	acceptEnv   []string
	runAsUser   *user.User
	runAsAttr   *syscall.SysProcAttr
	sftpServer  string
	closed      atomic.Bool

	listenerMu sync.Mutex
	listener   net.Listener
}

// defaultAcceptEnv mirrors common OpenSSH deployments: locale and
// terminal capability hints are safe to accept; anything that can
// influence command execution (PATH, LD_PRELOAD, EDITOR, ...) is not.
const defaultAcceptEnv = "LANG LANGUAGE LC_* TERM COLORTERM TERM_PROGRAM TERM_PROGRAM_VERSION"

func parseAcceptEnv(spec string) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		return strings.Fields(defaultAcceptEnv), nil
	}
	patterns := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ','
	})
	for _, pattern := range patterns {
		if _, err := path.Match(pattern, ""); err != nil {
			return nil, fmt.Errorf("invalid accept_env pattern %q: %w", pattern, err)
		}
	}
	return patterns, nil
}

func (h *SshHandler) acceptEnvKey(key string) bool {
	if key == "" || strings.ContainsAny(key, "=\x00") {
		return false
	}
	for _, pattern := range h.acceptEnv {
		if ok, _ := path.Match(pattern, key); ok {
			return true
		}
	}
	return false
}

func (h *SshHandler) Load(ctx context.Context) error {
	if len(h.Config.Listen) != 1 {
		return fmt.Errorf("invalid ssh listen: %v", h.Config.Listen)
	}
	if v := h.Config.ServerVersion; v != "" && (!strings.HasPrefix(v, "SSH-2.0-") || strings.ContainsAny(v, "\r\n")) {
		return fmt.Errorf("invalid ssh server_version %q: must start with SSH-2.0- and contain no CR/LF", v)
	}

	var sshSigner ssh.Signer
	if hostKey := os.ExpandEnv(h.Config.HostKey); hostKey != "" {
		key, err := os.ReadFile(hostKey)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("failed to load private key (%s): %w", hostKey, err)
			}
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return fmt.Errorf("failed to generate ed25519 key: %w", err)
			}
			data, err := ssh.MarshalPrivateKey(priv, "")
			if err != nil {
				return fmt.Errorf("failed to marshal ed25519 key: %w", err)
			}
			key = pem.EncodeToMemory(data)
			err = os.WriteFile(hostKey, key, 0600)
			if err != nil {
				return fmt.Errorf("failed to write ed25519 key: %w", err)
			}
		}
		sshSigner, err = ssh.ParsePrivateKey(key)
		if err != nil {
			return fmt.Errorf("failed to parse private key; %w", err)
		}
	} else {
		h.Logger.Warn().Strs("ssh_listens", h.Config.Listen).Msg("host_key is not configured, generating ssh key.")
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("failed to generate ed25519 key: %w", err)
		}
		sshSigner, err = ssh.NewSignerFromKey(key)
		if err != nil {
			return fmt.Errorf("failed to create ssh private key: %w", err)
		}
	}

	h.sshConfig = &ssh.ServerConfig{
		MaxAuthTries:  3,
		ServerVersion: cmp.Or(h.Config.ServerVersion, fmt.Sprintf("SSH-2.0-liner-%s", version)),
		Config: ssh.Config{
			KeyExchanges: []string{
				ssh.KeyExchangeMLKEM768X25519,
				ssh.KeyExchangeECDHP384,
				ssh.KeyExchangeECDHP521,
			},
			Ciphers: []string{
				ssh.CipherAES256GCM,
				ssh.CipherAES128GCM,
				ssh.CipherAES256CTR,
				ssh.CipherAES128CTR,
			},
			MACs: []string{
				ssh.HMACSHA512ETM,
				ssh.HMACSHA256ETM,
				ssh.HMACSHA256,
			},
		},
		PreAuthConnCallback: func(conn ssh.ServerPreAuthConn) {
			bannerData := h.Config.BannerFile
			if file := h.Config.BannerFile; file != "" && !strings.ContainsAny(file, "{} \n") {
				data, err := os.ReadFile(file)
				if os.IsNotExist(err) {
					data, err = os.ReadFile("/etc/issue.net")
				}
				if err == nil {
					bannerData = string(data)
				}
			}
			if strings.Contains(bannerData, "{{") {
				if banner, err := h.Functions.ParseTemplate("ssh_banner", bannerData); err == nil {
					var sb strings.Builder
					nc, err := GetNetConnFromServerPreAuthConn(conn)
					if err != nil {
						h.Logger.Error().Err(err).Strs("ssh_listens", h.Config.Listen).Msg("cannot get net.Conn from the incoming ssh.ServerPreAuthConn")
					} else {
						h.Logger.Info().Strs("ssh_listens", h.Config.Listen).Type("net_conn_type", nc).NetAddr("net_conn_addr", nc.RemoteAddr()).Msg("get net.Conn from the incoming ssh.ServerPreAuthConn")
					}
					getrtt := func(conn net.Conn) func() (time.Duration, error) {
						return func() (time.Duration, error) {
							switch c := conn.(type) {
							case *QuicStreamConn:
								return c.QuicConn().ConnectionStats().SmoothedRTT, nil
							case *yamux.Stream:
								return c.Session().RTT(), nil
							}
							for {
								c, ok := conn.(interface {
									NetConn() net.Conn
								})
								if !ok {
									break
								}
								conn = c.NetConn()
							}
							if qc, ok := conn.(interface {
								QuicConn() *quic.Conn
							}); ok {
								return qc.QuicConn().ConnectionStats().SmoothedRTT, nil
							}
							if tc, ok := conn.(*net.TCPConn); ok {
								if tcpinfo, err := (&ConnOps{TCPConn: tc}).GetTcpInfo(); err == nil && tcpinfo != nil {
									return tcpinfo.RTT(), nil
								}
							}
							return 0, nil
						}
					}
					if obfuscated {
						err = banner.Execute(&sb, map[string]any{
							"User":          conn.User(),
							"SessionID":     string(conn.SessionID()),
							"ClientVersion": string(conn.ClientVersion()),
							"ServerVersion": string(conn.ServerVersion()),
							"RemoteAddr":    conn.RemoteAddr().String(),
							"LocalAddr":     conn.LocalAddr().String(),
							"RTT":           getrtt(nc),
						})
					} else {
						err = banner.Execute(&sb, struct {
							User          string
							SessionID     string
							ClientVersion string
							ServerVersion string
							RemoteAddr    string
							LocalAddr     string
							RTT           func() (time.Duration, error)
						}{
							User:          conn.User(),
							SessionID:     string(conn.SessionID()),
							ClientVersion: string(conn.ClientVersion()),
							ServerVersion: string(conn.ServerVersion()),
							RemoteAddr:    conn.RemoteAddr().String(),
							LocalAddr:     conn.LocalAddr().String(),
							RTT:           getrtt(nc),
						})
					}
					if err != nil {
						h.Logger.Error().Err(err).Strs("ssh_listens", h.Config.Listen).NetAddr("net_conn_addr", nc.RemoteAddr()).Str("ssh_banner_file", h.Config.BannerFile).Msg("motd eval template error")
					}
					err = conn.SendAuthBanner(sb.String())
					if err != nil {
						h.Logger.Error().Err(err).Strs("ssh_listens", h.Config.Listen).NetAddr("net_conn_addr", nc.RemoteAddr()).Str("ssh_banner_file", h.Config.BannerFile).Msg("motd send auth banner error")
					}
				}
			} else {
				_ = conn.SendAuthBanner(bannerData)
			}
		},
	}
	h.sshConfig.AddHostKey(sshSigner)

	if h.Config.AuthPam && h.Config.AuthTable != "" {
		return fmt.Errorf("auth_pam and auth_table cannot be configured together")
	}
	if h.Config.AuthTable == "" && h.Config.AuthorizedKeys == "" && !h.Config.AuthPam {
		return fmt.Errorf("no ssh authentication method configured: set auth_table, authorized_keys or auth_pam")
	}

	if h.Config.AuthTable != "" {
		if table := os.ExpandEnv(h.Config.AuthTable); table != "" {
			loader := NewAuthUserLoaderFromTable(table)
			records, err := loader.LoadAuthUsers(ctx)
			if err != nil {
				h.Logger.Fatal().Err(err).Strs("ssh_listens", h.Config.Listen).Str("auth_table", table).Msg("load auth_table failed")
			}
			h.Logger.Info().Strs("ssh_listens", h.Config.Listen).Str("auth_table", table).Int("auth_table_size", len(records)).Msg("load auth_table ok")
			h.userchecker = &AuthUserLoadChecker{loader}
		}

		h.sshConfig.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			user := AuthUserInfo{
				Username: c.User(),
				Password: string(pass),
			}
			err := h.userchecker.CheckAuthUser(ctx, &user)
			if allow := user.Attrs["allow_ssh"]; allow != "" {
				switch allow {
				case "0":
					err = fmt.Errorf("wrong permission, allow_ssh is %s: %v", allow, user.Username)
				}
			}
			if err != nil {
				return nil, err
			}
			return nil, nil
		}
	}

	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.Config.AuthorizedKeys)); err == nil {
		pubkeys := make(map[string]bool)
		data := []byte(h.Config.AuthorizedKeys)
		for len(data) > 0 {
			pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
			if err != nil {
				h.Logger.Printf("parse authorized_keys %s error: %+v", data, err)
			}
			if pub != nil {
				pubkeys[string(pub.Marshal())] = true
			}
			data = rest
		}
		h.sshConfig.PublicKeyCallback = func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if pubkey := pub.Marshal(); !pubkeys[string(pubkey)] {
				return nil, fmt.Errorf("invalid pub key: %s", pubkey)
			}
			return &ssh.Permissions{
				// Record the public key used for authentication.
				Extensions: map[string]string{
					"pubkey-fp": ssh.FingerprintSHA256(pub),
				},
			}, nil
		}
	} else if filename := os.ExpandEnv(h.Config.AuthorizedKeys); filename != "" {
		h.keyloader = &FileLoader[[]string]{
			Filename: filename,
			Unmarshal: func(data []byte, v any) error {
				keys, ok := v.(*[]string)
				if !ok {
					return fmt.Errorf("*[]string required, found %T", v)
				}

				for len(data) > 0 {
					pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
					if err != nil {
						h.Logger.Printf("parse authorized_keys %#v error: %+v", filename, err)
					}
					if pub != nil {
						*keys = append(*keys, string(pub.Marshal()))
					}
					data = rest
				}
				slices.Sort(*keys)
				return nil
			},
			PollDuration: 30 * time.Second,
			Logger:       h.Logger.Slog(),
		}
		if h.keyloader.Load() == nil {
			return fmt.Errorf("load authorized_keys %q failed", filename)
		}
		h.sshConfig.PublicKeyCallback = func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			records := *h.keyloader.Load()
			if len(records) == 0 {
				return nil, fmt.Errorf("empty authorized_keys in ssh host")
			}
			_, ok := slices.BinarySearchFunc(records, b2s(pub.Marshal()), func(a, b string) int { return cmp.Compare(a, b) })
			if !ok {
				return nil, fmt.Errorf("invalid pub key: %s", pub.Marshal())
			}
			return &ssh.Permissions{
				// Record the public key used for authentication.
				Extensions: map[string]string{
					"pubkey-fp": ssh.FingerprintSHA256(pub),
				},
			}, nil
		}
	}

	if h.Config.AuthPam {
		h.sshConfig.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			currentUser, err := user.Current()
			if err != nil {
				return nil, err
			}
			if c.User() != cmp.Or(h.Config.AuthPamLoginName, currentUser.Username) {
				time.Sleep(1 * time.Second)
				return nil, fmt.Errorf("invalid login username: %q", c.User())
			}
			pamOptions := &pamtester.Options{}
			if raddr := AddrPortFromNetAddr(c.RemoteAddr()); raddr.IsValid() {
				pamOptions.RHost = raddr.Addr().String()
			}
			pam, err := pamtester.Start(currentUser.Username, pamOptions)
			if err != nil {
				return nil, err
			}
			defer pam.Close()
			err = pam.Authenticate(string(pass))
			if err != nil {
				return nil, err
			}
			err = pam.AcctMgmt()
			if err != nil {
				return nil, err
			}
			return nil, nil
		}
	}

	h.shellPath = h.Config.Shell
	if h.shellPath == "" {
		h.shellPath = "/bin/sh"
	}
	switch h.shellPath[0] {
	case '/', '$', '{':
		break
	default:
		if _, err := exec.LookPath(h.shellPath); err != nil {
			return fmt.Errorf("invalid shell path: %w", err)
		}
	}

	if h.Config.Env != "" && strings.Contains(h.Config.Env, "{{") {
		tmpl, err := h.Functions.ParseTemplate("ssh_env", h.Config.Env)
		if err != nil {
			return fmt.Errorf("parse ssh env: %w", err)
		}
		h.envTemplate = tmpl
	}
	if h.Config.EnvFile != "" {
		file := os.ExpandEnv(h.Config.EnvFile)
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read ssh env_file %s: %w", file, err)
		}
		h.envFileText = string(data)
		if strings.Contains(h.envFileText, "{{") {
			tmpl, err := h.Functions.ParseTemplate("ssh_env_file", h.envFileText)
			if err != nil {
				return fmt.Errorf("parse ssh env_file %s: %w", file, err)
			}
			h.envFileTmpl = tmpl
		}
	}
	acceptEnv, err := parseAcceptEnv(h.Config.AcceptEnv)
	if err != nil {
		return err
	}
	h.acceptEnv = acceptEnv
	if h.Config.RunAs != "" {
		// run_as is opt-in and root only; any failure keeps the process user
		// so that a misconfigured run_as never takes the ssh listener down.
		err := func() error {
			if euid := os.Geteuid(); euid != 0 {
				return fmt.Errorf("run_as requires root, current euid is %d", euid)
			}
			u, err := user.Lookup(h.Config.RunAs)
			if err != nil {
				return err
			}
			spa, err := AppendCredentialToSysProcAttr(nil, u)
			if err != nil {
				return err
			}
			h.runAsUser, h.runAsAttr = u, spa
			return nil
		}()
		if err != nil {
			h.Logger.Error().Err(err).Strs("ssh_listens", h.Config.Listen).Str("run_as", h.Config.RunAs).Msg("ssh run_as unavailable, fallback to process user")
		} else {
			// in-process sftp would bypass run_as, so serve sftp with the system sftp-server.
			for _, name := range []string{
				"/usr/libexec/sftp-server",         // macOS
				"/usr/lib/openssh/sftp-server",     // Debian/Ubuntu
				"/usr/libexec/openssh/sftp-server", // RHEL/Fedora
				"/usr/lib/ssh/sftp-server",         // Arch/Alpine
			} {
				if _, err := os.Stat(name); err == nil {
					h.sftpServer = name
					break
				}
			}
			h.Logger.Info().Strs("ssh_listens", h.Config.Listen).Str("run_as", h.runAsUser.Username).Str("run_as_uid", h.runAsUser.Uid).Str("sftp_server", h.sftpServer).Msg("ssh run_as enabled")
			if h.Config.Shell == "$" {
				h.Logger.Warn().Strs("ssh_listens", h.Config.Listen).Str("run_as", h.Config.RunAs).Msg("ssh run_as is ignored by builtin shell")
			}
		}
	}
	if options := strings.Fields(h.Config.TcpCongestion); len(options) > 0 {
		switch options[0] {
		case "brutal":
			if len(options) < 2 {
				return fmt.Errorf("invalid tcp_congestion options: %q", options)
			}
			rate, err := strconv.Atoi(options[1])
			if err != nil {
				return fmt.Errorf("invalid tcp_congestion rate %q: %w", options[1], err)
			}
			if rate <= 0 {
				return fmt.Errorf("invalid tcp_congestion rate %q: must be positive", options[1])
			}
			if len(options) >= 3 {
				gain, err := strconv.Atoi(options[2])
				if err != nil {
					return fmt.Errorf("invalid tcp_congestion gain %q: %w", options[2], err)
				}
				if gain <= 0 {
					return fmt.Errorf("invalid tcp_congestion gain %q: must be positive", options[2])
				}
			}
		}
	}

	return nil
}

// ListenAndServe let the server listen and serve.
func (h *SshHandler) Serve(ctx context.Context, ln net.Listener) error {
	h.listenerMu.Lock()
	h.listener = ln
	h.listenerMu.Unlock()
	defer func() {
		h.listenerMu.Lock()
		h.listener = nil
		h.listenerMu.Unlock()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if h.closed.Load() {
				return nil
			}
			h.Logger.Error().Err(err).Strs("ssh_listens", h.Config.Listen).Msg("ssh accept error")
			time.Sleep(10 * time.Millisecond)
			continue
		}
		switch v := conn.(type) {
		case *net.TCPConn:
			if h.Config.TcpReadBuffer > 0 {
				v.SetReadBuffer(h.Config.TcpReadBuffer)
			}
			if h.Config.TcpWriteBuffer > 0 {
				v.SetWriteBuffer(h.Config.TcpWriteBuffer)
			}
			if !h.Config.DisableKeepalive {
				v.SetKeepAliveConfig(net.KeepAliveConfig{
					Enable:   true,
					Idle:     15 * time.Second,
					Interval: 15 * time.Second,
					Count:    9,
				})
			}
			if options := strings.Fields(h.Config.TcpCongestion); len(options) >= 1 {
				switch name := options[0]; name {
				case "brutal":
					if len(options) < 2 {
						h.Logger.Error().Strs("ssh_tcp_congestion_options", options).Msg("invalid tcp_congestion options")
						break
					}
					if rate, _ := strconv.Atoi(options[1]); rate > 0 {
						gain := 20 // hysteria2 default
						if len(options) >= 3 {
							if n, _ := strconv.Atoi(options[2]); n > 0 {
								gain = n
							}
						}
						if err := (&ConnOps{TCPConn: v}).SetTcpCongestion(name, uint64(rate), uint32(gain)); err != nil {
							h.Logger.Error().Err(err).NetAddr("remote_ip", v.RemoteAddr()).Strs("ssh_tcp_congestion_options", options).Msg("set ssh_tcp_congestion error")
						}
						h.Logger.Debug().NetAddr("remote_ip", v.RemoteAddr()).Strs("ssh_tcp_congestion_options", options).Msg("set ssh_tcp_congestion ok")
					}
				default:
					if err := (&ConnOps{TCPConn: v}).SetTcpCongestion(name); err != nil {
						h.Logger.Error().Err(err).NetAddr("remote_ip", v.RemoteAddr()).Strs("ssh_tcp_congestion_options", options).Msg("set ssh_tcp_congestion error")
					}
				}
			}
		case *yamux.Stream:
			break
		}
		// Before use, a handshake must be performed on the incoming net.Conn.
		go h.handleConn(ctx, conn)
	}
}

func (h *SshHandler) Close() error {
	h.closed.Store(true)
	h.listenerMu.Lock()
	ln := h.listener
	h.listenerMu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (h *SshHandler) handleConn(ctx context.Context, netConn net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			h.Logger.Error().Any("panic", r).Msg("ssh handler panic recovered")
		}
	}()

	// Before use, a handshake must be performed on the incoming net.Conn.
	conn, chans, reqs, err := ssh.NewServerConn(netConn, h.sshConfig)
	if err != nil {
		if err != io.EOF {
			h.Logger.Printf("Failed to handshake from %T %s (%s)", netConn, netConn.RemoteAddr(), err)
		}
		return
	}
	h.Logger.Printf("New SSH connection from %T %s (%s)", netConn, conn.RemoteAddr(), conn.ClientVersion())
	if h.Config.Log {
		h.DataLogger.Log().
			Str("logger", "ssh").
			Str("username", conn.User()).
			NetAddr("remote_addr", conn.RemoteAddr()).
			NetAddr("server_addr", conn.LocalAddr()).
			Str("client_version", string(conn.ClientVersion())).
			Msg("ssh connection")
	}
	// Discard all global out-of-band Requests
	go ssh.DiscardRequests(reqs)
	// Accept all channels
	go h.handleChannels(ctx, chans, conn)
}

func (h *SshHandler) handleChannels(ctx context.Context, chans <-chan ssh.NewChannel, conn *ssh.ServerConn) {
	for newChannel := range chans {
		switch newChannel.ChannelType() {
		case "direct-tcpip":
			go func() {
				defer func() {
					if r := recover(); r != nil {
						h.Logger.Error().Any("panic", r).Msg("ssh direct-tcpip handler panic recovered")
					}
				}()
				h.handleDirectTCPIP(ctx, newChannel, conn)
			}()
		case "session":
			go func(ctx context.Context, newChannel ssh.NewChannel, conn *ssh.ServerConn) {
				defer func() {
					if r := recover(); r != nil {
						h.Logger.Error().Any("panic", r).Msg("ssh session handler panic recovered")
					}
				}()
				channel, requests, err := newChannel.Accept()
				if err != nil {
					h.Logger.Printf("Could not accept channel (%s)", err)
					return
				}
				// Sessions have out-of-band requests such as "shell", "pty-req" and "env"
				go h.handleSession(ctx, channel, requests, conn)
			}(ctx, newChannel, conn)
		case "forwarded-tcpip":
			fallthrough
		case "x11":
			fallthrough
		default:
			go newChannel.Reject(ssh.UnknownChannelType, fmt.Sprintf("unknown channel type: %s", newChannel.ChannelType()))
		}
	}
}

func (h *SshHandler) handleDirectTCPIP(ctx context.Context, newChannel ssh.NewChannel, conn *ssh.ServerConn) {
	// directTCPIPPayload is the payload for a direct-tcpip channel request.
	// See RFC 4254, section 7.2.
	var payload struct {
		HostToConnect       string
		PortToConnect       uint32
		OriginatorIPAddress string
		OriginatorPort      uint32
	}

	if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
		h.Logger.Error().Err(err).Msg("handleDirectTCPIP: failed to parse payload")
		newChannel.Reject(ssh.ConnectionFailed, "failed to parse payload")
		return
	}

	targetAddr := net.JoinHostPort(payload.HostToConnect, fmt.Sprintf("%d", payload.PortToConnect))

	var rconn net.Conn
	var err error
	if h.MemoryDialers != nil && (IsMemoryAddress(targetAddr) || h.MemoryDialers.localNames && isLinerHost(payload.HostToConnect)) {
		var md *MemoryDialer
		md, err = h.MemoryDialers.lookup(targetAddr)
		if md != nil {
			rconn, err = md.DialContext(ctx, "tcp", md.Address)
		} else if err == nil {
			err = net.InvalidAddrError("memory address is not exists: " + targetAddr)
		}
	} else if h.LocalDialer != nil {
		rconn, err = h.LocalDialer.DialContext(ctx, "tcp", targetAddr)
	} else {
		rconn, err = (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	}
	if err != nil {
		h.Logger.Error().Err(err).Str("target_addr", targetAddr).Msg("handleDirectTCPIP: failed to dial target")
		newChannel.Reject(ssh.ConnectionFailed, err.Error())
		return
	}

	channel, requests, err := newChannel.Accept()
	if err != nil {
		h.Logger.Error().Err(err).Msg("handleDirectTCPIP: could not accept channel")
		rconn.Close()
		return
	}
	go ssh.DiscardRequests(requests)

	h.Logger.Info().NetAddr("remote_addr", conn.RemoteAddr()).Str("target_addr", targetAddr).Msg("handleDirectTCPIP: accepted connection")

	var wg sync.WaitGroup

	wg.Go(func() {
		defer rconn.Close()
		defer channel.Close()
		io.Copy(rconn, channel)
	})

	wg.Go(func() {
		defer rconn.Close()
		defer channel.Close()
		io.Copy(channel, rconn)
	})

	wg.Wait()
	h.Logger.Info().NetAddr("remote_addr", conn.RemoteAddr()).Str("target_addr", targetAddr).Msg("handleDirectTCPIP: connection closed")
}

func (h *SshHandler) handleSession(ctx context.Context, channel ssh.Channel, requests <-chan *ssh.Request, conn *ssh.ServerConn) {
	// Sessions have out-of-band requests such as "shell", "pty-req" and "env"
	var shell pty.Pty
	var winsize pty.Winsize
	var modes = map[byte]uint32{}
	var envs = map[string]string{}
	var sessionBusy bool
	var sessionProc atomic.Pointer[os.Process]
	var tty *sshExecPty

	if raddr, laddr := conn.RemoteAddr(), conn.LocalAddr(); raddr != nil && laddr != nil {
		rap, lap := AddrPortFromNetAddr(raddr), AddrPortFromNetAddr(laddr)
		envs["SSH_CONNECTION"] = fmt.Sprintf("%s %d %s %d", rap.Addr(), rap.Port(), lap.Addr(), lap.Port())
		envs["SSH_CLIENT"] = fmt.Sprintf("%s %d %d", rap.Addr(), rap.Port(), lap.Port())
		envs["SSH_CLIENT_VERSION"] = string(conn.ClientVersion())
	}

	for req := range requests {
		h.Logger.Debug().NetAddr("remote_addr", conn.RemoteAddr()).Str("req_type", req.Type).Msg("process ssh channel request")
		switch req.Type {
		case "env":
			if len(req.Payload) != 0 {
				var payload struct {
					Key   string
					Value string
				}
				if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
					h.Logger.Error().Err(err).Msgf("ssh env unmarshal error")
					req.Reply(false, nil)
					continue
				}
				if h.acceptEnvKey(payload.Key) {
					envs[payload.Key] = payload.Value
					h.Logger.Debug().Str("req_type", req.Type).Str("key", payload.Key).Msg("handle ssh request")
				} else {
					h.Logger.Debug().Str("req_type", req.Type).Str("key", payload.Key).Msg("ssh env request rejected")
				}
			}
			req.Reply(true, nil)
		case "exec":
			if sessionBusy {
				req.Reply(false, nil)
				continue
			}
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				h.Logger.Error().Err(err).Msgf("ssh exec unmarshal error")
				req.Reply(false, nil)
				continue
			}
			sessionBusy = true
			req.Reply(true, nil)
			envs["SSH_ORIGINAL_COMMAND"] = payload.Command
			if h.Config.Log {
				h.DataLogger.Log().
					Str("logger", "ssh").
					Str("username", conn.User()).
					NetAddr("remote_addr", conn.RemoteAddr()).
					Str("command", payload.Command).
					Msg("ssh exec command")
			}
			go h.startExec(ctx, channel, payload.Command, maps.Clone(envs), &sessionProc, tty)
		case "shell":
			if sessionBusy {
				req.Reply(false, nil)
				continue
			}
			// We only accept the default shell
			// (i.e. no command in the Payload)
			if len(req.Payload) != 0 {
				req.Reply(false, nil)
				continue
			}
			var err error
			// Fire up bash for this session
			shell, err = h.startShell(ctx, h.shellPath, winsize, modes, envs, channel, &sessionProc)
			if err != nil {
				h.Logger.Error().Err(err).Str("req_type", req.Type).Str("shell", h.shellPath).Any("envs", envs).Msg("handle ssh request")
				req.Reply(false, nil)
				continue
			}
			sessionBusy = true
			req.Reply(true, nil)
		case "pty-req":
			if len(req.Payload) < 4 {
				h.Logger.Error().Int("payload_length", len(req.Payload)).Msg("ssh pty-req payload too short")
				req.Reply(false, nil)
				continue
			}
			length := int(binary.BigEndian.Uint32(req.Payload))
			if length < 0 || len(req.Payload) < 4+length+4+4+4+4 {
				h.Logger.Error().Int("payload_length", len(req.Payload)).Int("term_length", length).Msg("ssh pty-req payload length error")
				req.Reply(false, nil)
				continue
			}
			envs["TERM"] = string(req.Payload[4 : 4+length])
			winsize.Cols = uint16(binary.BigEndian.Uint32(req.Payload[length+4:]))
			winsize.Rows = uint16(binary.BigEndian.Uint32(req.Payload[length+8:]))
			winsize.X = uint16(binary.BigEndian.Uint32(req.Payload[length+12:]))
			winsize.Y = uint16(binary.BigEndian.Uint32(req.Payload[length+16:]))
			modes = func(data []byte) map[byte]uint32 {
				modes := make(map[byte]uint32)
				for len(data) > 0 {
					opcode := data[0]
					if opcode == 0 {
						break
					}
					if len(data) < 5 {
						break
					}
					value := binary.BigEndian.Uint32(data[1:5])
					modes[opcode] = value
					data = data[5:]
				}
				return modes
			}(req.Payload[length+20:])
			h.Logger.Info().Str("req_type", req.Type).Str("term", envs["TERM"]).Uint16("width", winsize.Cols).Uint16("height", winsize.Rows).Any("modes", modes).Msg("handle ssh request")
			if shell != nil {
				pty.SetSize(shell, &winsize)
			}
			if tty == nil {
				tty = &sshExecPty{gone: make(chan struct{})}
				defer close(tty.gone)
			}
			tty.resize(winsize)
			// Responding true (OK) here will let the client
			// know we have a pty ready for input
			req.Reply(true, nil)
		case "window-change":
			if len(req.Payload) < 8 {
				h.Logger.Error().Int("payload_length", len(req.Payload)).Msg("ssh window-change payload length error")
				req.Reply(false, nil)
				continue
			}
			winsize.Cols = uint16(binary.BigEndian.Uint32(req.Payload[0:]))
			winsize.Rows = uint16(binary.BigEndian.Uint32(req.Payload[4:]))
			h.Logger.Info().Str("req_type", req.Type).Uint16("width", winsize.Cols).Uint16("height", winsize.Rows).Msg("handle ssh request")
			if shell != nil {
				pty.SetSize(shell, &winsize)
			}
			if tty != nil {
				tty.resize(winsize)
			}
		case "subsystem":
			if sessionBusy {
				req.Reply(false, nil)
				continue
			}
			var payload struct {
				SubSystem string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				h.Logger.Error().Err(err).Msgf("ssh subsystem unmarshal error")
				req.Reply(false, nil)
				continue
			}
			switch payload.SubSystem {
			case "sftp", "internal-sftp":
				if h.runAsUser != nil {
					if h.sftpServer == "" {
						h.Logger.Error().NetAddr("remote_addr", conn.RemoteAddr()).Str("run_as", h.runAsUser.Username).Msg("ssh sftp rejected, no sftp-server found for run_as")
						req.Reply(false, nil)
						continue
					}
					cmd := exec.CommandContext(ctx, h.sftpServer, "-d", h.runAsUser.HomeDir)
					cmd.Dir = "/"
					cmd.Stdin = channel
					cmd.Stdout = channel
					cmd.Stderr = channel.Stderr()
					// stdin copy blocks on channel reads, don't let it hold Wait after sftp-server exits.
					cmd.WaitDelay = time.Second
					spa := *h.runAsAttr
					cmd.SysProcAttr = &spa
					if err := cmd.Start(); err != nil {
						h.Logger.Error().Err(err).NetAddr("remote_addr", conn.RemoteAddr()).Str("run_as", h.runAsUser.Username).Str("sftp_server", h.sftpServer).Msg("ssh sftp-server start error")
						req.Reply(false, nil)
						continue
					}
					sessionProc.Store(cmd.Process)
					sessionBusy = true
					req.Reply(true, nil)
					h.Logger.Info().NetAddr("remote_addr", conn.RemoteAddr()).Str("run_as", h.runAsUser.Username).Str("sftp_server", h.sftpServer).Msg("ssh sftp-server serving")
					go func() {
						defer channel.Close()
						if err := cmd.Wait(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
							h.Logger.Error().Err(err).Str("run_as", h.runAsUser.Username).Msg("ssh sftp-server exited with error")
						}
					}()
					continue
				}
				h.Logger.Printf("sftp server serving: %s", req.Payload)
				opts := []sftp.ServerOption{
					sftp.WithServerWorkingDirectory(os.ExpandEnv(cmp.Or(h.Config.Home, os.Getenv("HOME"), "/"))),
				}
				server, err := sftp.NewServer(channel, opts...)
				if err != nil {
					h.Logger.Printf("could not start sftp server: %s", err)
					req.Reply(false, nil)
					continue
				}
				sessionBusy = true
				req.Reply(true, nil)
				go func() {
					defer server.Close()
					defer channel.Close()
					if err := server.Serve(); err == io.EOF {
						h.Logger.Printf("sftp client exited session.")
					} else if err != nil {
						h.Logger.Printf("sftp server exited with error: %s", err)
					}
				}()
			default:
				h.Logger.Printf("ssh subsystem request %#v not supportted", req)
				req.Reply(false, append([]byte("ssh subsystem is not supportted: "), req.Payload...))
			}
		case "keepalive@openssh.com":
			req.Reply(true, nil)
		case "eow@openssh.com":
			req.Reply(true, nil)
		case "signal":
			var payload struct {
				SignalName string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				h.Logger.Error().Err(err).Msgf("ssh signal unmarshal error")
				req.Reply(false, nil)
				continue
			}
			if proc := sessionProc.Load(); proc != nil {
				if sig, ok := sshSignalByName(payload.SignalName); ok {
					if err := proc.Signal(sig); err != nil {
						h.Logger.Error().Err(err).Str("signal_name", payload.SignalName).Msg("ssh signal error")
					}
				}
			}
			req.Reply(true, nil)
		case "break", "xon-xoff":
			req.Reply(false, nil)
		default:
			req.Reply(false, nil)
		}
	}
}

func (h *SshHandler) evalSshShellText(text string, tmpl *template.Template, shell string, currentUser *user.User, envs map[string]string) (string, error) {
	if tmpl == nil {
		if !strings.Contains(text, "{{") {
			return text, nil
		}
		var err error
		tmpl, err = h.Functions.ParseTemplate(text, text)
		if err != nil {
			return "", err
		}
	}

	var sb strings.Builder
	if obfuscated {
		err := tmpl.Execute(&sb, map[string]any{
			"Version": version,
			"User":    currentUser,
			"Shell":   shell,
			"Env":     envs,
		})
		if err != nil {
			return "", err
		}
	} else {
		err := tmpl.Execute(&sb, struct {
			Version string
			User    *user.User
			Env     map[string]string
			Shell   string
		}{
			Version: version,
			User:    currentUser,
			Shell:   shell,
			Env:     envs,
		})
		if err != nil {
			return "", err
		}
	}
	return strings.TrimSpace(sb.String()), nil
}

func (h *SshHandler) sshShellEnv(currentUser *user.User, shell string, shellPath string, envs map[string]string) ([]string, error) {
	// SSH users are not mapped to OS accounts; every session runs as the
	// liner process user, so USER/LOGNAME/HOME reflect that identity.
	path := os.Getenv("PATH")
	if path == "" && runtime.GOOS != "windows" {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"PATH=" + path,
		"LOGNAME=" + currentUser.Username,
		"USER=" + currentUser.Username,
		"HOME=" + os.ExpandEnv(cmp.Or(h.Config.Home, currentUser.HomeDir)),
		"SHELL=" + shell,
	}
	switch runtime.GOOS {
	case "darwin":
		if shell == "/bin/bash" {
			env = append(env, "BASH_SILENCE_DEPRECATION_WARNING=1")
		}
	case "windows":
		for _, key := range []string{"APPDATA", "PATH", "PATHEXT", "TEMP", "TMP", "USERNAME", "USERPROFILE"} {
			if value := os.Getenv(key); value != "" {
				env = gosh.SetEnv(env, key, value)
			}
		}
	}
	if h.Config.Env != "" || h.Config.EnvFile != "" {
		var text string
		if data := h.Config.Env; data != "" {
			output, err := h.evalSshShellText(data, h.envTemplate, shellPath, currentUser, envs)
			if err != nil {
				return nil, err
			}
			text += os.ExpandEnv(output) + "\n"
		}
		if h.envFileText != "" {
			output, err := h.evalSshShellText(h.envFileText, h.envFileTmpl, shellPath, currentUser, envs)
			if err != nil {
				return nil, err
			}
			text += os.ExpandEnv(output)
		}
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			parts := strings.SplitN(line, "=", 2)
			if strings.HasPrefix(line, "#") || len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
				continue
			}
			key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			env = gosh.SetEnv(env, key, value)
		}
	}
	for key, value := range envs {
		if strings.HasPrefix(key, "_") {
			continue
		}
		env = gosh.SetEnv(env, key, value)
	}
	return env, nil
}

// sshExecPty is the terminal requested for an exec. The mutex keeps a resize
// from reaching a file descriptor that is already closed and reused.
type sshExecPty struct {
	mu   sync.Mutex
	size pty.Winsize
	file pty.Pty
	gone chan struct{} // closed when the client closes the session
}

func (t *sshExecPty) resize(size pty.Winsize) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.size = size
	if t.file != nil {
		pty.SetSize(t.file, &t.size)
	}
}

func (h *SshHandler) startExec(ctx context.Context, channel ssh.Channel, command string, envs map[string]string, sessionProc *atomic.Pointer[os.Process], tty *sshExecPty) {
	defer channel.Close()

	exitStatus := 127
	defer func() {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(exitStatus))
		if _, err := channel.SendRequest("exit-status", false, b[:]); err != nil {
			h.Logger.Error().Err(err).Int("exit_status", exitStatus).Msg("ssh exec send exit-status error")
		}
		h.Logger.Info().Int("exit_status", exitStatus).Msg("ssh exec session closed")
	}()

	currentUser, err := user.Current()
	if err != nil {
		fmt.Fprintln(channel.Stderr(), err)
		return
	}

	shellPath, err := h.evalSshShellText(h.shellPath, nil, h.shellPath, currentUser, envs)
	if err != nil {
		fmt.Fprintln(channel.Stderr(), err)
		return
	}
	runAs := h.runAsAttr != nil && shellPath != "$"
	if runAs {
		currentUser = h.runAsUser
	}

	home := os.ExpandEnv(cmp.Or(h.Config.Home, currentUser.HomeDir))
	script := "cd; " + command
	if shellPath == "$" {
		var shell string
		var isgosh bool
		exe, err := os.Executable()
		if err != nil {
			exe, err = filepath.Abs(os.Args[0])
			if err != nil {
				fmt.Fprintln(channel.Stderr(), err)
				return
			}
		}
		if strings.HasSuffix(strings.ToLower(filepath.Base(exe)), "python") {
			// pip install liner-py
			shell = "linex"
		} else {
			shell = exe
			isgosh = true
		}

		env, err := h.sshShellEnv(currentUser, shell, shellPath, envs)
		if err != nil {
			fmt.Fprintln(channel.Stderr(), err)
			return
		}
		if isgosh {
			env = gosh.SetEnv(env, "GOSH", "1")
		}
		err = gosh.Run(gosh.Config{
			Version:       version,
			Context:       ctx,
			Args:          []string{shell, "-c", script},
			Stdin:         channel,
			Stdout:        channel,
			Stderr:        channel.Stderr(),
			Env:           env,
			Dir:           home,
			IsTerminal:    false,
			OnPromptReset: func(context.Context) { pty.EnableVirtualTerminal(true, false, false) },
		})
		if err != nil && !gosh.IsExitStatus(err) && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(channel.Stderr(), err)
		}
		exitStatus = gosh.ExitCode(err)
		return
	}

	shellArgs, err := shlex.Split(shellPath)
	if err != nil {
		fmt.Fprintln(channel.Stderr(), err)
		return
	}
	if len(shellArgs) == 0 {
		fmt.Fprintln(channel.Stderr(), "empty ssh shell")
		return
	}
	for i := range shellArgs {
		shellArgs[i] = os.ExpandEnv(shellArgs[i])
	}
	shell := shellArgs[0]
	env, err := h.sshShellEnv(currentUser, shell, shellPath, envs)
	if err != nil {
		fmt.Fprintln(channel.Stderr(), err)
		return
	}

	shellcmd := exec.CommandContext(ctx, shell, append(shellArgs[1:], "-c", script)...)
	shellcmd.Dir = home
	shellcmd.Env = env
	if runAs {
		spa := *h.runAsAttr
		shellcmd.SysProcAttr = &spa
	}

	if tty != nil {
		tty.mu.Lock()
		file, err := pty.StartWithSize(ctx, shellcmd, &tty.size)
		if err == nil {
			tty.file = file
		}
		tty.mu.Unlock()
		if err != nil {
			h.Logger.Printf("Could not start pty (%s)", err)
			fmt.Fprintln(channel.Stderr(), err)
			return
		}
		defer func() {
			tty.mu.Lock()
			defer tty.mu.Unlock()
			tty.file = nil
			file.Close()
		}()
		sessionProc.Store(shellcmd.Process)
		exited, drained := make(chan struct{}), make(chan struct{})
		go func() {
			select {
			case <-tty.gone:
				shellcmd.Process.Signal(syscall.SIGHUP)
			case <-exited:
			}
		}()
		go io.Copy(file, channel)
		go func() {
			defer close(drained)
			io.Copy(channel, file)
		}()
		shellcmd.Wait()
		close(exited)
		if exitStatus = shellcmd.ProcessState.ExitCode(); exitStatus < 0 {
			exitStatus = 128
		}
		// A background job may hold the terminal open after the command exits,
		// output still pending after 5 seconds is dropped.
		select {
		case <-drained:
		case <-time.After(5 * time.Second):
		}
		return
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		h.Logger.Printf("Could not create stdin pipe (%s)", err)
		fmt.Fprintln(channel.Stderr(), err)
		return
	}
	shellcmd.Stdin = pr
	go func() {
		defer pw.Close()
		io.Copy(pw, channel)
	}()

	out, err := shellcmd.StdoutPipe()
	if err != nil {
		h.Logger.Printf("Could not get stdout pipe (%s)", err)
		fmt.Fprintln(channel.Stderr(), err)
		return
	}
	errout, err := shellcmd.StderrPipe()
	if err != nil {
		h.Logger.Printf("Could not get stderr pipe (%s)", err)
		fmt.Fprintln(channel.Stderr(), err)
		return
	}
	if err := shellcmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		h.Logger.Printf("Could not start shell (%s)", err)
		fmt.Fprintln(channel.Stderr(), err)
		return
	}
	pr.Close()
	if sessionProc != nil {
		sessionProc.Store(shellcmd.Process)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		io.Copy(channel, out)
	})
	wg.Go(func() {
		io.Copy(channel.Stderr(), errout)
	})

	err = shellcmd.Wait()
	wg.Wait()
	switch {
	case err == nil:
		exitStatus = 0
	case errors.Is(err, context.Canceled):
		exitStatus = 130
	default:
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			if code := exitErr.ExitCode(); code >= 0 {
				exitStatus = code
			} else {
				exitStatus = 128
			}
		}
	}
}

func (h *SshHandler) startShell(ctx context.Context, shellPath string, winsize pty.Winsize, modes map[byte]uint32, envs map[string]string, channel ssh.Channel, sessionProc *atomic.Pointer[os.Process]) (pty.Pty, error) {
	currentUser, err := user.Current()
	if err != nil {
		return nil, err
	}

	shellPath, err = h.evalSshShellText(shellPath, nil, shellPath, currentUser, envs)
	if err != nil {
		return nil, err
	}
	runAs := h.runAsAttr != nil && shellPath != "$"
	if runAs {
		currentUser = h.runAsUser
	}

	var shell *exec.Cmd
	var isgosh bool
	if shellPath == "$" {
		exe, err := os.Executable()
		if err != nil {
			exe, err = filepath.Abs(os.Args[0])
			if err != nil {
				return nil, err
			}
		}
		if strings.HasSuffix(strings.ToLower(filepath.Base(exe)), "python") {
			// pip install liner-py
			shell = exec.CommandContext(ctx, "linex")
		} else {
			isgosh = true
			shell = exec.CommandContext(ctx, exe)
		}
		shell.Dir = os.ExpandEnv(cmp.Or(h.Config.Home, currentUser.HomeDir))
	} else {
		shellArgs, err := shlex.Split(shellPath)
		if err != nil {
			return nil, err
		}
		for i := range shellArgs {
			shellArgs[i] = os.ExpandEnv(shellArgs[i])
		}
		shell = exec.CommandContext(ctx, shellArgs[0], shellArgs[1:]...)
		shell.Dir = os.ExpandEnv(cmp.Or(h.Config.Home, currentUser.HomeDir))
	}

	shell.Env, err = h.sshShellEnv(currentUser, shell.Args[0], shellPath, envs)
	if err != nil {
		return nil, err
	}
	if isgosh {
		shell.Env = gosh.SetEnv(shell.Env, "GOSH", "1")
	}
	// A leading dash in argv[0] starts a login shell.
	switch name := filepath.Base(shell.Args[0]); {
	case name == "bash" && runtime.GOOS == "linux":
		shell.Args[0] = "-bash"
	case name == "zsh" && runtime.GOOS != "windows":
		shell.Args[0] = "-zsh"
	}
	if spa := AppendSetSidToSysProcAttr(shell.SysProcAttr, os.Geteuid(), os.Getuid()); spa != nil {
		shell.SysProcAttr = spa
	}
	if runAs {
		spa := *h.runAsAttr
		shell.SysProcAttr = &spa
	}

	var file pty.Pty

	// Prepare teardown function
	close := func() {
		if file != nil {
			_ = file.Close()
		}
		if shell.Process != nil {
			shell.Process.Signal(os.Interrupt)
			timer := time.AfterFunc(time.Minute, func() { shell.Process.Signal(os.Kill) })
			defer timer.Stop()
			_, err := shell.Process.Wait()
			if err != nil {
				h.Logger.Printf("Failed to exit shell (%s)", err)
			}
			exitStatus := 128
			if code := shell.ProcessState.ExitCode(); code >= 0 {
				exitStatus = code
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(exitStatus))
			if _, err := channel.SendRequest("exit-status", false, b[:]); err != nil {
				h.Logger.Error().Err(err).Int("exit_status", exitStatus).Msg("ssh shell send exit-status error")
			}
		}
		channel.Close()
		h.Logger.Printf("Session closed")
	}

	// Allocate a terminal for this channel
	h.Logger.Printf("Creating pty...")
	file, err = pty.StartWithSize(ctx, shell, &winsize)
	if err != nil {
		h.Logger.Printf("Could not start pty (%s)", err)
		close()
		return nil, err
	}
	if sessionProc != nil {
		sessionProc.Store(shell.Process)
	}

	//pipe session to shell and visa-versa
	var once sync.Once
	go func() {
		io.Copy(channel, file)
		once.Do(close)
	}()
	go func() {
		io.Copy(file, channel)
		once.Do(close)
	}()

	return file, nil
}
