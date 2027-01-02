package main

import (
	"cmp"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	stdLog "log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mileusna/useragent"
	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/phuslu/geosite"
	"github.com/phuslu/gosh"
	"github.com/phuslu/log"
	"github.com/phuslu/lru"
	"github.com/phuslu/pty"
	brutal "github.com/phuslu/tcp-brutal"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	http3qlog "github.com/quic-go/quic-go/http3/qlog"
	"github.com/quic-go/quic-go/qlog"
	"github.com/robfig/cron/v3"
	"github.com/smallnest/ringbuffer"
	"go4.org/netipx"
)

var (
	version    = "1.0.1984"
	garble     = ""
	obfuscated = garble != ""

	DefaultUserAgent = "Liner/" + version + " (" + runtime.GOOS + "; " + runtime.GOARCH + ")"
	ChromeUserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
)

func main() {
	switch filepath.Base(os.Args[0]) {
	case "linex", "linex.exe", "gosh", "gosh.exe":
		err := gosh.Run(gosh.Config{
			Version:       version,
			Args:          os.Args,
			Stdin:         os.Stdin,
			Stdout:        os.Stdout,
			Stderr:        os.Stderr,
			NotifySignals: true,
			IsTerminal:    pty.IsTerminal(os.Stdin.Fd()) && pty.IsTerminal(os.Stderr.Fd()),
			OnPromptReset: func(context.Context) { pty.EnableVirtualTerminal(true, false, false) },
		})
		if err != nil {
			os.Exit(gosh.ExitCode(err))
		}
		return
	case "login", "login.exe":
		if code := login(); code != 0 {
			os.Exit(code)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "ctl" {
		os.Exit(ctl(os.Args[2:]))
	}

	if runtime.GOOS == "windows" && len(os.Args) == 1 {
		if _, err := os.Stat("liner.cmd"); err == nil {
			println("No arguments provided. On Windows, please run liner.cmd instead.")
		}
	}

	if g, p, m := runtime.Version(), os.Getenv("GOMAXPROCS"), GetMaxProcsFromCgroupV2(); g < "go1.25" && p == "" && m > 0 {
		runtime.GOMAXPROCS(m)
	}

	if os.Getenv("HOME") == "" {
		if u, err := user.Current(); err == nil {
			os.Setenv("HOME", u.HomeDir)
		}
	}

	RegisterMimeTypes()

	filename := "-"
	if env := os.Getenv("ENV"); env != "" {
		name := env + ".yaml"
		if _, err := os.Stat(name); err == nil {
			filename = name
		}
	}
	checkConfig := slices.Contains(os.Args[1:], "--check-config")
	for _, arg := range slices.Backward(os.Args) {
		switch {
		case !checkConfig && (arg == "-version" || arg == "--version"):
			println(version)
			return
		case strings.HasSuffix(arg, ".yaml") || strings.HasSuffix(arg, ".json"):
			filename = arg
		}
	}
	if runtime.GOOS == "windows" && len(os.Args) == 1 {
		if exe, err := os.Executable(); err == nil {
			name := exe[:len(exe)-len(filepath.Ext(exe))] + ".yaml"
			if _, err := os.Stat(name); err == nil {
				filename = name
			}
		}
	}

	// Explicit recovery after a failed protected restart, even with a broken profile.
	if len(os.Args) == 1 && os.Getenv("LINER_RELEASE_TUN_FENCE") == "1" {
		owner, err := tunAcquireFenceLock()
		if err != nil {
			log.Fatal().Err(err).Msg("acquire tun fence failed")
		}
		defer owner.Close()
		if err := tunReleaseFence(); err != nil {
			log.Fatal().Err(err).Msg("release tun fence failed")
		}
		return
	}

	config, err := NewConfig(filename)
	if err != nil {
		log.Fatal().Err(err).Str("filename", redactURL(filename)).Msg("NewConfig() error")
		os.Exit(1)
	}

	// Protect startup before any listeners, resolver pools or tunnels start.
	var protected bool
	for _, tc := range config.Tun {
		if !tc.Killswitch || tc.Enabled != nil && !*tc.Enabled {
			continue
		}
		if protected {
			log.Fatal().Msg("only one tun can own the kill switch")
		}
		if err := tc.checkKillswitch(); err != nil {
			log.Fatal().Err(err).Msg("invalid tun killswitch")
		}
		protected = true
	}
	if err := CheckNet(config); err != nil {
		log.Fatal().Err(err).Msg("invalid net config")
	}
	if checkConfig {
		return
	}
	var notify *os.File
	if os.Getenv("LINER_UI_NOTIFY") == "1" {
		notify, err = GetLinerUINotifyFile()
		if err != nil {
			log.Fatal().Err(err).Msg("duplicate ui notify pipe failed")
		}
		// The UI waits for EOF even when stderr is redirected to a file.
		defer runtime.KeepAlive(notify)
	}
	if protected {
		fenceOwner, err := tunAcquireFenceLock()
		if err != nil {
			log.Fatal().Err(err).Msg("acquire tun fence failed")
		}
		defer fenceOwner.Close()
		if err := tunApplyFence(context.Background(), ""); err != nil {
			log.Fatal().Err(err).Msg("lock tun fence failed")
		}
		if notify != nil {
			notify.WriteString("liner tun fence locked\n")
		}
		log.Info().Msg("tun fence locked, restart with killswitch or run sudo env LINER_RELEASE_TUN_FENCE=1 liner after a failed start")
	}

	// exit handlers
	atexit := map[string]func() error{}
	var closeMainLog func() error
	exit := func() {
		log.Info().Msg("liner start exiting...")
		for _, name := range slices.Backward(slices.Sorted(maps.Keys(atexit))) {
			log.Info().Str("exit_name", name).Err(atexit[name]()).Msg("liner exit")
		}
		log.Info().Msg("liner exited.")
		if closeMainLog != nil {
			closeMainLog()
		}
	}

	var cronOptions = []cron.Option{
		cron.WithSeconds(),
		cron.WithLogger(cron.PrintfLogger(&log.DefaultLogger)),
	}
	if !config.Global.LogLocaltime {
		cronOptions = append(cronOptions, cron.WithLocation(time.UTC))
	}
	runner := cron.New(cronOptions...)

	// log broadcaster
	memoryLogWriter := ringbuffer.New(8192)

	// main and data logger
	var dataLogger log.Logger
	if config.Global.LogLevel == "discard" {
		log.DefaultLogger = log.Logger{
			Level:  log.ParseLevel("error"),
			Writer: log.IOWriter{Writer: io.Discard},
		}
		dataLogger = log.DefaultLogger
	} else if config.Global.LogToStderr || os.Getenv("LINER_LOG_TO_STDERR") == "1" || pty.IsTerminal(os.Stderr.Fd()) {
		log.DefaultLogger = log.Logger{
			Level:      log.ParseLevel(cmp.Or(config.Global.LogLevel, "info")),
			Caller:     1,
			TimeFormat: "15:04:05",
			Writer: &log.MultiEntryWriter{
				&log.ConsoleWriter{
					ColorOutput:    true,
					EndWithMessage: true,
				},
				log.IOWriter{
					Writer: memoryLogWriter,
				},
			},
		}
		dataLogger = log.DefaultLogger
	} else {
		logDir := cmp.Or(config.Global.LogDir, filepath.Dir(must(os.Executable())))
		logName := filename[:len(filename)-len(filepath.Ext(filename))]
		mainLogFile := &log.FileWriter{
			Filename:     filepath.Join(logDir, logName+".log"),
			MaxBackups:   1,
			MaxSize:      cmp.Or(config.Global.LogMaxsize, 10*1024*1024),
			LocalTime:    config.Global.LogLocaltime,
			EnsureFolder: true,
		}
		appendLogs := os.Getenv("LINER_LOG_APPEND") == "1"
		errorLogFlag := os.O_TRUNC
		resume := func(prefix string) func(string) bool {
			return func(name string) bool {
				now := time.Now()
				if !config.Global.LogLocaltime {
					now = now.UTC()
				}
				return strings.HasPrefix(name, prefix+"."+now.Format(time.DateOnly)+"T")
			}
		}
		if appendLogs {
			errorLogFlag = os.O_APPEND
			mainLogFile.MaxBackups = cmp.Or(config.Global.LogBackups, 2)
			mainLogFile.Resume = resume(logName)
		}
		log.DefaultLogger = log.Logger{
			Level:  log.ParseLevel(cmp.Or(config.Global.LogLevel, "info")),
			Caller: 1,
			Writer: &log.MultiEntryWriter{
				mainLogFile,
				log.IOWriter{
					Writer: memoryLogWriter,
				},
			},
		}
		// data logger
		dataLogFile := &log.FileWriter{
			Filename:     filepath.Join(logDir, "data."+logName+".log"),
			MaxBackups:   cmp.Or(config.Global.LogBackups, 2),
			MaxSize:      cmp.Or(config.Global.LogMaxsize, 20*1024*1024),
			LocalTime:    config.Global.LogLocaltime,
			EnsureFolder: true,
		}
		if appendLogs {
			dataLogFile.Resume = resume("data." + logName)
		}
		dataLogger = log.Logger{
			Writer: &log.AsyncWriter{
				ChannelSize: cmp.Or(config.Global.LogChannelSize, 8192),
				Writer:      dataLogFile,
			},
		}
		// stderr redirection
		RedirectOutputToFile(filepath.Join(logDir, logName+".error.log"), errorLogFlag)
		// at exit
		closeMainLog = log.DefaultLogger.Writer.(*log.MultiEntryWriter).Close
		atexit["02-close-data-logger"] = dataLogger.Writer.(*log.AsyncWriter).Close
		// log rotation
		runner.AddFunc("0 0 0 * * *", func() { mainLogFile.Rotate() })
		if slices.ContainsFunc(config.Http, func(c HTTPConfig) bool { return c.Forward.Log }) ||
			slices.ContainsFunc(config.Https, func(c HTTPConfig) bool { return c.Forward.Log }) ||
			slices.ContainsFunc(config.Tun, func(c TunConfig) bool { return (c.Enabled == nil || *c.Enabled) && c.Forward.Log }) ||
			len(config.Dns) > 0 {
			runner.AddFunc("0 0 0 * * *", func() { dataLogFile.Rotate() })
		}
	}

	slog.SetDefault(log.DefaultLogger.Slog())

	log.Info().Str("version", version).Msg("liner starting")

	// load tcp-brutal
	if !config.Global.DisableBrutal && runtime.GOOS == "linux" {
		if slices.ContainsFunc(config.Http, func(c HTTPConfig) bool { return c.Forward.TcpCongestion != "" || c.Tunnel.TcpCongestion != "" }) ||
			slices.ContainsFunc(config.Https, func(c HTTPConfig) bool { return c.Forward.TcpCongestion != "" || c.Tunnel.TcpCongestion != "" }) ||
			slices.ContainsFunc(config.Ssh, func(c SshConfig) bool { return c.TcpCongestion != "" }) ||
			slices.ContainsFunc(slices.Collect(maps.Values(config.Dialer)), func(v string) bool { return strings.Contains(v, "brutal_rate=") }) {
			if err := brutal.Load(); err != nil {
				log.Error().Err(err).Msg("load tcp-brutal eBPF program failed")
			} else {
				log.Info().Msg("load tcp-brutal eBPF program ok")
			}
		}
	}

	// default resolver
	if config.Global.DisableIpv6 {
		dial := net.DefaultResolver.Dial
		if dial == nil {
			dial = (&net.Dialer{}).DialContext
		}
		net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			switch network {
			case "udp":
				network = "udp4"
			case "tcp":
				network = "tcp4"
			}
			return dial(ctx, network, address)
		}
	}

	// global tls client session cache
	tlsClientSessionCache := &TLSClientSessionCache{lru.NewLRUCache[string, *tls.ClientSessionState](cmp.Or(config.Global.TlsCacheSize, 4096))}

	rawMemoryDialers := &MemoryDialers{Map: xsync.NewMap[string, *MemoryDialer]()}
	network, memoryDialers, err := LoadNet(config, rawMemoryDialers)
	if err != nil {
		log.Fatal().Err(err).Msg("LoadNet() error")
	}

	// dns resolver pool
	dnsResolverPool := &DnsResolverPool{
		localNames:  memoryDialers.localNames,
		Logger:      &log.DefaultLogger,
		Cache:       lru.NewTTLCache[DnsResolverCacheKey, []netip.Addr](cmp.Or(config.Global.DnsCacheSize, 16*1024)),
		TLSCache:    tlsClientSessionCache,
		DisableIPv6: config.Global.DisableIpv6,
	}

	// global dns resolver
	var resolvConf bool
	if config.Global.DnsServer == "" {
		switch runtime.GOOS {
		case "windows":
			if data, err := exec.Command("reg.exe", "query", `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, "/s").CombinedOutput(); err == nil {
				if m := regexp.MustCompile(`(^|\n)\s*(DhcpNameServer|NameServer)\s+REG_SZ\s+([\d\.]+)`).FindAllStringSubmatch(string(data), -1); len(m) != 0 {
					config.Global.DnsServer = m[0][3]
				}
			}
		default:
			if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
				config.Global.DnsServer = resolvConfNameserver(data)
				resolvConf = config.Global.DnsServer != ""
			}
		}
		if config.Global.DnsServer == "" {
			config.Global.DnsServer = "https://8.8.8.8/dns-query"
		}
		log.Info().Str("dns_server", config.Global.DnsServer).Msg("auto enable dns_server for global resolver")
	}
	dnsResolver, err := dnsResolverPool.Get(config.Global.DnsServer, cmp.Or(first(time.ParseDuration(config.Global.DnsCacheDuration)), 600*time.Second))
	if err != nil {
		log.Fatal().Err(err).Str("dns_server", config.Global.DnsServer).Msg("NewConfig() error")
	}
	if resolvConf {
		dnsResolver.Client.Dialer = &dnsResolvConfDialer{logger: dnsResolver.Logger}
	}

	// geo resolver
	geoResolver := &GeoResolver{
		Logger:            &log.DefaultLogger,
		EnableCJKCityName: true,
	}
	if names, err := filepath.Glob(filepath.Join(config.Global.GeoipDir, "*.mmdb")); err == nil {
		newerdb := func(r1, r2 *maxminddb.Reader) *maxminddb.Reader {
			if r1 == nil || r1.Metadata.BuildEpoch < r2.Metadata.BuildEpoch {
				return r2
			}
			return r1
		}
		for _, name := range names {
			if config.Global.DisableGeoip {
				continue
			}
			reader, err := maxminddb.Open(name)
			if err != nil {
				log.Fatal().Err(err).Str("geoip_database_name", name).Msg("load geoip database error")
			}
			switch reader.Metadata.DatabaseType {
			case "GeoIP2-City":
				geoResolver.CityReader = newerdb(geoResolver.CityReader, reader)
			case "GeoIP2-ISP":
				geoResolver.ISPReader = newerdb(geoResolver.ISPReader, reader)
			case "GeoIP2-Domain":
				geoResolver.DomainReader = newerdb(geoResolver.DomainReader, reader)
			case "GeoIP2-Connection-Type":
				geoResolver.ConnectionTypeReader = newerdb(geoResolver.ConnectionTypeReader, reader)
			case "GeoIP2-ASN":
				log.Info().Str("geoip_database_name", name).Str("geoip_database_type", reader.Metadata.DatabaseType).Msg("skip geoip database")
			case "GeoLite2-City":
				geoResolver.CityReader = newerdb(geoResolver.CityReader, reader)
			case "GeoLite2-ISP":
				geoResolver.ISPReader = newerdb(geoResolver.ISPReader, reader)
			case "GeoLite2-Domain":
				geoResolver.DomainReader = newerdb(geoResolver.DomainReader, reader)
			case "GeoLite2-Connection-Type":
				geoResolver.ConnectionTypeReader = newerdb(geoResolver.ConnectionTypeReader, reader)
			case "GeoLite2-ASN":
				log.Info().Str("geoip_database_name", name).Str("geoip_database_type", reader.Metadata.DatabaseType).Msg("skip geoip database")
			}
			log.Info().Str("geoip_database_name", name).Str("geoip_database_type", reader.Metadata.DatabaseType).Time("geoip_database_date", time.Unix(int64(reader.Metadata.BuildEpoch), 0)).Msg("load geoip database ok")
		}
	}
	if cmp.Or(geoResolver.CityReader, geoResolver.ISPReader, geoResolver.DomainReader, geoResolver.ConnectionTypeReader) != nil {
		geoResolver.GeoIPCache = lru.NewTTLCache[netip.Addr, GeoIPInfo](cmp.Or(config.Global.GeoipCacheSize, 8192))
	}

	// global dialer
	dialer := &LocalDialer{
		Logger:          slog.Default(),
		DnsResolver:     dnsResolver,
		Concurrency:     2,
		PreferIPv6:      false,
		DisableIPv6:     config.Global.DisableIpv6,
		ForbidLocalAddr: config.Global.ForbidLocalAddr,
		ReadBuffSize:    config.Global.DialReadBuffer,
		WriteBuffSize:   config.Global.DialWriteBuffer,
		DialTimeout:     time.Duration(cmp.Or(config.Global.DialTimeout, 15)) * time.Second,
		TCPKeepAlive:    30 * time.Second,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: config.Global.TlsInsecure,
			ClientSessionCache: tlsClientSessionCache,
		},
	}

	// dialer builder
	dialerof := func(u *url.URL, underlay Dialer) Dialer {
		switch u.Scheme {
		case "local":
			return &LocalDialer{
				DnsResolver:     dnsResolver,
				Interface:       u.Host,
				DisableIPv6:     u.Query().Get("disable_ipv6") == "true",
				PreferIPv6:      u.Query().Get("prefer_ipv6") == "true",
				Concurrency:     2,
				ForbidLocalAddr: config.Global.ForbidLocalAddr,
				PublicOnly:      u.Query().Get("public_only") == "true",
				DialTimeout:     time.Duration(cmp.Or(first(strconv.Atoi(u.Query().Get("dial_timeout"))), config.Global.DialTimeout, 15)) * time.Second,
				TCPKeepAlive:    30 * time.Second,
				TLSConfig: &tls.Config{
					InsecureSkipVerify: u.Query().Get("insecure") == "true",
					ClientSessionCache: tlsClientSessionCache,
				},
			}
		case "http", "https", "ws", "wss":
			return &HTTPDialer{
				Username:    u.User.Username(),
				Password:    first(u.User.Password()),
				Host:        u.Hostname(),
				Port:        cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443"}[u.Scheme]),
				TLS:         u.Scheme == "https" || u.Scheme == "wss",
				PSK:         u.Query().Get("psk"),
				Websocket:   u.Scheme == "ws" || u.Scheme == "wss",
				UserAgent:   cmp.Or(u.Query().Get("user_agent"), DefaultUserAgent),
				Insecure:    u.Query().Get("insecure") == "true",
				ECH:         u.Query().Get("ech") == "true",
				CACert:      u.Query().Get("cacert"),
				Logger:      slog.Default(),
				Resolve:     u.Query().Get("resolve"),
				IdleTimeout: time.Duration(first(strconv.Atoi(u.Query().Get("idle_timeout")))) * time.Second,
				Headers:     u.Query()["header"],
				DnsResolver: dnsResolver,
				Dialer:      underlay,
			}
		case "http2":
			return &HTTP2Dialer{
				Username:    u.User.Username(),
				Password:    first(u.User.Password()),
				Host:        u.Hostname(),
				Port:        u.Port(),
				UserAgent:   cmp.Or(u.Query().Get("user_agent"), DefaultUserAgent),
				Insecure:    u.Query().Get("insecure") == "true",
				CACert:      u.Query().Get("cacert"),
				Resolve:     u.Query().Get("resolve"),
				IdleTimeout: time.Duration(first(strconv.Atoi(u.Query().Get("idle_timeout")))) * time.Second,
				Logger:      slog.Default(),
				// TLSCache:   tlsClientSessionCache,
				Dialer: underlay,
			}
		case "http3", "http3+wss":
			return &HTTP3Dialer{
				DnsResolver: dnsResolver,
				Username:    u.User.Username(),
				Password:    first(u.User.Password()),
				Host:        u.Hostname(),
				Port:        u.Port(),
				UserAgent:   cmp.Or(u.Query().Get("user_agent"), DefaultUserAgent),
				Insecure:    u.Query().Get("insecure") == "true",
				Resolve:     u.Query().Get("resolve"),
				IdleTimeout: time.Duration(first(strconv.Atoi(u.Query().Get("idle_timeout")))) * time.Second,
				Websocket:   strings.HasSuffix(u.Scheme, "+wss"),
				TLSCache:    tlsClientSessionCache,
				Logger:      slog.Default(),
			}
		case "socks5h":
			return &SocksDialer{
				Username:    u.User.Username(),
				Password:    first(u.User.Password()),
				Host:        u.Hostname(),
				Port:        u.Port(),
				PSK:         u.Query().Get("psk"),
				Socks5H:     u.Scheme == "socks5h",
				Logger:      slog.Default(),
				DnsResolver: dnsResolver,
				Dialer:      underlay,
			}
		case "ssh", "ssh2":
			return &SSHDialer{
				Username:              u.User.Username(),
				Password:              first(u.User.Password()),
				PrivateKey:            string(first(os.ReadFile(u.Query().Get("key")))),
				Host:                  u.Hostname(),
				Port:                  cmp.Or(u.Port(), "22"),
				StrictHostKeyChecking: cmp.Or(u.Query().Get("StrictHostKeyChecking") == "yes", u.Query().Get("strict_host_key_checking") == "yes"),
				UserKnownHostsFile:    cmp.Or(u.Query().Get("UserKnownHostsFile"), u.Query().Get("user_known_hosts_file")),
				Timeout:               time.Duration(cmp.Or(first(strconv.Atoi(u.Query().Get("timeout"))), 10)) * time.Second,
				IdleTimeout:           time.Duration(cmp.Or(first(strconv.Atoi(u.Query().Get("idle_timeout"))), 600)) * time.Second,
				// tcp_*_buffer wins over the global dial buffers, which win over
				// the default: a locked 128k buffer caps a high latency transport
				// at a few MB/s, see the bdp of the multiplexed ssh connection.
				TcpReadBuffer:  cmp.Or(first(strconv.Atoi(u.Query().Get("tcp_read_buffer"))), config.Global.DialReadBuffer, 1*1024*1024),
				TcpWriteBuffer: cmp.Or(first(strconv.Atoi(u.Query().Get("tcp_write_buffer"))), config.Global.DialWriteBuffer, 1*1024*1024),
				Logger:         slog.Default(),
				Dialer:         underlay,
			}
		default:
			log.Fatal().Str("dialer_scheme", u.Scheme).Msgf("unsupported dialer=%s", redactURL(u.String()))
		}
		return nil
	}

	dialers := make(map[string]Dialer)
	for name, s := range config.Dialer {
		var d Dialer = dialer
		for line := range strings.Lines(s) {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			u, err := url.Parse(line)
			if err != nil {
				log.Fatal().Err(errors.New("invalid dialer URL")).Str("dialer_name", name).Str("dialer_url", "[redacted]").Msg("parse dailer url failed")
			}
			d = dialerof(u, d)
		}
		dialers[name] = d
	}
	if _, ok := dialers["local"]; !ok {
		dialers["local"] = dialer
	}

	var meshPin *tunMeshPin
	for _, tc := range config.Tun {
		if !tc.Mesh || tc.Enabled != nil && !*tc.Enabled {
			continue
		}
		if meshPin != nil {
			log.Fatal().Msg("only one mesh tun can own the net dialer")
		}
		meshPin = new(tunMeshPin)
		switch d := dialers["net"].(type) {
		case *HTTPDialer:
			d.meshPin = meshPin
		case *HTTP3Dialer:
			d.meshPin = meshPin
		default:
			log.Fatal().Msg("invalid tun mesh net dialer")
		}
	}

	// see http.DefaultTransport
	transport := &http.Transport{
		DialContext: dialer.DialContext,
		// DialTLSContext:        dialer.DialTLSContext,
		TLSClientConfig:       dialer.TLSConfig,
		MaxIdleConns:          cmp.Or(config.Global.MaxIdleConns, 100),
		IdleConnTimeout:       time.Duration(cmp.Or(config.Global.IdleConnTimeout, 90)) * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    false,
	}

	// set geosite to geo resolver
	if !config.Global.DisableGeosite {
		geoResolver.GeoSiteCache = lru.NewTTLCache[string, GeoSiteInfo](cmp.Or(config.Global.GeositeCacheSize, 8192))
		geoResolver.GeoSiteDLC = &geosite.DomainListCommunity{Transport: transport}
		geoResolver.GeoSiteDLC.Load(context.Background(), geosite.InlineTarball)
		go func() {
			for range time.Tick(time.Hour) {
				if err := geoResolver.GeoSiteDLC.Load(context.Background(), geosite.OnlineTarball); err != nil {
					log.Error().Err(err).Str("geosite_online_tarball", geosite.OnlineTarball).Msg("geosite load error")
				}
			}
		}()
	}

	// useragent caching map
	useragentMap := NewCachingMap(
		func(key string) (useragent.UserAgent, error) {
			return useragent.Parse(key), nil
		},
		4096,
		5*time.Minute,
	)

	// template functions
	functions := &Functions{
		Logger: &log.Logger{
			Level:        log.DefaultLogger.Level,
			Caller:       0,
			TimeField:    log.DefaultLogger.TimeField,
			TimeFormat:   log.DefaultLogger.TimeFormat,
			TimeLocation: log.DefaultLogger.TimeLocation,
			Writer:       log.DefaultLogger.Writer,
		},
		DnsResolverPool: dnsResolverPool,
		DnsResolver:     dnsResolver,
		GeoResolver:     geoResolver,
		FetchUserAgent:  ChromeUserAgent,
		FetchClient:     &http.Client{Transport: transport},
		FetchCache:      lru.NewTTLCache[string, *FetchResponse](1024),
		RegexpCache:     xsync.NewMap[string, *regexp.Regexp](),
		FileLineCache:   xsync.NewMap[string, *FileLoader[[]string]](),
		FileIPSetCache:  xsync.NewMap[string, *FileLoader[*netipx.IPSet]](),
	}
	if err := functions.Load(); err != nil {
		log.Fatal().Err(err).Msgf("%T.Load() fatal", functions)
	}
	log.Info().Msgf("%T.Load() ok", functions)

	lc := ListenConfig{
		FastOpen:    false,
		ReusePort:   true,
		DeferAccept: true,
	}

	memoryListeners := xsync.NewMap[string, *MemoryListener]()
	for _, sshConfig := range config.Ssh {
		for _, listen := range sshConfig.Listen {
			memoryListeners.Store(listen, nil)
		}
	}
	for _, httpConfig := range config.Http {
		for _, listen := range httpConfig.Listen {
			memoryListeners.Store(listen, nil)
		}
	}

	// tls inspector
	tlsConfigurator := &TLSInspector{
		Logger:      &log.DefaultLogger,
		AutoCertDir: config.Global.AutocertDir,
	}

	// sni proxy
	if config.Sni.Enabled {
		handler := &SniHandler{
			Config:      config.Sni,
			DnsResolver: dnsResolver,
			GeoResolver: geoResolver,
			LocalDialer: dialer,
			Dialers:     dialers,
			Functions:   functions,
		}
		err = handler.Load()
		if err != nil {
			log.Fatal().Err(err).Msgf("%T.Load() return error: %+v", handler, err)
		}
		log.Info().Msgf("%T.Load() ok", handler)

		tlsConfigurator.TLSServerNameHandle = handler.ServeConn
	}

	// listen and serve https
	h2h3handlers := map[string]*struct {
		Http2 bool
		Http3 bool
		Names map[string]HTTPHandler
		Affix []struct {
			Prefix  string
			Suffix  string
			Handler HTTPHandler
		}
	}{}
	for _, server := range config.Https {
		handler := &HTTPServerHandler{
			Hostnames: filter(server.ServerName, func(s string) bool {
				return !strings.Contains(s, "*")
			}),
			HostnameAffix: filtermap(server.ServerName, func(s string) ([2]string, bool) {
				switch strings.Count(s, "*") {
				case 0:
					return [2]string{"", ""}, false
				case 1:
					before, after, _ := strings.Cut(s, "*")
					return [2]string{before, after}, true
				default:
					panic("unsupported server_name: " + s)
				}
			}),
			UserAgentMap: useragentMap,
			DnsResolver:  dnsResolver,
			GeoResolver:  geoResolver,
			Config:       server,
		}

		if len(server.Web) == 1 && server.Web[0].Console != nil && server.Web[0].Console.Enabled {
			handler.ForwardHandler = &NetForwardHandler{Config: server, State: network, DataLogger: dataLogger}
			handler.TunnelHandler = &NetTunnelHandler{Config: server, State: network}
			handler.WebHandler = &HTTPWebConsoleHandler{State: network, Config: server.Web[0].Console, ServerName: server.ServerName[0], Transport: transport}
		} else {
			handler.ForwardHandler = &HTTPForwardHandler{
				Config:         server,
				DataLogger:     dataLogger,
				MemoryDialers:  memoryDialers,
				LocalDialer:    dialer,
				LocalTransport: transport,
				Dialers:        dialers,
				DnsResolver:    dnsResolver,
				GeoResolver:    geoResolver,
				Functions:      functions,
			}
			handler.TunnelHandler = &HTTPTunnelHandler{
				Config:        server,
				MemoryDialers: rawMemoryDialers,
				Functions:     functions,
			}
			handler.WebHandler = &HTTPWebHandler{
				Config:          server,
				DnsResolverPool: dnsResolverPool,
				MemoryDialers:   memoryDialers,
				MemoryLogWriter: memoryLogWriter,
				Transport:       transport,
				Functions:       functions,
			}
		}

		for _, h := range []HTTPHandler{
			handler.ForwardHandler,
			handler.TunnelHandler,
			handler.WebHandler,
			handler,
		} {
			err = h.Load(context.Background())
			if err != nil {
				log.Fatal().Err(err).Strs("server_name", server.ServerName).Msgf("%T.Load() return error: %+v", h, err)
			}
			log.Info().Strs("server_name", server.ServerName).Msgf("%T.Load() ok", h)
		}

		// add support for ip tls certificate
		if len(server.ServerName) > 0 {
			if _, err := netip.ParseAddr(server.ServerName[0]); err == nil {
				server.ServerName = append(server.ServerName, "")
			}
		}

		for index, listen := range slices.Concat(server.Listen, server.Http3Listen) {
			for _, name := range server.ServerName {
				config := server.ServerConfig[name]
				if config.Keyfile == "" {
					config.Keyfile, config.Certfile = server.Keyfile, server.Certfile
				}
				if config.Certfile == "" {
					config.Certfile = config.Keyfile
				}
				tlsConfigurator.AddEntry(TLSInspectorEntry{
					ServerName:     name,
					KeyFile:        config.Keyfile,
					CertFile:       config.Certfile,
					DisableHTTP2:   config.DisableHttp2,
					DisableTLS11:   config.DisableTls11,
					PreferChacha20: config.PreferChacha20,
				})
				if _, ok := h2h3handlers[listen]; !ok {
					h2h3handlers[listen] = &struct {
						Http2 bool
						Http3 bool
						Names map[string]HTTPHandler
						Affix []struct {
							Prefix  string
							Suffix  string
							Handler HTTPHandler
						}
					}{
						Names: make(map[string]HTTPHandler),
					}
				}
				if index < len(server.Listen) {
					h2h3handlers[listen].Http2 = true
					if len(server.Http3Listen) == 0 {
						h2h3handlers[listen].Http3 = true
					}
				} else {
					h2h3handlers[listen].Http3 = true
				}
				switch strings.Count(name, "*") {
				case 0:
					h2h3handlers[listen].Names[name] = handler
				case 1:
					before, after, _ := strings.Cut(name, "*")
					h2h3handlers[listen].Affix = append(h2h3handlers[listen].Affix, struct {
						Prefix  string
						Suffix  string
						Handler HTTPHandler
					}{
						Prefix:  before,
						Suffix:  after,
						Handler: handler,
					})
				default:
					panic("unsupported wildcard servername: " + name)
				}
			}
		}
	}

	var http3Servers []*http3.Server
	for addr, handlers := range h2h3handlers {
		server := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil {
					if info := TLSClientInfoFromContext(r.Context()); info != nil {
						if state, ok := info.ConnectionState(); ok {
							r.TLS = &state
						}
					}
				}
				if r.TLS == nil {
					http.Error(w, "failed to get tls connection state", http.StatusInternalServerError)
					return
				}

				h, matched := handlers.Names[r.TLS.ServerName]
				if !matched {
					for _, affix := range handlers.Affix {
						switch {
						case affix.Prefix == "":
							matched = strings.HasSuffix(r.TLS.ServerName, affix.Suffix)
						case affix.Suffix == "":
							matched = strings.HasPrefix(r.TLS.ServerName, affix.Prefix)
						default:
							matched = strings.HasPrefix(r.TLS.ServerName, affix.Prefix) && strings.HasSuffix(r.TLS.ServerName, affix.Suffix)
						}
						if matched {
							h = affix.Handler
							break
						}
					}
				}
				if !matched {
					http.NotFound(w, r)
					return
				}
				h.ServeHTTP(w, r)
			}),
			DisableClientPriority: true, // tunnel streams are opaque, RFC 9218 non-incremental default would serve them one by one
			HTTP2: &http.HTTP2Config{
				MaxConcurrentStreams:          1024,              // browsers queue CONNECT streams beyond this limit per session
				MaxReceiveBufferPerStream:     4 * 1024 * 1024,   // per-stream upload throughput is capped at window/RTT
				MaxReceiveBufferPerConnection: 100 * 1024 * 1024, // 100 MB, https://github.com/golang/go/issues/54330#issuecomment-1213576274
				MaxReadFrameSize:              1024 * 1024,       // 1MB read frame, https://github.com/golang/go/issues/47840
			},
			TLSConfig: &tls.Config{
				GetConfigForClient: tlsConfigurator.GetConfigForClient,
				NextProtos:         []string{"h2", "http/1.1", "acme-tls/1"},
			},
			ConnContext: tlsConfigurator.HTTPConnContext,
			ErrorLog: func() *stdLog.Logger {
				var logger = log.DefaultLogger
				logger.Writer = log.WriterFunc(func(e *log.Entry) (int, error) {
					// see go/src/net/http/server.go
					// see liner/handler_sni.go
					const ErrTLSServerNameHijackedSuffix = ": " + string(ErrTLSServerNameHijacked) + "\\n\"}\n"
					if strings.HasSuffix(b2s(e.Value()), ErrTLSServerNameHijackedSuffix) {
						return 0, nil
					}
					return log.DefaultLogger.Writer.WriteEntry(e)
				})
				return logger.Std("", 0)
			}(),
		}

		// start http2 server
		if handlers.Http2 {
			ln, err := lc.Listen(context.Background(), "tcp", addr)
			if err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
			}
			log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve https")

			go server.Serve(TCPListener{
				TCPListener:     ln.(*net.TCPListener),
				KeepAlivePeriod: 3 * time.Minute,
				ReadBufferSize:  config.Global.TcpReadBuffer,
				WriteBufferSize: config.Global.TcpWriteBuffer,
				MirrorHeader:    true,
				TLSConfig:       server.TLSConfig,
			})
		}

		// start http3 server
		if handlers.Http3 && !config.Global.DisableHttp3 {
			pc, err := lc.ListenPacket(context.Background(), "udp", addr)
			if err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("net.ListenPacket error")
			}

			log.Info().Str("version", version).NetAddr("address", pc.LocalAddr()).Msg("liner listen and serve http3")

			http3Server := &http3.Server{
				Addr:            addr,
				Handler:         server.Handler,
				TLSConfig:       server.TLSConfig,
				EnableDatagrams: true,
				QUICConfig: &quic.Config{
					Allow0RTT:                  true,
					DisablePathMTUDiscovery:    false,
					EnableDatagrams:            true,
					MaxIncomingStreams:         16384, // for long running http3 dialers and tunnels
					MaxStreamReceiveWindow:     12 * 1024 * 1024,
					MaxConnectionReceiveWindow: 200 * 1024 * 1024,
					Tracer:                     http3qlog.RedactHeaders(qlog.DefaultConnectionTracer, redactHeader),
					BBROptions:                 quic.BBROptions{FlexibleAppLimited: true},
				},
				ConnContext: tlsConfigurator.HTTP3ConnContext,
				Logger:      log.DefaultLogger.Slog().With("logger", "http3_server"),
			}

			tr := &quic.Transport{
				Conn:        pc,
				ConnContext: tlsConfigurator.HTTP3QUICConnContext,
			}

			ln, err := tr.ListenEarly(http3.ConfigureTLSConfig(server.TLSConfig), http3Server.QUICConfig)
			if err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("quic.ListenEarly error")
			}

			http3Servers = append(http3Servers, http3Server)
			go func() {
				defer ln.Close() // ServeListener leaves the listener to the caller.
				http3Server.ServeListener(ln)
			}()
		}
	}
	if len(http3Servers) != 0 {
		atexit["92-close-http3-servers"] = func() error {
			// Close sends CONNECTION_CLOSE but can wait indefinitely for handlers.
			timeout := time.After(time.Second)
			done := make(chan error, len(http3Servers))
			for _, server := range http3Servers {
				go func() { done <- server.Close() }()
			}
			var err error
			for range http3Servers {
				select {
				case e := <-done:
					err = cmp.Or(err, e)
				case <-timeout:
					return context.DeadlineExceeded
				}
			}
			return err
		}
	}

	// listen and serve http
	h1handlers := map[string]struct {
		HTTPHandler HTTPHandler
		PSK         []byte
	}{}
	for _, httpConfig := range config.Http {
		httpConfig.ServerName = append(httpConfig.ServerName, "", "localhost", "127.0.0.1")
		if name, err := os.Hostname(); err == nil {
			httpConfig.ServerName = append(httpConfig.ServerName, name)
		}
		if ip, err := GetPreferedLocalIP("1.1.1.1"); err == nil {
			httpConfig.ServerName = append(httpConfig.ServerName, ip.String())
		}
		handler := &HTTPServerHandler{
			ForwardHandler: &HTTPForwardHandler{
				Config:         httpConfig,
				DataLogger:     dataLogger,
				MemoryDialers:  memoryDialers,
				LocalDialer:    dialer,
				LocalTransport: transport,
				Dialers:        dialers,
				DnsResolver:    dnsResolver,
				GeoResolver:    geoResolver,
				Functions:      functions,
			},
			TunnelHandler: &HTTPTunnelHandler{
				Config:        httpConfig,
				MemoryDialers: rawMemoryDialers,
				Functions:     functions,
			},
			WebHandler: &HTTPWebHandler{
				Config:          httpConfig,
				DnsResolverPool: dnsResolverPool,
				MemoryDialers:   memoryDialers,
				MemoryLogWriter: memoryLogWriter,
				Transport:       transport,
				Functions:       functions,
			},
			Hostnames: filter(httpConfig.ServerName, func(s string) bool {
				return !strings.Contains(s, "*")
			}),
			HostnameAffix: filtermap(httpConfig.ServerName, func(s string) ([2]string, bool) {
				switch strings.Count(s, "*") {
				case 0:
					return [2]string{"", ""}, false
				case 1:
					before, after, _ := strings.Cut(s, "*")
					return [2]string{before, after}, true
				default:
					panic("unsupported server_name: " + s)
				}
			}),
			UserAgentMap: useragentMap,
			DnsResolver:  dnsResolver,
			GeoResolver:  geoResolver,
			Config:       httpConfig,
		}

		for _, h := range []HTTPHandler{
			handler.ForwardHandler,
			handler.TunnelHandler,
			handler.WebHandler,
			handler,
		} {
			err = h.Load(context.Background())
			if err != nil {
				log.Fatal().Err(err).Strs("server_name", httpConfig.ServerName).Msgf("%T.Load() return error: %+v", h, err)
			}
			log.Info().Strs("server_name", httpConfig.ServerName).Msgf("%T.Load() ok", h)
		}

		for _, listen := range httpConfig.Listen {
			h1handlers[listen] = struct {
				HTTPHandler HTTPHandler
				PSK         []byte
			}{
				HTTPHandler: handler,
				PSK:         []byte(httpConfig.PSK),
			}
		}
	}

	for addr, handler := range h1handlers {

		server := &http.Server{
			Handler:     handler.HTTPHandler,
			ErrorLog:    log.DefaultLogger.Std("", 0),
			ConnContext: tlsConfigurator.HTTPConnContext,
		}

		var ln net.Listener

		if _, ok := memoryListeners.Load(addr); ok && IsMemoryAddress(netip.MustParseAddrPort(addr).Addr()) {
			log.Info().Str("version", version).Str("address", addr).Msg("liner listen and serve in memory")
			mln := &MemoryListener{Address: addr}
			memoryListeners.Store(addr, mln)
			ln = mln
		} else {
			if ln, err = lc.Listen(context.Background(), "tcp", addr); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
			}
			log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve http")
			ln = TCPListener{
				TCPListener:     ln.(*net.TCPListener),
				KeepAlivePeriod: 3 * time.Minute,
				ReadBufferSize:  config.Global.TcpReadBuffer,
				WriteBufferSize: config.Global.TcpWriteBuffer,
				MirrorHeader:    false,
				PSK:             handler.PSK,
			}
		}

		go server.Serve(ln)
	}

	// socks handler
	for _, socksConfig := range config.Socks {
		for _, addr := range socksConfig.Listen {
			var ln net.Listener

			if ln, err = lc.Listen(context.Background(), "tcp", addr); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
			}

			log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve socks")

			h := &SocksHandler{
				Config:      socksConfig,
				DataLogger:  dataLogger,
				DnsResolver: dnsResolver,
				GeoResolver: geoResolver,
				LocalDialer: dialer,
				Dialers:     dialers,
				Functions:   functions,
			}

			if err = h.Load(context.Background()); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("socks handler load error")
			}

			go func(ln net.Listener, psk string, h *SocksHandler) {
				for {
					conn, err := ln.Accept()
					if err != nil {
						log.Error().Err(err).Str("version", version).NetAddr("address", ln.Addr()).Msg("liner accept socks connection error")
						time.Sleep(10 * time.Millisecond)
						continue
					}
					if psk != "" {
						sha1sum := sha1.Sum(s2b(psk))
						nonce := binary.LittleEndian.Uint64(sha1sum[:8])
						conn = &Chacha20NetConn{
							Conn:   conn,
							Writer: must(Chacha20NewStreamCipher([]byte(psk), nonce)),
							Reader: must(Chacha20NewStreamCipher([]byte(psk), nonce)),
						}
					}
					go h.ServeConn(context.Background(), conn)
				}
			}(ln, socksConfig.PSK, h)
		}
	}

	// redsocks handler
	for _, redsocksConfig := range config.Redsocks {
		for _, addr := range redsocksConfig.Listen {
			var ln net.Listener

			if ln, err = lc.Listen(context.Background(), "tcp", addr); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
			}

			log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve redsocks")

			h := &RedsocksHandler{
				Config:      redsocksConfig,
				DataLogger:  dataLogger,
				DnsResolver: dnsResolver,
				GeoResolver: geoResolver,
				LocalDialer: dialer,
				Dialers:     dialers,
				Functions:   functions,
			}

			if err = h.Load(); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("redsocks handler load error")
			}

			go func(ln net.Listener, h *RedsocksHandler) {
				for {
					conn, err := ln.Accept()
					if err != nil {
						log.Error().Err(err).Str("version", version).NetAddr("address", ln.Addr()).Msg("liner accept redsocks connection error")
						time.Sleep(10 * time.Millisecond)
						continue
					}
					go h.ServeConn(context.Background(), conn)
				}
			}(ln, h)
		}
	}

	// tproxy handler
	for _, tproxyConfig := range config.Tproxy {
		h := &TProxyHandler{
			Config:      tproxyConfig,
			DataLogger:  dataLogger,
			DnsResolver: dnsResolver,
			GeoResolver: geoResolver,
			LocalDialer: dialer,
			Dialers:     dialers,
			Functions:   functions,
		}
		if err = h.Load(); err != nil {
			log.Fatal().Err(err).Strs("listen", tproxyConfig.Listen).Msg("tproxy handler load error")
		}

		for _, addr := range tproxyConfig.Listen {
			network := "tcp"
			if strings.Contains(addr, "://") {
				u, err := url.Parse(addr)
				if err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("tproxy handler parse addr error")
				}
				network, addr = u.Scheme, u.Host
			}

			tlc := lc
			tlc.Transparent = true

			switch network {
			case "tcp", "tcp4", "tcp6":
				ln, err := tlc.Listen(context.Background(), network, addr)
				if err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
				}

				log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve tproxy")

				go func(ln net.Listener, h *TProxyHandler) {
					for {
						conn, err := ln.Accept()
						if err != nil {
							log.Error().Err(err).Str("version", version).NetAddr("address", ln.Addr()).Msg("liner accept tproxy connection error")
							time.Sleep(10 * time.Millisecond)
							continue
						}
						go h.ServeConn(context.Background(), conn)
					}
				}(ln, h)
			case "udp", "udp4", "udp6":
				pc, err := tlc.ListenPacket(context.Background(), network, addr)
				if err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("net.ListenPacket error")
				}
				uc, ok := pc.(*net.UDPConn)
				if !ok {
					log.Fatal().Str("address", addr).Type("packet_conn_type", pc).Msg("tproxy packet conn is not UDP")
				}

				log.Info().Str("version", version).NetAddr("address", pc.LocalAddr()).Msg("liner listen and serve tproxy udp")
				go h.ServePacket(context.Background(), uc)
			default:
				log.Fatal().Str("network", network).Str("address", addr).Msg("unsupported tproxy listen network")
			}
		}
	}

	// stream handler
	for _, streamConfig := range config.Stream {
		for _, addr := range streamConfig.Listen {
			var ln net.Listener

			if ln, err = lc.Listen(context.Background(), "tcp", addr); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
			}

			log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and forward port")

			h := &StreamHandler{
				Config:      streamConfig,
				DataLogger:  dataLogger,
				DnsResolver: dnsResolver,
				GeoResolver: geoResolver,
				LocalDialer: dialer,
				Dialers:     dialers,
			}

			if err = h.Load(); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("stream handler load error")
			}

			go func(ln net.Listener, h *StreamHandler) {
				for {
					conn, err := ln.Accept()
					if err != nil {
						log.Error().Err(err).Str("version", version).NetAddr("address", ln.Addr()).Msg("liner accept stream connection error")
						time.Sleep(10 * time.Millisecond)
						continue
					}
					go h.ServeConn(conn)
				}
			}(ln, h)
		}
	}

	// ssh handler
	for _, ssh := range config.Ssh {
		for _, addr := range ssh.Listen {
			h := &SshHandler{
				Config:        ssh,
				Logger:        log.DefaultLogger,
				DataLogger:    dataLogger,
				Functions:     functions,
				MemoryDialers: memoryDialers,
				LocalDialer:   dialer,
			}

			var ln net.Listener

			if _, ok := memoryListeners.Load(addr); ok && IsMemoryAddress(netip.MustParseAddrPort(addr).Addr()) {
				log.Info().Str("version", version).Str("address", addr).Msg("liner listen and serve ssh in memory")
				mln := &MemoryListener{Address: addr}
				memoryListeners.Store(addr, mln)
				ln = mln
			} else {
				// SSH speaks server-first, so the shared ListenConfig's
				// TCP_DEFER_ACCEPT would delay the version banner by up to 1s
				// for raw TCP clients that do not send data first.
				// if ln, err = lc.Listen(context.Background(), "tcp", addr); err != nil {
				if ln, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr); err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
				}
				log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve ssh")
			}

			if err = h.Load(context.Background()); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("ssh handler load error")
			}

			go h.Serve(context.Background(), ln)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// tunnel handler
	var tunnelDone []<-chan struct{}
	for _, tunnel := range config.Tunnel {
		h := &TunnelHandler{
			Config:          tunnel,
			MemoryListeners: memoryListeners,
			DnsResolver:     dnsResolver,
			LocalDialer:     dialer,
			Dialers:         config.Dialer,
		}
		if tunnel.Dialer == "net" {
			h.meshPin = meshPin
		}
		if tunnel.Resolver != "" {
			h.DnsResolver = must(dnsResolverPool.Get(tunnel.Resolver, 600*time.Second))
		}

		if err = h.Load(); err != nil {
			log.Fatal().Err(err).Msg("tunnel handler load error")
		}
		if h.netPort == 0 {
			go h.Serve(context.Background())
			continue
		}
		if strings.HasPrefix(tunnel.RemoteListen[0], "relay.liner:") {
			h.RelayHandler = &NetRelayHandler{State: network}
		}

		done := make(chan struct{})
		tunnelDone = append(tunnelDone, done)
		go func() {
			defer close(done)
			h.Serve(ctx)
		}()
	}
	if len(tunnelDone) != 0 {
		// Let QUIC write CONNECTION_CLOSE before unloading the TUN routes.
		atexit["91-wait-net-tunnels"] = func() error {
			return waitNetTunnels(ctx, tunnelDone)
		}
	}

	// dns handler
	for _, dns := range config.Dns {
		for _, addr := range dns.Listen {
			if !strings.Contains(addr, "://") {
				addr = "udp://" + addr
			}
			u, err := url.Parse(addr)
			if err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("dns handler parse addr error")
			}

			h := &DnsHandler{
				Config:          dns,
				Functions:       functions,
				DataLogger:      dataLogger,
				DnsResolverPool: dnsResolverPool,
			}
			if err = h.Load(); err != nil {
				log.Fatal().Err(err).Str("address", addr).Msg("dns handler load error")
			}

			switch u.Scheme {
			case "udp":
				pc, err := lc.ListenPacket(context.Background(), "udp", u.Host)
				if err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
				}
				log.Info().Str("version", version).NetAddr("address", pc.LocalAddr()).Msg("liner listen and serve dns port")
				go h.Serve(context.Background(), pc.(*net.UDPConn))
			case "tcp":
				ln, err := lc.Listen(context.Background(), "tcp", u.Host)
				if err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
				}
				log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve dns port")
				go h.ServeTCP(context.Background(), ln)
			case "tls":
				keyfile := &FileLoader[tls.Certificate]{
					Filename:     dns.Keyfile,
					PollDuration: 2 * time.Hour,
					Logger:       log.DefaultLogger.Slog(),
					Unmarshal: func(data []byte, v any) (err error) {
						cert, ok := v.(*tls.Certificate)
						if !ok {
							return errors.New("*tls.Certificate required")
						}
						*cert, err = tls.X509KeyPair(data, data)
						return
					},
				}
				if keyfile.Load() == nil {
					log.Fatal().Str("keyfile", dns.Keyfile).Msg("liner dns load tls keyfile failed")
				}
				ln, err := lc.Listen(context.Background(), "tcp", u.Host)
				if err != nil {
					log.Fatal().Err(err).Str("address", addr).Msg("net.Listen error")
				}
				ln = tls.NewListener(ln, &tls.Config{
					GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
						return keyfile.Load(), nil
					},
				})
				log.Info().Str("version", version).NetAddr("address", ln.Addr()).Msg("liner listen and serve dns port")
				go h.ServeTCP(context.Background(), ln)
			default:
				log.Fatal().Err(err).Str("address", addr).Msg("dns handler invalid addr error")
			}
		}
	}

	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(shutdown)
	// A log pipe whose reader is gone (a force quit UI) must not kill liner
	// before it removes its routes. Notify would also catch child stdin pipes.
	signal.Ignore(syscall.SIGPIPE)
	if notify != nil {
		// The UI holds the only write end of stdin, so EOF means the UI is
		// gone, even after a force quit. Stop as if it had sent SIGTERM.
		go func() {
			io.Copy(io.Discard, os.Stdin)
			log.Warn().Msg("liner ui stdin closed, stopping")
			select {
			case shutdown <- syscall.SIGTERM:
			default:
			}
		}()
	}
	stopping := make(chan os.Signal, 1)
	go func() {
		select {
		case sig := <-shutdown:
			stopping <- sig
			cancel()
		case <-ctx.Done():
		}
	}()

	stop := func() {
		exit()
		if protected && <-stopping != syscall.SIGHUP {
			if err := tunReleaseFence(); err != nil {
				log.Error().Err(err).Msg("release tun fence failed")
			}
		}
	}

	// tun handler
	for _, tunConfig := range config.Tun {
		if tunConfig.Enabled != nil && !*tunConfig.Enabled {
			continue
		}
		if ctx.Err() != nil {
			stop()
			return
		}
		tunResolver := dnsResolver
		if server := strings.TrimSpace(tunConfig.DnsServer); server != "" {
			tunResolver, err = dnsResolverPool.Get(server, 600*time.Second)
			if err != nil {
				log.Error().Err(err).Str("tun_name", tunConfig.Name).Str("dns_server", tunConfig.DnsServer).Msg("tun dns_server load error")
				exit()
				os.Exit(255)
			}
		}
		// The binding is a first guess taken before the tun repairs routes; a
		// stale route left by an earlier run can point it at a gone address.
		// The tun binds again once its routes are in place and refuses direct
		// dials while unbound, so a failure here does not stop it.
		localdialer := *dialer
		if ip, err := GetPreferedLocalIP("1.1.1.1"); err != nil {
			log.Warn().Err(err).Str("tun_name", tunConfig.Name).Msg("tun get prefered ip error")
		} else if runtime.GOOS != "darwin" {
			log.Info().Str("tun_name", tunConfig.Name).NetIPAddr("tun_local_ip", ip).Msg("tun set local dialer interface ip")
			localdialer.Interface = ip.String()
		} else if name, err := GetNetInterfaceByLocalIP(ip); err != nil {
			log.Warn().Err(err).Str("tun_name", tunConfig.Name).NetIPAddr("tun_local_ip", ip).Msg("tun get prefered inerface error")
		} else {
			log.Info().Str("tun_name", tunConfig.Name).NetIPAddr("tun_local_ip", ip).Str("tun_local_interface", name).Msg("tun set local dialer interface ip")
			localdialer.Interface = name
		}
		h := &TunHandler{
			Config:      tunConfig,
			DataLogger:  dataLogger,
			GeoResolver: geoResolver,
			DnsResolver: tunResolver,
			LocalDialer: &localdialer,
			Dialers:     dialers,
			Functions:   functions,
		}

		if tunConfig.Mesh {
			h.meshPin = meshPin
			if err = h.setupMeshSelf(config.Dialer["net"], config.Tunnel); err != nil {
				log.Fatal().Err(err).Msg("tun mesh entry setup error")
			}
		}
		if err = h.Load(ctx); err != nil {
			if ctx.Err() != nil {
				stop()
				return
			}
			log.Error().Err(err).Str("tun_name", tunConfig.Name).Msg("tun handler load error")
			exit()
			os.Exit(255)
		}

		log.Info().Str("version", version).Str("tun_name", h.name).Int("tun_mtu", int(h.mtu.Load())).Msg("liner create and serve tun")

		done := make(chan struct{})
		go func() {
			defer close(done)
			h.Serve(ctx)
		}()
		// at exit
		atexit["90-unload-tun-device-"+h.name] = func() error {
			err := h.Unload()
			<-done
			return err
		}
	}

	if notify != nil {
		notify.WriteString("liner listeners ready\n")
	}

	for _, job := range config.Cron {
		spec, command := job.Spec, job.Command
		runner.AddFunc(spec, func() {
			command := command
			if strings.Contains(command, "{{") {
				tmpl, err := functions.ParseTemplate(command, command)
				if err != nil {
					log.Error().Str("command", command).Err(err).Msg("parse cron_command error")
					return
				}
				var sb strings.Builder
				err = tmpl.Execute(&sb, struct{}{})
				if err != nil {
					log.Error().Str("command", command).Err(err).Msg("render cron_command error")
					return
				}
				log.Info().Str("cron_command", command).Str("output", sb.String()).Msg("eval cron_command OK")
				command = strings.TrimSpace(sb.String())
				if command == "" || command == "true" {
					return
				}
			}
			cmd := exec.CommandContext(context.Background(), "/bin/bash", "-c", command)
			if err := cmd.Run(); err != nil {
				log.Warn().Strs("cmd_args", cmd.Args).Err(err).Msg("exec cron_command error")
				return
			}
			log.Info().Str("cron_command", command).Msg("exec cron_command OK")
		})
		log.Info().Str("cron_spec", spec).Str("cron_command", command).Msg("add cron job OK")
	}
	go runner.Run()

	// Set Process Name
	if name := config.Global.SetProcessName; name != "" {
		SetProcessName(name)
	}

	<-ctx.Done()
	stop()
}

func waitNetTunnels(ctx context.Context, done []<-chan struct{}) error {
	if ctx.Err() == nil { // TUN startup errors call exit without canceling.
		return nil
	}
	timeout := time.After(time.Second)
	for _, ch := range done {
		select {
		case <-ch:
		case <-timeout:
			return context.DeadlineExceeded
		}
	}
	return nil
}
