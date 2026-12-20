package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"expvar"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/phuslu/log"
	"github.com/phuslu/lru"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/smallnest/ringbuffer"
)

type HTTPWebHandler struct {
	Config          HTTPConfig
	DnsResolverPool *DnsResolverPool
	MemoryDialers   *MemoryDialers
	MemoryLogWriter *ringbuffer.RingBuffer
	Transport       *http.Transport
	Functions       *Functions

	wildcards []struct {
		location string
		handler  HTTPHandler
	}
	mux *http.ServeMux
}

func (h *HTTPWebHandler) Load(ctx context.Context) error {
	type router struct {
		location string
		handler  HTTPHandler
	}

	var routers []router
	for _, web := range h.Config.Web {
		router := router{
			location: web.Location,
		}
		switch {
		case web.Dav.Enabled:
			router.handler = &HTTPWebDavHandler{
				Root: web.Dav.Root,
				Cors: web.Dav.Cors,
			}
			if table := web.Dav.AuthTable; table != "" {
				router.handler = &HTTPWebMiddlewareAuthTable{
					Handler:                       router.handler,
					Location:                      router.location,
					AuthTable:                     table,
					AllowAttr:                     "allow_webdav",
					AllowUnauthenticatedPreflight: web.Dav.Cors,
				}
			}
		case web.Doh.Enabled:
			router.handler = &HTTPWebDohHandler{
				Policy:          web.Doh.Policy,
				ProxyPass:       web.Doh.ProxyPass,
				CacheSize:       web.Doh.CacheSize,
				Functions:       h.Functions,
				DnsResolverPool: h.DnsResolverPool,
			}
		case web.Index.Root != "" || web.Index.Body != "" || web.Index.File != "":
			router.handler = &HTTPWebIndexHandler{
				Location:     web.Location,
				Root:         web.Index.Root,
				Headers:      web.Index.Headers,
				Charset:      web.Index.Charset,
				Body:         web.Index.Body,
				File:         web.Index.File,
				MarkdownHTML: web.Index.MarkdownHtml,
				Functions:    h.Functions,
			}
			if table := web.Index.AuthTable; table != "" {
				router.handler = &HTTPWebMiddlewareAuthTable{
					Handler:   router.handler,
					Location:  router.location,
					AuthTable: table,
					AllowAttr: "allow_index",
				}
			}
			if tcpCongestion := web.Index.TcpCongestion; tcpCongestion != "" {
				router.handler = &HTTPWebMiddlewareTcpCongestion{
					Handler:       router.handler,
					Location:      router.location,
					TcpCongestion: tcpCongestion,
				}
			}
			if cdnjs := web.Index.CdnjsZip; cdnjs != "" {
				router.handler = &HTTPWebMiddlewareCDNJS{
					Handler:  router.handler,
					Location: router.location,
					CdnjsZip: cdnjs,
				}
			}
		case web.Proxy.Pass != "":
			router.handler = &HTTPWebProxyHandler{
				MemoryDialers: h.MemoryDialers,
				Transport:     h.Transport,
				Functions:     h.Functions,
				Pass:          web.Proxy.Pass,
				StripPrefix:   web.Proxy.StripPrefix,
				SetHeaders:    web.Proxy.SetHeaders,
				DumpFailure:   web.Proxy.DumpFailure,
			}
			if table := web.Proxy.AuthTable; table != "" {
				router.handler = &HTTPWebMiddlewareAuthTable{
					Handler:   router.handler,
					Location:  router.location,
					AuthTable: table,
					AllowAttr: "allow_proxy",
				}
			}
			if tcpCongestion := web.Proxy.TcpCongestion; tcpCongestion != "" {
				router.handler = &HTTPWebMiddlewareTcpCongestion{
					Handler:       router.handler,
					Location:      router.location,
					TcpCongestion: tcpCongestion,
				}
			}
			if tiny := web.Proxy.TinyAuth; tiny != "" {
				router.handler = &HTTPWebMiddlewareTinyAuth{
					Handler:   router.handler,
					Location:  router.location,
					TinyAuth:  tiny,
					Transport: h.Transport,
				}
			}
		case web.Shell.Enabled:
			router.handler = &HTTPWebShellHandler{
				Location:  web.Location,
				Functions: h.Functions,
				Command:   web.Shell.Command,
				Home:      web.Shell.Home,
				Values:    web.Shell.Values,
			}
			if table := web.Shell.AuthTable; table != "" {
				router.handler = &HTTPWebMiddlewareAuthTable{
					Handler:   router.handler,
					Location:  router.location,
					AuthTable: table,
					AllowAttr: "allow_webshell",
				}
			}
			if tiny := web.Shell.TinyAuth; tiny != "" {
				router.handler = &HTTPWebMiddlewareTinyAuth{
					Handler:   router.handler,
					Location:  router.location,
					TinyAuth:  tiny,
					Transport: h.Transport,
				}
			}
			router.handler = &HTTPWebMiddlewareCDNJS{
				Handler:  router.handler,
				Location: router.location,
				CdnjsZip: "",
			}
		case web.Cgi.Root != "" || web.Cgi.File != "":
			router.handler = &HTTPWebCgiHandler{
				Location:       web.Location,
				Root:           web.Cgi.Root,
				File:           web.Cgi.File,
				Timeout:        web.Cgi.Timeout,
				MaxConcurrency: web.Cgi.MaxConcurrency,
				Env:            web.Cgi.Env,
			}
			if table := web.Cgi.AuthTable; table != "" {
				router.handler = &HTTPWebMiddlewareAuthTable{
					Handler:   router.handler,
					Location:  router.location,
					AuthTable: table,
					AllowAttr: "allow_cgi",
				}
			}
		case web.Logtail.Enabled:
			router.handler = &HTTPWebLogtailHandler{
				Location:        web.Location,
				MemoryLogWriter: h.MemoryLogWriter,
			}
			if table := web.Logtail.AuthTable; table != "" {
				router.handler = &HTTPWebMiddlewareAuthTable{
					Handler:   router.handler,
					Location:  router.location,
					AuthTable: table,
					AllowAttr: "allow_logtail",
				}
			}
		default:
			log.Info().Str("web_location", web.Location).Msgf("web location is not enabled, skip.")
			continue
		}
		routers = append(routers, router)
	}

	var root HTTPHandler
	h.mux = http.NewServeMux()
	for _, x := range routers {
		err := x.handler.Load(ctx)
		if err != nil {
			log.Fatal().Err(err).Str("web_location", x.location).Msgf("%T.Load() return error: %+v", x.handler, err)
		}
		log.Info().Str("web_location", x.location).Msgf("%T.Load() ok", x.handler)

		if x.location == "/" {
			root = x.handler
			continue
		}

		if strings.ContainsAny(x.location, "*?[]") {
			h.wildcards = append(h.wildcards, x)
			continue
		}

		h.mux.Handle(x.location, x.handler)
	}

	h.mux.HandleFunc("/debug/", func(rw http.ResponseWriter, req *http.Request) {
		ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
		if !ri.RemoteAddr.Addr().IsLoopback() && !ri.RemoteAddr.Addr().IsPrivate() {
			http.Error(rw, "403 forbidden", http.StatusForbidden)
			return
		}

		switch req.URL.Path {
		case "/debug/vars":
			expvar.Handler().ServeHTTP(rw, req)
		case "/debug/pprof/cmdline":
			pprof.Cmdline(rw, req)
		case "/debug/pprof/profile":
			pprof.Profile(rw, req)
		case "/debug/pprof/symbol":
			pprof.Symbol(rw, req)
		case "/debug/pprof/trace":
			pprof.Trace(rw, req)
		default:
			pprof.Index(rw, req)
		}
	})

	h.mux.HandleFunc("/", func(rw http.ResponseWriter, req *http.Request) {

		if root != nil {
			root.ServeHTTP(rw, req)
			return
		}

		http.NotFound(rw, req)
	})

	return nil
}

func (h *HTTPWebHandler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if config := h.Config.ServerConfig[req.Host]; !config.DisableHttp3 && req.ProtoMajor != 3 && req.TLS != nil {
		if addr, ok := req.Context().Value(http.LocalAddrContextKey).(net.Addr).(*net.TCPAddr); ok {
			h3addr := ":" + strconv.Itoa(addr.Port)
			for _, s := range h.Config.Http3Listen {
				if strings.HasPrefix(s, ":") || strings.HasPrefix(s, "0.0.0.0:") || strings.HasPrefix(s, "[::]:") {
					h3addr = s
					break
				}
			}
			rw.Header().Add("alt-svc", `h3="`+h3addr+`"`)
		}
	}
	for _, x := range h.wildcards {
		if WildcardMatch(x.location, req.URL.Path) {
			x.handler.ServeHTTP(rw, req)
			return
		}
	}
	h.mux.ServeHTTP(rw, req)
}

var _ HTTPHandler = (*HTTPWebMiddlewareCDNJS)(nil)

var HTTPCDNJSReplacerContextKey any = &HTTPContextKey{"http-cdnjs-replacer"}
var HTTPCDNJSFilesytems = xsync.NewMap[string, fs.FS]()

type HTTPWebMiddlewareCDNJS struct {
	Handler  HTTPHandler
	Location string

	CdnjsZip string

	prefix     string
	filesystem fs.FS
	replacer   *strings.Replacer
}

//go:embed cdnjs.zip
var cdnjsZip []byte

func (m *HTTPWebMiddlewareCDNJS) Load(ctx context.Context) error {
	m.prefix = strings.TrimSuffix(m.Location, "/") + "/.cdnjs/"

	m.filesystem, _ = HTTPCDNJSFilesytems.LoadOrCompute(m.CdnjsZip, func() (fs.FS, bool) {
		if m.CdnjsZip != "" {
			if data, err := os.ReadFile(m.CdnjsZip); err == nil {
				if zipreader, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
					return zipreader, false
				}
			}
		}
		zipreader, _ := zip.NewReader(bytes.NewReader(cdnjsZip), int64(len(cdnjsZip)))
		return zipreader, false
	})

	replaces := make([]string, 0)
	if entries, err := fs.ReadDir(m.filesystem, "."); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				replaces = append(replaces, "https://"+entry.Name()+"/", m.prefix+entry.Name()+"/")
			}
		}
	}
	m.replacer = strings.NewReplacer(replaces...)

	return m.Handler.Load(context.WithValue(ctx, HTTPCDNJSReplacerContextKey, m.replacer))
}

func (m *HTTPWebMiddlewareCDNJS) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	if strings.HasPrefix(req.RequestURI, m.prefix) {
		name := req.RequestURI[len(m.prefix):]
		file, err := m.filesystem.Open(name)
		if err != nil {
			http.Redirect(rw, req, "https://"+name, http.StatusFound)
			return
		}
		defer file.Close()
		rw.Header().Set("cache-control", "public, max-age=30672000")
		rw.Header().Set("access-control-allow-origin", "*")
		if fi, err := file.Stat(); err == nil {
			rw.Header().Set("last-modified", fi.ModTime().Format(time.RFC1123))
			rw.Header().Set("content-length", strconv.FormatInt(fi.Size(), 10))
		}
		rw.Header().Set("content-type", cmp.Or(GetMimeTypeByExtension(path.Ext(name)), "text/plain; charset=utf-8"))
		io.Copy(rw, file)
		return
	}
	m.Handler.ServeHTTP(rw, req)
}

var _ HTTPHandler = (*HTTPWebMiddlewareAuthTable)(nil)

type HTTPWebMiddlewareAuthTable struct {
	Handler  HTTPHandler
	Location string

	AuthTable string
	AllowAttr string

	AllowUnauthenticatedPreflight bool

	prefix      string
	userchecker AuthUserChecker
}

func (m *HTTPWebMiddlewareAuthTable) Load(ctx context.Context) error {
	m.prefix = strings.TrimSuffix(m.Location, "/") + "/"
	if m.AuthTable != "" {
		loader := NewAuthUserLoaderFromTable(m.AuthTable)
		_, err := loader.LoadAuthUsers(ctx)
		if err != nil {
			return err
		}
		m.userchecker = &AuthUserLoadChecker{loader}
	}

	return m.Handler.Load(ctx)
}

func (m *HTTPWebMiddlewareAuthTable) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// Browser preflight requests cannot carry Authorization.
	if m.AllowUnauthenticatedPreflight && strings.HasPrefix(req.RequestURI, m.prefix) && req.Method == http.MethodOptions && req.Header.Get("Origin") != "" && req.Header.Get("Access-Control-Request-Method") != "" {
		m.Handler.ServeHTTP(rw, req)
		return
	}
	if strings.HasPrefix(req.RequestURI, m.prefix) && m.userchecker != nil {
		ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
		err := m.userchecker.CheckAuthUser(req.Context(), &ri.AuthUserInfo)
		if err == nil && m.AllowAttr != "" {
			if allow := ri.AuthUserInfo.Attrs[m.AllowAttr]; allow != "1" {
				err = fmt.Errorf("%q is not true of user: %#v", m.AllowAttr, ri.AuthUserInfo.Username)
			}
		}
		if err != nil {
			rw.Header().Set("www-authenticate", `Basic realm="Login to continue"`)
			http.Error(rw, "401 unauthorised: "+err.Error(), http.StatusUnauthorized)
			return
		}
	}
	m.Handler.ServeHTTP(rw, req)
}

var _ HTTPHandler = (*HTTPWebMiddlewareTcpCongestion)(nil)

type HTTPWebMiddlewareTcpCongestion struct {
	Handler  HTTPHandler
	Location string

	TcpCongestion string

	prefix string
}

func (m *HTTPWebMiddlewareTcpCongestion) Load(ctx context.Context) error {
	m.prefix = strings.TrimSuffix(m.Location, "/") + "/"
	if m.TcpCongestion != "" {
		// TODO
	}

	return m.Handler.Load(ctx)
}

func (m *HTTPWebMiddlewareTcpCongestion) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	if ri.ConnOps.SupportTCP() && strings.HasPrefix(req.RequestURI, m.prefix) && m.TcpCongestion != "" {
		log.Debug().Context(ri.LogContext).Str("web_tcp_congestion", m.TcpCongestion).Msg("execute web_tcp_congestion middleware")
		if options := strings.Fields(m.TcpCongestion); len(options) >= 1 {
			switch name := options[0]; name {
			case "brutal":
				if len(options) < 2 {
					log.Error().Context(ri.LogContext).Strs("web_tcp_congestion_options", options).Msg("parse web_tcp_congestion error")
					http.Error(rw, "invalid tcp_congestion value", http.StatusBadGateway)
					return
				}
				if rate, _ := strconv.Atoi(options[1]); rate > 0 {
					gain := 20 // hysteria2 default
					if len(options) >= 3 {
						if n, _ := strconv.Atoi(options[2]); n > 0 {
							gain = n
						}
					}
					if err := ri.ConnOps.SetTcpCongestion(name, uint64(rate), uint32(gain)); err != nil {
						log.Error().Context(ri.LogContext).Strs("web_tcp_congestion_options", options).Msg("set web_tcp_congestion error")
						http.Error(rw, err.Error(), http.StatusBadGateway)
						return
					}
					log.Debug().NetIPAddr("remote_ip", ri.RealIP).Strs("web_tcp_congestion_options", options).Msg("set web_tcp_congestion ok")
				}
			default:
				if err := ri.ConnOps.SetTcpCongestion(name); err != nil {
					log.Error().Context(ri.LogContext).Strs("web_tcp_congestion_options", options).Msg("set web_tcp_congestion error")
					http.Error(rw, err.Error(), http.StatusBadGateway)
					return
				}
			}
		}
	}
	m.Handler.ServeHTTP(rw, req)
}

var _ HTTPHandler = (*HTTPWebMiddlewareTinyAuth)(nil)

type HTTPWebMiddlewareTinyAuth struct {
	Handler  HTTPHandler
	Location string

	TinyAuth  string
	Transport *http.Transport

	prefix   string
	userinfo *lru.TTLCache[string, *TinyAuthUserInfo] // key: tinyauth-session-<id>=<uuid>
}

// TinyAuthUserInfo is tinyauth user info, see https://demo.tinyauth.app/api/context/user
type TinyAuthUserInfo struct {
	Status  int    `json:"status"`
	Message string `json:"message"`
	Auth    struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		Name          string `json:"name"`
		Email         string `json:"email"`
		ProviderID    string `json:"providerId"`
	} `json:"auth"`
	Oauth struct {
		Active      bool   `json:"active"`
		DisplayName string `json:"displayName"`
	} `json:"oauth"`
	Totp struct {
		Pending bool `json:"pending"`
	} `json:"totp"`
	Tailscale struct {
	} `json:"tailscale"`
}

// Only the original web middleware displays the response body on failure.
func queryTinyAuth(ctx context.Context, transport *http.Transport, host, cookie string, limit int64) (*TinyAuthUserInfo, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%s/api/context/user", host), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Add("Cookie", cookie)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, nil, fmt.Errorf("invaild tinyauth response: %w", err)
	}
	defer resp.Body.Close()
	var body io.Reader = resp.Body
	if limit > 0 {
		body = io.LimitReader(body, limit+1)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, nil, fmt.Errorf("invaild tinyauth response: %w", err)
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, nil, fmt.Errorf("tinyauth response exceeds %d bytes", limit)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, data, fmt.Errorf("invalid tinyauth status: %d", resp.StatusCode)
	}
	info := new(TinyAuthUserInfo)
	err = json.Unmarshal(data, info)
	if err != nil {
		return nil, data, fmt.Errorf("invalid tinyauth JSON")
	}
	return info, nil, nil
}

func (m *HTTPWebMiddlewareTinyAuth) Load(ctx context.Context) error {
	m.prefix = strings.TrimSuffix(m.Location, "/") + "/"
	m.userinfo = lru.NewTTLCache[string, *TinyAuthUserInfo](2048)
	return m.Handler.Load(ctx)
}

func (m *HTTPWebMiddlewareTinyAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	if strings.HasPrefix(req.RequestURI, m.prefix) {
		loginURL := fmt.Sprintf("https://%s/login?redirect_uri=%s", m.TinyAuth, url.QueryEscape((&url.URL{
			Scheme:   "https",
			Host:     req.Host,
			Path:     cmp.Or(req.URL.Path, "/"),
			RawQuery: req.URL.RawQuery,
		}).String()))
		var cookie string
		for _, c := range req.Cookies() {
			if strings.HasPrefix(c.Name, "tinyauth-session-") {
				cookie = c.Name + "=" + c.Value
				break
			}
		}
		if cookie == "" {
			http.Redirect(rw, req, loginURL, http.StatusTemporaryRedirect)
			return
		}
		info, err, _ := m.userinfo.GetOrLoad(req.Context(), cookie, func(ctx context.Context, cookie string) (*TinyAuthUserInfo, time.Duration, error) {
			info, body, err := queryTinyAuth(ctx, m.Transport, m.TinyAuth, cookie, 0)
			if err != nil {
				if body != nil {
					return nil, 0, fmt.Errorf("invaild tinyauth response: %s", body)
				}
				return nil, 0, err
			}
			return info, 15 * time.Minute, nil
		})
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadGateway)
			return
		}
		if info.Status != http.StatusOK || !info.Auth.Authenticated || info.Totp.Pending {
			http.Redirect(rw, req, loginURL, http.StatusTemporaryRedirect)
			// http.Error(rw, "invaild username or password", http.StatusForbidden)
			return
		}
	}
	m.Handler.ServeHTTP(rw, req)
}

var _ HTTPHandler = (*HTTPWebMiddlewareForwardAuth)(nil)

type HTTPWebMiddlewareForwardAuth struct {
	Handler  HTTPHandler
	Location string

	ForwardAuth string
	Transport   *http.Transport

	prefix string
}

func (m *HTTPWebMiddlewareForwardAuth) Load(ctx context.Context) error {
	m.prefix = strings.TrimSuffix(m.Location, "/") + "/"
	return m.Handler.Load(ctx)
}

func (m *HTTPWebMiddlewareForwardAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	authorize := func(rw http.ResponseWriter, req *http.Request) bool {
		req2, err := http.NewRequestWithContext(req.Context(), req.Method, m.ForwardAuth, nil)
		if err != nil {
			http.Error(rw, fmt.Sprintf("forward auth request failed: %v", err), http.StatusBadGateway)
			return false
		}
		req2.Header = req.Header.Clone()
		req2.Header.Del("Content-Length")
		req2.Header.Set("X-Forwarded-Host", req.Host)
		req2.Header.Set("X-Forwarded-URI", cmp.Or(req.URL.RequestURI(), "/"))
		req2.Header.Set("X-Forwarded-Proto", cmp.Or(req2.Header.Get("X-Forwarded-Proto"), "https"))
		if xff := req2.Header.Get("X-Forwarded-For"); xff != "" {
			req2.Header.Set("X-Forwarded-For", xff+", "+ri.RealIP.String())
		} else {
			req2.Header.Set("X-Forwarded-For", ri.RealIP.String())
		}
		req2.Header.Set("X-Real-IP", ri.RealIP.String())
		resp, err := m.Transport.RoundTrip(req2)
		if err != nil {
			http.Error(rw, fmt.Sprintf("forward auth request failed: %v", err), http.StatusBadGateway)
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			rwHeader := rw.Header()
			for key := range rwHeader {
				delete(rwHeader, key)
			}
			maps.Copy(rwHeader, resp.Header)
			rw.WriteHeader(resp.StatusCode)
			io.Copy(rw, resp.Body)
			return false
		}
		io.Copy(io.Discard, resp.Body)
		for key, values := range resp.Header {
			switch strings.ToLower(key) {
			case "content-length", "content-type", "content-encoding", "transfer-encoding", "date", "server", "set-cookie":
				continue
			}
			req.Header.Del(key)
			for _, value := range values {
				req.Header.Add(key, value)
			}
		}
		return true
	}

	if strings.HasPrefix(req.RequestURI, m.prefix) {
		if !authorize(rw, req) {
			return
		}
	}
	m.Handler.ServeHTTP(rw, req)
}
