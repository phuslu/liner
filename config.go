package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

type HTTPConfig struct {
	Listen       []string `json:"listen" yaml:"listen"`
	Http3Listen  []string `json:"http3_listen" yaml:"http3_listen"`
	ServerName   []string `json:"server_name" yaml:"server_name"`
	Keyfile      string   `json:"keyfile" yaml:"keyfile"`
	Certfile     string   `json:"certfile" yaml:"certfile"`
	PSK          string   `json:"psk" yaml:"psk"`
	ServerConfig map[string]struct {
		Keyfile        string `json:"keyfile" yaml:"keyfile"`
		Certfile       string `json:"certfile" yaml:"certfile"`
		DisableHttp2   bool   `json:"disable_http2" yaml:"disable_http2"`
		DisableHttp3   bool   `json:"disable_http3" yaml:"disable_http3"`
		DisableTls11   bool   `json:"disable_tls11" yaml:"disable_tls11"`
		PreferChacha20 bool   `json:"prefer_chacha20" yaml:"prefer_chacha20"`
	} `json:"server_config" yaml:"server_config"`
	Forward struct {
		Policy          string `json:"policy" yaml:"policy"`
		AuthTable       string `json:"auth_table" yaml:"auth_table"`
		Dialer          string `json:"dialer" yaml:"dialer"`
		TcpCongestion   string `json:"tcp_congestion" yaml:"tcp_congestion"`
		TcpNotsentLowat int64  `json:"tcp_notsent_lowat" yaml:"tcp_notsent_lowat"`
		SpeedLimit      int64  `json:"speed_limit" yaml:"speed_limit"`
		DisableIpv6     bool   `json:"disable_ipv6" yaml:"disable_ipv6"`
		PreferIpv6      bool   `json:"prefer_ipv6" yaml:"prefer_ipv6"`
		Log             bool   `json:"log" yaml:"log"`
		LogInterval     int64  `json:"log_interval" yaml:"log_interval"`
		IoCopyBuffer    int    `json:"io_copy_buffer" yaml:"io_copy_buffer"`
		IdleTimeout     int64  `json:"idle_timeout" yaml:"idle_timeout"`
	} `json:"forward" yaml:"forward"`
	Tunnel struct {
		Enabled          bool     `json:"enabled" yaml:"enabled"`
		AuthTable        string   `json:"auth_table" yaml:"auth_table"`
		AllowListens     []string `json:"allow_listens" yaml:"allow_listens"`
		TcpCongestion    string   `json:"tcp_congestion" yaml:"tcp_congestion"`
		SpeedLimit       int64    `json:"speed_limit" yaml:"speed_limit"`
		IdleTimeout      int64    `json:"idle_timeout" yaml:"idle_timeout"`
		DisableKeepalive bool     `json:"disable_keepalive" yaml:"disable_keepalive"`
		Log              bool     `json:"log" yaml:"log"`
	} `json:"tunnel" yaml:"tunnel"`
	Web []struct {
		Location string             `json:"location" yaml:"location"`
		Console  *HTTPConsoleConfig `json:"console" yaml:"console"`
		Dav      struct {
			Enabled   bool   `json:"enabled" yaml:"enabled"`
			Root      string `json:"root" yaml:"root"`
			AuthTable string `json:"auth_table" yaml:"auth_table"`
			Cors      bool   `json:"cors" yaml:"cors"`
		} `json:"dav" yaml:"dav"`
		Doh struct {
			Enabled   bool   `json:"enabled" yaml:"enabled"`
			Policy    string `json:"policy" yaml:"policy"`
			ProxyPass string `json:"proxy_pass" yaml:"proxy_pass"`
			CacheSize int    `json:"cache_size" yaml:"cache_size"`
		} `json:"doh" yaml:"doh"`
		Index struct {
			Root          string `json:"root" yaml:"root"`
			AuthTable     string `json:"auth_table" yaml:"auth_table"`
			TcpCongestion string `json:"tcp_congestion" yaml:"tcp_congestion"`
			CdnjsZip      string `json:"cdnjs_zip" yaml:"cdnjs_zip"`
			Headers       string `json:"headers" yaml:"headers"`
			Charset       string `json:"charset" yaml:"charset"`
			Body          string `json:"body" yaml:"body"`
			File          string `json:"file" yaml:"file"`
			MarkdownHtml  bool   `json:"markdown_html" yaml:"markdown_html"`
		} `json:"index" yaml:"index"`
		Cgi struct {
			Root           string            `json:"root" yaml:"root"`
			File           string            `json:"file" yaml:"file"`
			AuthTable      string            `json:"auth_table" yaml:"auth_table"`
			Timeout        int               `json:"timeout" yaml:"timeout"`
			MaxConcurrency int               `json:"max_concurrency" yaml:"max_concurrency"`
			Env            map[string]string `json:"env" yaml:"env"`
		} `json:"cgi" yaml:"cgi"`
		Proxy struct {
			Pass          string `json:"pass" yaml:"pass"`
			AuthTable     string `json:"auth_table" yaml:"auth_table"`
			TcpCongestion string `json:"tcp_congestion" yaml:"tcp_congestion"`
			TinyAuth      string `json:"tiny_auth" yaml:"tiny_auth"`
			StripPrefix   string `json:"strip_prefix" yaml:"strip_prefix"`
			SetHeaders    string `json:"set_headers" yaml:"set_headers"`
			DumpFailure   bool   `json:"dump_failure" yaml:"dump_failure"`
		} `json:"proxy" yaml:"proxy"`
		Shell struct {
			Enabled   bool              `json:"enabled" yaml:"enabled"`
			AuthTable string            `json:"auth_table" yaml:"auth_table"`
			TinyAuth  string            `json:"tiny_auth" yaml:"tiny_auth"`
			Command   string            `json:"command" yaml:"command"`
			Home      string            `json:"home" yaml:"home"`
			Values    map[string]string `json:"values" yaml:"values"`
		} `json:"shell" yaml:"shell"`
		Logtail struct {
			Enabled   bool   `json:"enabled" yaml:"enabled"`
			AuthTable string `json:"auth_table" yaml:"auth_table"`
		} `json:"logtail" yaml:"logtail"`
	} `json:"web" yaml:"web"`
}

type HTTPConsoleConfig struct {
	Enabled      bool                        `json:"enabled" yaml:"enabled"`
	Direct       *bool                       `json:"direct" yaml:"direct"`
	TinyAuth     string                      `json:"tiny_auth" yaml:"tiny_auth"`
	AdminTable   string                      `json:"admin_table" yaml:"admin_table"`
	DeviceTable  string                      `json:"device_table" yaml:"device_table"`
	DefaultAllow *string                     `json:"default_allow" yaml:"default_allow"`
	Export       string                      `json:"export" yaml:"export"`
	Subnet       string                      `json:"subnet" yaml:"subnet"`
	LAN          string                      `json:"lan" yaml:"lan"`
	Reserved     map[string]string           `json:"reserved" yaml:"reserved"`
	Groups       map[string]HTTPConsoleGroup `json:"groups" yaml:"groups"`
}

type HTTPConsoleGroup struct {
	Expose   bool              `json:"expose" yaml:"expose"`
	Subnet   string            `json:"subnet" yaml:"subnet"`
	LAN      string            `json:"lan" yaml:"lan"`
	Reserved map[string]string `json:"reserved" yaml:"reserved"`
}

type SniConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	Forward struct {
		Policy      string `json:"policy" yaml:"policy"`
		Dialer      string `json:"dialer" yaml:"dialer"`
		DisableIpv6 bool   `json:"disable_ipv6" yaml:"disable_ipv6"`
		PreferIpv6  bool   `json:"prefer_ipv6" yaml:"prefer_ipv6"`
		Log         bool   `json:"log" yaml:"log"`
	} `json:"forward" yaml:"forward"`
}

type SocksConfig struct {
	Listen  []string `json:"listen" yaml:"listen"`
	PSK     string   `json:"psk" yaml:"psk"`
	Forward struct {
		Policy      string `json:"policy" yaml:"policy"`
		AuthTable   string `json:"auth_table" yaml:"auth_table"`
		Dialer      string `json:"dialer" yaml:"dialer"`
		SpeedLimit  int64  `json:"speed_limit" yaml:"speed_limit"`
		UdpTimeout  int    `json:"udp_timeout" yaml:"udp_timeout"`
		DisableIpv6 bool   `json:"disable_ipv6" yaml:"disable_ipv6"`
		PreferIpv6  bool   `json:"prefer_ipv6" yaml:"prefer_ipv6"`
		Log         bool   `json:"log" yaml:"log"`
	} `json:"forward" yaml:"forward"`
}

type RedsocksConfig struct {
	Listen  []string `json:"listen" yaml:"listen"`
	Forward struct {
		Dialer string `json:"dialer" yaml:"dialer"`
		Log    bool   `json:"log" yaml:"log"`
	} `json:"forward" yaml:"forward"`
}

type TProxyConfig struct {
	Listen  []string `json:"listen" yaml:"listen"`
	Forward struct {
		Dialer      string `json:"dialer" yaml:"dialer"`
		UdpTimeout  int    `json:"udp_timeout" yaml:"udp_timeout"`
		DisableIpv6 bool   `json:"disable_ipv6" yaml:"disable_ipv6"`
		PreferIpv6  bool   `json:"prefer_ipv6" yaml:"prefer_ipv6"`
		Log         bool   `json:"log" yaml:"log"`
	} `json:"forward" yaml:"forward"`
}

type StreamConfig struct {
	Listen        []string `json:"listen" yaml:"listen"`
	Keyfile       string   `json:"keyfile" yaml:"keyfile"`
	Certfile      string   `json:"certfile" yaml:"certfile"`
	ProxyPass     string   `json:"proxy_pass" yaml:"proxy_pass"`
	ProxyProtocol uint     `json:"proxy_protocol" yaml:"proxy_protocol"`
	DialTimeout   int      `json:"dial_timeout" yaml:"dial_timeout"`
	Dialer        string   `json:"dialer" yaml:"dialer"`
	SpeedLimit    int64    `json:"speed_limit" yaml:"speed_limit"`
	Log           bool     `json:"log" yaml:"log"`
}

type TunConfig struct {
	CaptivePortalProbeURL string   `json:"captive_portal_probe_url" yaml:"captive_portal_probe_url"`
	Killswitch            bool     `json:"killswitch" yaml:"killswitch"`
	Enabled               *bool    `json:"enabled" yaml:"enabled"`
	Mesh                  bool     `json:"mesh" yaml:"mesh"`
	Name                  string   `json:"name" yaml:"name"`
	Address               string   `json:"address" yaml:"address"`
	DisableIpv6           bool     `json:"disable_ipv6" yaml:"disable_ipv6"`
	DisableUdp            bool     `json:"disable_udp" yaml:"disable_udp"`
	Routes                []string `json:"routes" yaml:"routes"`
	RouteMetric           int      `json:"route_metric" yaml:"route_metric"`
	MTU                   int      `json:"mtu" yaml:"mtu"`
	StackQueueSize        int      `json:"stack_queue_size" yaml:"stack_queue_size"`
	DnsServer             string   `json:"dns_server" yaml:"dns_server"`
	Forward               struct {
		ProcessDialer []struct {
			Path   string `json:"path" yaml:"path"`
			Name   string `json:"name" yaml:"name"`
			Dialer string `json:"dialer" yaml:"dialer"`
		} `json:"process_dialer" yaml:"process_dialer"`
		DomainDialer []struct {
			Domain string `json:"domain" yaml:"domain"`
			Dialer string `json:"dialer" yaml:"dialer"`
		} `json:"domain_dialer" yaml:"domain_dialer"`
		Dialer         string `json:"dialer" yaml:"dialer"`
		DialTimeout    int    `json:"dial_timeout" yaml:"dial_timeout"`
		TcpTimeout     int    `json:"tcp_timeout" yaml:"tcp_timeout"`
		UdpTimeout     int    `json:"udp_timeout" yaml:"udp_timeout"`
		TcpMaxInFlight int    `json:"tcp_max_in_flight" yaml:"tcp_max_in_flight"`
		TcpBufferSize  int    `json:"tcp_buffer_size" yaml:"tcp_buffer_size"`
		DisableIpv6    bool   `json:"disable_ipv6" yaml:"disable_ipv6"`
		PreferIpv6     bool   `json:"prefer_ipv6" yaml:"prefer_ipv6"`
		Log            bool   `json:"log" yaml:"log"`
	} `json:"forward" yaml:"forward"`
}

type TunnelConfig struct {
	RemoteListen     []string `json:"remote_listen" yaml:"remote_listen"`
	ProxyPass        string   `json:"proxy_pass" yaml:"proxy_pass"`
	Resolver         string   `json:"resolver" yaml:"resolver"`
	DialTimeout      int      `json:"dial_timeout" yaml:"dial_timeout"`
	Dialer           string   `json:"dialer" yaml:"dialer"`
	SpeedLimit       int64    `json:"speed_limit" yaml:"speed_limit"`
	IdleTimeout      int64    `json:"idle_timeout" yaml:"idle_timeout"`
	DisableKeepalive bool     `json:"disable_keepalive" yaml:"disable_keepalive"`
	Log              bool     `json:"log" yaml:"log"`
}

type DnsConfig struct {
	Listen    []string `json:"listen" yaml:"listen"`
	Keyfile   string   `json:"keyfile" yaml:"keyfile"`
	Policy    string   `json:"policy" yaml:"policy"`
	ProxyPass string   `json:"proxy_pass" yaml:"proxy_pass"`
	CacheSize int      `json:"cache_size" yaml:"cache_size"`
	Log       bool     `json:"log" yaml:"log"`
}

type SshConfig struct {
	Listen           []string `json:"listen" yaml:"listen"`
	ServerVersion    string   `json:"server_version" yaml:"server_version"`
	TcpReadBuffer    int      `json:"tcp_read_buffer" yaml:"tcp_read_buffer"`
	TcpWriteBuffer   int      `json:"tcp_write_buffer" yaml:"tcp_write_buffer"`
	TcpCongestion    string   `json:"tcp_congestion" yaml:"tcp_congestion"`
	DisableKeepalive bool     `json:"disable_keepalive" yaml:"disable_keepalive"`
	BannerFile       string   `json:"banner_file" yaml:"banner_file"`
	HostKey          string   `json:"host_key" yaml:"host_key"`
	AuthTable        string   `json:"auth_table" yaml:"auth_table"`
	AuthPam          bool     `json:"auth_pam" yaml:"auth_pam"`
	AuthPamLoginName string   `json:"auth_pam_login_name" yaml:"auth_pam_login_name"`
	AuthorizedKeys   string   `json:"authorized_keys" yaml:"authorized_keys"`
	AcceptEnv        string   `json:"accept_env" yaml:"accept_env"`
	Env              string   `json:"env" yaml:"env"`
	EnvFile          string   `json:"env_file" yaml:"env_file"`
	Home             string   `json:"home" yaml:"home"`
	Shell            string   `json:"shell" yaml:"shell"`
	RunAs            string   `json:"run_as" yaml:"run_as"`
	Log              bool     `json:"log" yaml:"log"`
}

type Config struct {
	Global struct {
		Hosts map[string]string `json:"hosts,omitempty" yaml:"hosts,omitempty"`

		LogDir           string `json:"log_dir" yaml:"log_dir"`
		LogLevel         string `json:"log_level" yaml:"log_level"`
		LogBackups       int    `json:"log_backups" yaml:"log_backups"`
		LogMaxsize       int64  `json:"log_maxsize" yaml:"log_maxsize"`
		LogLocaltime     bool   `json:"log_localtime" yaml:"log_localtime"`
		LogChannelSize   uint   `json:"log_channel_size" yaml:"log_channel_size"`
		LogToStderr      bool   `json:"log_to_stderr" yaml:"log_to_stderr"`
		ForbidLocalAddr  bool   `json:"forbid_local_addr" yaml:"forbid_local_addr"`
		DialTimeout      int    `json:"dial_timeout" yaml:"dial_timeout"`
		DialReadBuffer   int    `json:"dial_read_buffer" yaml:"dial_read_buffer"` // Danger, see https://issues.apache.org/jira/browse/KAFKA-16496
		DialWriteBuffer  int    `json:"dial_write_buffer" yaml:"dial_write_buffer"`
		DnsServer        string `json:"dns_server" yaml:"dns_server"`
		DnsCacheDuration string `json:"dns_cache_duration" yaml:"dns_cache_duration"`
		DnsCacheSize     int    `json:"dns_cache_size" yaml:"dns_cache_size"`
		TcpReadBuffer    int    `json:"tcp_read_buffer" yaml:"tcp_read_buffer"`
		TcpWriteBuffer   int    `json:"tcp_write_buffer" yaml:"tcp_write_buffer"`
		TlsInsecure      bool   `json:"tls_insecure" yaml:"tls_insecure"`
		TlsCacheSize     int    `json:"tls_cache_size" yaml:"tls_cache_size"`
		AutocertDir      string `json:"autocert_dir" yaml:"autocert_dir"`
		GeoipDir         string `json:"geoip_dir" yaml:"geoip_dir"`
		GeoipCacheSize   int    `json:"geoip_cache_size" yaml:"geoip_cache_size"`
		GeositeCacheSize int    `json:"geosite_cache_size" yaml:"geosite_cache_size"`
		IdleConnTimeout  int    `json:"idle_conn_timeout" yaml:"idle_conn_timeout"`
		MaxIdleConns     int    `json:"max_idle_conns" yaml:"max_idle_conns"`
		DisableBrutal    bool   `json:"disable_brutal" yaml:"disable_brutal"`
		DisableIpv6      bool   `json:"disable_ipv6" yaml:"disable_ipv6"`
		DisableHttp3     bool   `json:"disable_http3" yaml:"disable_http3"`
		DisableGeoip     bool   `json:"disable_geoip" yaml:"disable_geoip"`
		DisableGeosite   bool   `json:"disable_geosite" yaml:"disable_geosite"`
		SetProcessName   string `json:"set_process_name" yaml:"set_process_name"`
	} `json:"global" yaml:"global"`
	Cron []struct {
		Spec    string `json:"spec" yaml:"spec"`
		Command string `json:"command" yaml:"command"`
	} `json:"cron" yaml:"cron"`
	Dialer   map[string]string `json:"dialer" yaml:"dialer"`
	Sni      SniConfig         `json:"sni" yaml:"sni"`
	Https    []HTTPConfig      `json:"https" yaml:"https"`
	Http     []HTTPConfig      `json:"http" yaml:"http"`
	Socks    []SocksConfig     `json:"socks" yaml:"socks"`
	Redsocks []RedsocksConfig  `json:"redsocks" yaml:"redsocks"`
	Tproxy   []TProxyConfig    `json:"tproxy" yaml:"tproxy"`
	Tunnel   []TunnelConfig    `json:"tunnel" yaml:"tunnel"`
	Stream   []StreamConfig    `json:"stream" yaml:"stream"`
	Tun      []TunConfig       `json:"tun" yaml:"tun"`
	Ssh      []SshConfig       `json:"ssh" yaml:"ssh"`
	Dns      []DnsConfig       `json:"dns" yaml:"dns"`
}

func NewConfig(filename string) (*Config, error) {
	source := filename
	data, err := ReadFile(source)
	if err == nil {
		if s := strings.TrimSpace(string(data)); strings.HasPrefix(s, "https://") {
			source = s
			data, err = ReadFile(source)
		}
	}
	if err != nil {
		name := redactURL(source)
		switch e := err.(type) {
		case *fs.PathError:
			if e.Path != name {
				e = &fs.PathError{Op: e.Op, Path: name, Err: e.Err}
			}
			return nil, fmt.Errorf("read config %s: %w", name, e)
		case *url.Error:
			return nil, fmt.Errorf("read config %s: %w", name, e.Err)
		case readFileStatusError:
			return nil, fmt.Errorf("read config %s: unexpected http status: %d", name, e.code)
		default:
			return nil, fmt.Errorf("read config %s: %T", name, err)
		}
	}
	filenames := []string{filename}
	datas := [][]byte{data}

	if strings.HasSuffix(filename, ".yaml") || strings.HasSuffix(filename, ".json") {
		dir, ext := filename[:len(filename)-len(filepath.Ext(filename))]+".d", filepath.Ext(filename)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, entry := range entries {
				if name := entry.Name(); strings.HasSuffix(name, ext) {
					if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
						filenames = append(filenames, filepath.Join(dir, name))
						datas = append(datas, data)
					}
				}
			}
		}
	}

	configs := []*Config{}
	for i, data := range datas {
		c := new(Config)
		var err error
		switch {
		case strings.HasSuffix(filename, ".yaml"):
			err = yaml.Unmarshal(data, c)
		case strings.HasSuffix(filename, ".json"):
			err = json.Unmarshal(data, c)
		case filename == "-":
			if strings.HasPrefix(b2s(data), "{") {
				err = json.Unmarshal(data, c)
			} else {
				err = yaml.Unmarshal(data, c)
			}
		default:
			return nil, fmt.Errorf("format of %s not supportted", redactURL(filename))
		}
		if err != nil {
			name := redactURL(filenames[i])
			if e, ok := errors.AsType[yaml.Error](err); ok {
				msg := e.GetMessage()
				if t := e.GetToken(); t != nil && t.Position != nil {
					// Even without source context, tag conversions and overflows can echo the scalar.
					msg = strings.ReplaceAll(msg, strconv.Quote(t.Value), "[redacted]")
					if overflow, ok := e.(*yaml.OverflowError); ok {
						msg = strings.Replace(msg, overflow.SrcNum, "[redacted]", 1)
					}
					return nil, fmt.Errorf("%s:%d:%d: %s", name, t.Position.Line, t.Position.Column, msg)
				}
				return nil, fmt.Errorf("%s: %T", name, err)
			}
			var offset int64
			switch e := err.(type) {
			case *json.SyntaxError:
				offset = e.Offset
			case *json.UnmarshalTypeError:
				offset = e.Offset
			default:
				return nil, fmt.Errorf("%s: %T", name, err)
			}
			before := data[:min(max(offset-1, 0), int64(len(data)))]
			return nil, fmt.Errorf("%s:%d:%d: %s", name, 1+bytes.Count(before, []byte{'\n'}), len(before)-bytes.LastIndexByte(before, '\n'), err.Error())
		}
		configs = append(configs, c)
	}

	config := configs[0]
	for _, c := range configs[1:] {
		for name, addr := range c.Global.Hosts {
			if config.Global.Hosts == nil {
				config.Global.Hosts = make(map[string]string)
			}
			config.Global.Hosts[name] = addr
		}
		config.Cron = append(config.Cron, c.Cron...)
		for key, value := range c.Dialer {
			if config.Dialer == nil {
				config.Dialer = make(map[string]string)
			}
			config.Dialer[key] = value
		}
		config.Https = append(config.Https, c.Https...)
		config.Http = append(config.Http, c.Http...)
		config.Socks = append(config.Socks, c.Socks...)
		config.Redsocks = append(config.Redsocks, c.Redsocks...)
		config.Tproxy = append(config.Tproxy, c.Tproxy...)
		config.Tunnel = append(config.Tunnel, c.Tunnel...)
		config.Stream = append(config.Stream, c.Stream...)
		config.Tun = append(config.Tun, c.Tun...)
		config.Dns = append(config.Dns, c.Dns...)
		config.Ssh = append(config.Ssh, c.Ssh...)
	}

	read := func(s string) string {
		if !strings.HasPrefix(s, "@") {
			return s
		}
		data, err := os.ReadFile(s[1:])
		if err != nil {
			panic(err)
		}
		return string(data)
	}

	for i := range config.Http {
		config.Http[i].Forward.Policy = read(config.Http[i].Forward.Policy)
		config.Http[i].Forward.Dialer = read(config.Http[i].Forward.Dialer)
		config.Http[i].Forward.TcpCongestion = read(config.Http[i].Forward.TcpCongestion)
		for j := range config.Http[i].Web {
			config.Http[i].Web[j].Index.Headers = read(config.Http[i].Web[j].Index.Headers)
			config.Http[i].Web[j].Index.Body = read(config.Http[i].Web[j].Index.Body)
			config.Http[i].Web[j].Proxy.Pass = read(config.Http[i].Web[j].Proxy.Pass)
			config.Http[i].Web[j].Proxy.SetHeaders = read(config.Http[i].Web[j].Proxy.SetHeaders)
		}
	}
	for i := range config.Https {
		config.Https[i].Forward.Policy = read(config.Https[i].Forward.Policy)
		config.Https[i].Forward.Dialer = read(config.Https[i].Forward.Dialer)
		config.Https[i].Forward.TcpCongestion = read(config.Https[i].Forward.TcpCongestion)
		for j := range config.Https[i].Web {
			config.Https[i].Web[j].Index.Headers = read(config.Https[i].Web[j].Index.Headers)
			config.Https[i].Web[j].Index.Body = read(config.Https[i].Web[j].Index.Body)
			config.Https[i].Web[j].Proxy.Pass = read(config.Https[i].Web[j].Proxy.Pass)
			config.Https[i].Web[j].Proxy.SetHeaders = read(config.Https[i].Web[j].Proxy.SetHeaders)
		}
	}
	for i := range config.Socks {
		config.Socks[i].Forward.Policy = read(config.Socks[i].Forward.Policy)
		config.Socks[i].Forward.Dialer = read(config.Socks[i].Forward.Dialer)
	}
	for i := range config.Tproxy {
		config.Tproxy[i].Forward.Dialer = read(config.Tproxy[i].Forward.Dialer)
	}
	for i := range config.Tun {
		// Startup can install the killswitch before TunHandler.Load.
		if tc := &config.Tun[i]; !tunMeshSupported && tc.Mesh && (tc.Enabled == nil || *tc.Enabled) {
			return nil, errTunMeshUnsupported
		}
		config.Tun[i].Forward.Dialer = read(config.Tun[i].Forward.Dialer)
	}
	for i := range config.Tunnel {
		if len(config.Tunnel[i].RemoteListen) == 0 || config.Tunnel[i].RemoteListen[0] == "" {
			return nil, fmt.Errorf("invalid tunnel remote_listen=%v", config.Tunnel[i].RemoteListen)
		}
	}

	if filename == "development.yaml" {
		fmt.Fprintf(os.Stderr, "%s WAN 1 config.go:122 > liner is running in the development mode.\n", time.Now().Format("15:04:05"))
	}

	for _, server := range config.Https {
		if server.PSK != "" {
			return nil, fmt.Errorf("invalid psk option in https handler: server_name=%#v", server.ServerName)
		}
	}

	if len(config.Redsocks) > 0 {
		switch runtime.GOOS {
		case "linux", "darwin":
		default:
			return nil, fmt.Errorf("invalid runtime GOOS with redsocks handler: %#v", runtime.GOOS)
		}
	}

	if len(config.Tproxy) > 0 && runtime.GOOS != "linux" {
		return nil, fmt.Errorf("invalid runtime GOOS with tproxy handler: %#v", runtime.GOOS)
	}

	return config, nil
}
