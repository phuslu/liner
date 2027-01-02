package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/phuslu/lru"
)

type ctlCommand struct {
	name, purpose, usage, flags, example string
	nargs                                int
}

var ctlCommands = []ctlCommand{
	{"join", "Join a network or refresh a generated configuration.",
		"<url> <file.yaml> (--role ROLE [--tun] | --tun) [--port P[,P]] [--route CIDR[,...]] [--exit] [--exit-port P] [--name NAME] [--address IP] [--transport http3|https] [--key-file PATH|-]\n  liner ctl join --refresh <url> <file.yaml> [--tun[=false]] [--role ROLE] [--port P[,P]|''] [--route CIDR[,...]|''] [--exit[=false]] [--exit-port P] [--transport http3|https]",
		"role port route exit exit-port name address transport tun key-file refresh", "join https://net.example.com laptop.yaml --tun\n  liner ctl join --refresh https://net.example.com laptop.yaml --tun=false\n  liner ctl join https://net.example.com nas.yaml --role service --port 22 --key-file nas.key\n  liner ctl join https://net.example.com gw.yaml --role service --route 192.168.1.0/24 --exit --exit-port 3129\n  liner ctl join --refresh https://net.example.com nas.yaml --transport https\n  liner ctl join --refresh https://net.example.com nas.yaml --port 22,8080", 2},
	{"list devices", "List devices and their current grants.", "[--group GROUP]", "group", "list devices --group home", 0},
	{"list services", "List online services.", "[--group GROUP]", "group", "list services", 0},
	{"list pending", "List pending joins and changes with current grants. --group does not filter this list.", "[--group GROUP]", "group", "list pending", 0},
	{"list groups", "List network subnets, utilization and address conflicts.", "[--group GROUP]", "group", "list groups", 0},
	{"list routes", "List approved routes and full exits, including offline devices.", "", "", "list routes", 0},
	{"list learned", "List names learned from relays and name conflicts.", "", "", "list learned", 0},
	{"list keys", "List public join key IDs, bindings, expiration and usage.", "", "", "list keys", 0},
	{"key create", "Issue a single-use join key and save it in a new private file.",
		"--name NAME --role ROLE [--group GROUP] [--address IP] [--port P[,P]] [--route CIDR[,...]] [--exit] [--exit-port P] [--allow ITEMS|'*'|''] [--ttl DURATION] --out PATH",
		"name role group address port route exit exit-port allow ttl out", "key create --name nas --group home --role service --port 22 --ttl 1h --out nas.key", 0},
	{"key revoke", "Revoke a join key by its public ID.", "<key-id> --yes", "yes", "key revoke k_7m2qx4tb --yes", 1},
	{"approve", "Approve a pending request after checking its confirmation code.", "<join-id> --name NAME --role ROLE [--group GROUP] [--address IP] [--port P[,P]|''] [--route CIDR[,...]|''] [--exit[=false]] [--allow ITEMS|'*'|'']", "name role group address port route exit allow", "approve jz4kq7mxa2tq3n6vw5c7hb4ye7 --name laptop --role access --allow '@home,@work'\n  liner ctl approve jz4kq7mxa2tq3n6vw5c7hb4ye7 --name gw --role service --route 192.168.1.0/25 --exit=false", 1},
	{"set", "Update only the supplied device fields.", "<name> [--address IP|auto] [--group GROUP] [--allow ITEMS|'*'|''] [--port P[,P]|''] [--route CIDR[,...]|''] [--exit-node=false] [--exit DEVICE|none] [--relay NAMES|'*'|''] [--yes]", "address group allow port route exit-node exit relay yes", "set nas --allow '@home,@work'\n  liner ctl set nas --allow '*' --yes\n  liner ctl set gw --route '' --exit-node=false --yes\n  liner ctl set laptop --exit gw", 1},
	{"deny", "Deny a pending request.", "<join-id> --yes", "yes", "deny jz4kq7mxa2tq3n6vw5c7hb4ye7 --yes", 1},
	{"revoke", "Revoke a device and its credentials.", "<name> --yes", "yes", "revoke nas --yes", 1},
	{"admin-token", "Create a private administrator token file and print the admins.csv row.", "<username> --out PATH", "out", "admin-token alice --out ~/.liner-admin-token", 1},
	{"help", "Show help without connecting to a server.", "[command [subcommand]]", "", "help list devices", 0},
}

type ctlRun struct {
	localSubnets     func() ([]tunMeshSubnet, error)
	stdin            io.Reader
	stdout, stderr   io.Writer
	roots            *x509.CertPool
	joinTimeout      time.Duration
	pollInterval     time.Duration
	progressInterval time.Duration

	cmd                       string
	args                      []string
	flags                     map[string]string
	server, tokenFile, output string
	timeout                   time.Duration
	client                    *http.Client
}

type ctlError struct {
	exit    int
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

func ctl(args []string) int {
	c := ctlRun{stdout: os.Stdout, stderr: os.Stderr}
	return c.run(args)
}

func (c *ctlRun) run(args []string) int {
	e := c.execute(args)
	if e == nil {
		return 0
	}
	fmt.Fprintf(c.stderr, "error: %s\nhint:  %s\n", e.Message, e.Hint)
	if c.output == "json" {
		json.NewEncoder(c.stdout).Encode(map[string]any{"error": e})
	}
	return e.exit
}

func (c *ctlRun) print(v any, table string) {
	if c.output == "json" {
		json.NewEncoder(c.stdout).Encode(v)
		return
	}
	w := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	io.WriteString(w, table)
	w.Flush()
}

func (c *ctlRun) usage(message string) *ctlError {
	return &ctlError{2, "invalid", message, "run " + strings.TrimSpace("liner ctl help "+c.cmd)}
}

func (c *ctlRun) help(topic string) {
	var usage, examples, params strings.Builder
	purpose := "Manage a Liner network and join devices."
	descriptions := map[string]string{
		"role":      "service, access or service,access",
		"port":      "up to 32 comma-separated ports (1-65535), 31 with an exit. Use '' to clear on refresh, approve or set",
		"route":     "up to 16 comma-separated, non-overlapping IPv4 networks. Only narrow on approve or set, use '' to clear",
		"exit":      "offer a full exit on join, approve or decline it with --exit or --exit=false on approve, select DEVICE or none on set",
		"exit-port": "fixed port for --route or --exit (default 3128), distinct from service ports",
		"exit-node": "use --exit-node=false to disable a full exit",
		"name":      "device name (lowercase DNS label)",
		"group":     "network group name",
		"address":   "device IPv4 address (or auto with set)",
		"transport": "http3 (default) or https for the local dialer",
		"tun":       "add a disabled TUN preview alongside the proxy. Mesh TUN runs on Linux and macOS. Both require root; Linux also requires systemd-resolved. Check captured subnets against local IPv4 interfaces and routes. New joins infer access, or service,access with --port, --route or --exit. Explicit roles must include access. Refresh preserves the preview request and its enabled setting. Use --refresh --tun=false to remove it without changing grants",
		"refresh":   "read current grants and rewrite the main file. Capability flags submit changes and expansions require approval",
		"allow":     "separate names or @groups with '|' or ','. Use '*' for all, '' for none",
		"relay":     "separate device names with '|'. Use '*' for all unclaimed names, '' to revoke",
		"yes":       "required for deny, revoke, key revoke and set with --port, --route, --exit-node=false, --allow '*' or --relay '*'",
		"out":       "new private credential file",
		"key-file":  "read a single-use join key from PATH or - for standard input. An omitted exit port uses the key binding",
		"ttl":       "positive Go duration before the join key expires (default 1h)",
	}
	if topic == "approve" || topic == "set" || topic == "key create" {
		descriptions["route"] += ". Map equal-sized networks with '192.168.1.0/24 via 10.202.1.0/24' (real via alias)"
	}
	switch topic {
	case "join", "key create":
		descriptions["role"] += ". A new service declaration requires --port, --route or --exit"
		descriptions["exit"] = "offer this service device as a full exit"
		if topic == "join" {
			descriptions["exit"] += ". Use --exit=false to withdraw on refresh"
			descriptions["refresh"] += ". Without a declaration, supply --role and all desired capabilities to request a change"
		}
	case "approve":
		descriptions["exit"] = "approve a requested full exit, or decline it with --exit=false"
	case "set":
		descriptions["exit"] = "select a full exit by device name, or none to clear"
	}
	seen := map[string]bool{}
	for _, cmd := range ctlCommands {
		if topic != "" && topic != cmd.name && !strings.HasPrefix(cmd.name, topic+" ") {
			continue
		}
		if topic == cmd.name {
			purpose = cmd.purpose
		}
		fmt.Fprintf(&usage, "  liner ctl %s %s\n", cmd.name, cmd.usage)
		fmt.Fprintf(&examples, "  liner ctl %s\n", cmd.example)
		for _, key := range strings.Fields(cmd.flags) {
			if !seen[key] {
				fmt.Fprintf(&params, "  --%-12s %s\n", key, descriptions[key])
				seen[key] = true
			}
		}
	}
	params.WriteString("  --help         show help and exit\n")
	text := fmt.Sprintf(`Purpose:
  %s
Usage:
%sParameters:
%sGlobal options (before or after the command):
  --server URL       HTTPS endpoint (LINER_SERVER)
  --token-file PATH  administrator token file (LINER_TOKEN_FILE)
  -o table|json      output format (default table)
  --json             shorthand for -o json
  --timeout DURATION per-request timeout (default 15s)
Examples:
%sExit codes:
  0 success, 1 runtime error, 2 invalid arguments, 3 not found, 4 conflict,
  5 authentication or permission denied, 6 rate limited, 7 denied or expired,
  8 approval timed out
`, purpose, usage.String(), params.String(), examples.String())
	c.print(map[string]string{"help": text}, text)
}

func ctlQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=,@%") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func (c *ctlRun) execute(argv []string) *ctlError {
	c.flags = map[string]string{}
	fs := flag.NewFlagSet("ctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.server, "server", os.Getenv("LINER_SERVER"), "")
	fs.StringVar(&c.tokenFile, "token-file", os.Getenv("LINER_TOKEN_FILE"), "")
	fs.StringVar(&c.output, "o", "table", "")
	fs.DurationVar(&c.timeout, "timeout", 15*time.Second, "")
	help := slices.Contains(argv, "--help")
	args := argv
	// Consume one registered option, even after positional arguments.
	option := func() *ctlError {
		arg := args[0]
		args = args[1:]
		if arg == "--json" {
			arg = "-o=json"
		}
		key, v, eq := strings.Cut(arg, "=")
		key = strings.TrimPrefix(key, "--")
		if key == "-o" {
			key = "o"
		}
		f := fs.Lookup(key)
		_, dup := c.flags[key]
		if f == nil || dup || (key == "o" && !strings.HasPrefix(arg, "-o")) {
			return c.usage("unknown or repeated option")
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			switch {
			case key == "exit-node", key == "tun" && eq, key == "exit" && (c.cmd == "approve" || c.cmd == "join") && eq:
				if v != "false" {
					return c.usage("expected --" + key + "=false")
				}
			case eq:
				return c.usage("unexpected value for --" + key)
			default:
				v = "true"
			}
		} else if !eq {
			if len(args) == 0 || strings.HasPrefix(args[0], "-") && !(key == "key-file" && args[0] == "-") {
				return c.usage("missing option value")
			}
			v, args = args[0], args[1:]
		}
		if fs.Set(key, v) != nil || strings.ContainsAny(v, "\r\n") {
			return c.usage("invalid option value")
		}
		c.flags[key] = v
		return nil
	}
	// Global options first, then the command and its own flags.
	var bad *ctlError
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if e := option(); e != nil && bad == nil {
			bad = e
		}
	}
	var spec ctlCommand
	for _, cmd := range ctlCommands {
		words := strings.Fields(cmd.name)
		if len(args) >= len(words) && slices.Equal(words, args[:len(words)]) {
			spec = cmd
			c.cmd = cmd.name
			args = args[len(words):]
			break
		}
	}
	for _, key := range strings.Fields(spec.flags) {
		if key == "yes" || key == "refresh" || key == "tun" || key == "exit-node" || key == "exit" && c.cmd != "set" {
			fs.Bool(key, false, "")
		} else {
			fs.String(key, "", "")
		}
	}
	for len(args) > 0 {
		if strings.HasPrefix(args[0], "-") {
			if e := option(); e != nil && bad == nil {
				bad = e
			}
		} else {
			c.args = append(c.args, args[0])
			args = args[1:]
		}
	}
	topic := c.cmd
	if c.cmd == "help" || c.cmd == "" {
		topic = strings.Join(c.args, " ")
	}
	if help {
		if topic == "list" || topic == "key" || slices.ContainsFunc(ctlCommands, func(cmd ctlCommand) bool { return cmd.name == topic }) {
			c.help(topic)
		} else {
			c.help("")
		}
		return nil
	}
	if bad != nil {
		return bad
	}
	if c.timeout <= 0 || c.output != "json" && c.output != "table" {
		return c.usage("expected a positive timeout and -o table or json")
	}
	if c.cmd == "help" {
		if topic != "" && topic != "list" && topic != "key" && !slices.ContainsFunc(ctlCommands, func(cmd ctlCommand) bool { return cmd.name == topic }) {
			return c.usage("unknown help topic")
		}
		c.help(topic)
		return nil
	}
	if c.cmd == "" || len(c.args) != spec.nargs {
		return c.usage("unknown command or wrong number of arguments")
	}
	for _, s := range c.args {
		if s == "" || strings.ContainsAny(s, "\r\n") {
			return c.usage("invalid argument")
		}
	}
	f := c.flags
	if allow, ok := f["allow"]; ok {
		f["allow"] = strings.ReplaceAll(allow, ",", "|")
	}
	_, port := f["port"]
	_, route := f["route"]
	if c.cmd == "key revoke" && !ctlKeyID(c.args[0]) {
		return c.usage("expected a public join key ID")
	}
	needYes := c.cmd == "deny" || c.cmd == "revoke" || c.cmd == "key revoke" || c.cmd == "set" && (port || route || f["exit-node"] != "" || f["allow"] == "*" || f["relay"] == "*")
	if needYes && f["yes"] == "" {
		var cmd strings.Builder
		cmd.WriteString("run liner ctl")
		for _, arg := range argv {
			if strings.Contains(arg, "://") && strings.ContainsAny(arg, "@?#") {
				return c.usage("expected an HTTPS URL without credentials, path, query or fragment")
			}
			cmd.WriteString(" " + ctlQuote(arg))
		}
		return &ctlError{2, "invalid", "confirmation required", cmd.String() + " --yes"}
	}
	if !needYes && f["yes"] != "" {
		return c.usage("--yes does not apply to this operation")
	}
	if c.cmd == "admin-token" {
		return c.adminToken()
	}
	if f["refresh"] != "" {
		for _, k := range []string{"key-file", "name", "address"} {
			if _, ok := f[k]; ok {
				return c.usage("--refresh does not accept --" + k)
			}
		}
	} else if c.cmd == "join" && f["exit"] == "false" {
		return c.usage("--exit=false requires --refresh")
	} else if f["tun"] == "false" {
		return c.usage("--tun=false requires --refresh")
	}
	return c.remote()
}

func (c *ctlRun) remote() *ctlError {
	f := c.flags
	server := c.server
	if c.cmd == "join" {
		server = c.args[0]
	}
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" && u.Path != "/" || strings.ContainsAny(server, "?#") || ctlEndpoint(u) == "" {
		return c.usage("expected an HTTPS URL without credentials, path, query or fragment")
	}
	c.server = strings.TrimRight(u.String(), "/")
	var dnsServer string
	var resolvConf bool
	switch runtime.GOOS {
	case "windows":
		if data, err := exec.Command("reg.exe", "query", `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, "/s").CombinedOutput(); err == nil {
			if m := regexp.MustCompile(`(^|\n)\s*(DhcpNameServer|NameServer)\s+REG_SZ\s+([\d\.]+)`).FindAllStringSubmatch(string(data), -1); len(m) != 0 {
				dnsServer = m[0][3]
			}
		}
	default:
		if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
			dnsServer = resolvConfNameserver(data)
			resolvConf = dnsServer != ""
		}
	}
	pool := DnsResolverPool{TLSCache: &TLSClientSessionCache{lru.NewLRUCache[string, *tls.ClientSessionState](8)}}
	resolver, err := pool.Get(cmp.Or(dnsServer, "https://8.8.8.8/dns-query"), 0)
	if err != nil {
		return &ctlError{1, "internal", "cannot configure DNS", "check the system DNS configuration"}
	}
	if resolvConf {
		resolver.Client.Dialer = &dnsResolvConfDialer{logger: resolver.Logger}
	}
	d := &LocalDialer{DnsResolver: resolver, Concurrency: 2, DialTimeout: c.timeout}
	c.client = &http.Client{
		Transport:     &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: c.roots}},
		Timeout:       c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer c.client.CloseIdleConnections()
	roles := strings.Split(f["role"], ",")
	_, hasRole := f["role"]
	if f["tun"] == "true" && f["refresh"] == "" && !hasRole {
		roles = []string{"access"}
		if f["port"] != "" || f["route"] != "" || f["exit"] == "true" {
			roles = []string{"service", "access"}
		}
	}
	if (c.cmd == "approve" || c.cmd == "key create" || c.cmd == "join" && (f["refresh"] == "" || hasRole)) && !validConsoleRoles(roles) {
		return c.usage("expected --role service, access or service,access")
	}
	ports, ok := ctlPorts(f["port"])
	if !ok {
		return c.usage("expected at most 32 distinct ports in 1-65535")
	}
	routes, ok := ctlRoutes(f["route"], c.cmd == "approve" || c.cmd == "set" || c.cmd == "key create")
	if !ok {
		return c.usage("expected at most 16 non-overlapping IPv4 networks")
	}
	if len(ports) == 32 && (len(routes) > 0 || c.cmd != "set" && f["exit"] == "true") {
		return c.usage("an exit allows at most 31 service ports")
	}
	if name, present := f["name"]; present && !validNetDeviceName(name) {
		return c.usage("invalid device name")
	}
	if address, present := f["address"]; present && !(address == "auto" && c.cmd == "set") {
		ip, err := netip.ParseAddr(address)
		if err != nil || !IsMemoryAddress(ip) {
			return c.usage("expected an address in 240.0.0.0/8")
		}
	}
	if c.cmd == "join" {
		return c.join(ctlEndpoint(u), roles, ports, routes)
	}
	return c.admin(roles, ports, routes)
}

func ctlEndpoint(u *url.URL) string {
	host := u.Hostname()
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return ""
		}
		host = ip.String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		for label := range strings.SplitSeq(host, ".") {
			if !validNetLabel(label) {
				return ""
			}
		}
	}
	port, err := strconv.ParseUint(cmp.Or(u.Port(), "443"), 10, 16)
	if err != nil || port == 0 {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func ctlPorts(s string) ([]uint16, bool) {
	ports := []uint16{}
	if s != "" {
		for item := range strings.SplitSeq(s, ",") {
			n, err := strconv.ParseUint(item, 10, 16)
			if err != nil || len(ports) == 32 {
				return nil, false
			}
			ports = append(ports, uint16(n))
		}
	}
	return ports, validConsolePorts(ports)
}

func ctlPortString(ports []uint16) string {
	var items []string
	for _, p := range ports {
		items = append(items, strconv.Itoa(int(p)))
	}
	return strings.Join(items, ",")
}

func ctlRoutes(s string, admin bool) ([]string, bool) {
	if s == "" {
		return []string{}, true
	}
	if admin {
		prefixes, aliases, ok := consoleAliasRoutes(strings.Split(s, ","))
		return consoleAliasStrings(prefixes, aliases), ok
	}
	prefixes, ok := consoleRoutes(strings.Split(s, ","))
	return consoleRouteStrings(prefixes), ok
}

func (c *ctlRun) declaredExitPort(roles []string, ports []uint16, routes []string) (uint16, *ctlError) {
	f := c.flags
	_, hasPort := f["port"]
	_, hasRoute := f["route"]
	exit := len(routes) > 0 || f["exit"] == "true"
	if hasPort && len(ports) == 0 || hasRoute && len(routes) == 0 || slices.Contains(roles, "service") != (len(ports) > 0 || exit) {
		return 0, c.usage("declare --port, --route or --exit for service only, with non-empty lists")
	}
	var port uint16
	if v, ok := f["exit-port"]; ok {
		p, err := strconv.ParseUint(v, 10, 16)
		if !exit || err != nil || p == 0 {
			return 0, c.usage("expected --exit-port in 1-65535 with --route or --exit")
		}
		port = uint16(p)
	}
	// A pre-issued key may bind a different port, even if 3128 is a service.
	if exit && f["key-file"] == "" {
		port = cmp.Or(port, 3128)
	}
	if slices.Contains(ports, port) {
		return 0, c.usage("choose an --exit-port distinct from service ports")
	}
	return port, nil
}

type ctlPollRetry struct {
	transient bool
	after     time.Duration
}

func (c *ctlRun) request(ctx context.Context, action, user, token string, in, out any) *ctlError {
	return c.requestWithRetryInfo(ctx, action, user, token, in, out, nil)
}

func (c *ctlRun) requestWithRetryInfo(ctx context.Context, action, user, token string, in, out any, poll *ctlPollRetry) *ctlError {
	method := "GET"
	var data []byte
	if in != nil {
		method = "POST"
		data = must(json.Marshal(in))
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, c.server+"/console/api/"+action, bytes.NewReader(data))
		if err != nil {
			return c.usage("invalid server URL")
		}
		if c.flags["tun"] == "true" && (action == "join" || strings.HasPrefix(action, "join/") || action == "self") {
			req.URL.RawQuery = "tun=1"
		}
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if user != "" {
			req.SetBasicAuth(user, token)
		} else if action == "join" && method == "POST" && token != "" {
			req.Header.Set("X-Liner-Join-Key", token)
		} else if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			if poll != nil {
				poll.transient = true
			}
			return &ctlError{1, "internal", "HTTPS request failed", "check the server, network, TLS certificate and --timeout"}
		}
		const limit = 4 << 20
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if resp.StatusCode == 425 && method == "GET" && attempt == 0 {
			if poll == nil {
				fmt.Fprintln(c.stderr, "retry 1/1: 425 too early")
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if poll != nil {
				poll.transient = resp.StatusCode == 425 || resp.StatusCode == 429 || resp.StatusCode/100 == 5
			}
			switch resp.StatusCode {
			case 400:
				return c.usage("server rejected the request")
			case 401, 403:
				hint := "check --token-file and administrator permissions"
				if c.cmd == "join" {
					hint = "check device authorization with the administrator"
				}
				if resp.StatusCode == 401 {
					return &ctlError{5, "unauthorized", "authentication failed", hint}
				}
				return &ctlError{5, "forbidden", "permission denied", hint}
			case 404:
				hint := "run liner ctl list devices"
				if c.cmd == "key revoke" {
					hint = "run liner ctl list keys"
				}
				if c.cmd == "deny" || c.cmd == "approve" || c.cmd == "join" {
					hint = "run liner ctl list pending"
				}
				return &ctlError{3, "not_found", "requested object not found", hint}
			case 409:
				return &ctlError{4, "conflict", "request conflicts with current state", "check liner ctl list devices and liner ctl list pending"}
			case 425:
				return &ctlError{1, "too_early", "425 too early", "run the command again later"}
			case 429:
				var reply consoleErrorResponse
				json.Unmarshal(body, &reply)
				header := resp.Header.Get("Retry-After")
				seconds, _ := strconv.Atoi(header)
				if poll != nil {
					// Bound seconds before converting an untrusted value to nanoseconds.
					retry := max(0, seconds, reply.Error.RetryAfter)
					poll.after = min(time.Duration(retry), time.Duration(1<<63-1)/time.Second) * time.Second
					if at, err := http.ParseTime(header); err == nil {
						poll.after = max(poll.after, time.Until(at))
					}
					return &ctlError{6, "rate_limited", "429 rate limited", "wait before retrying"}
				}
				retry := cmp.Or(reply.Error.RetryAfter, seconds)
				return &ctlError{6, "rate_limited", fmt.Sprintf("rate limited (retry_after=%d)", max(1, retry)), "wait before retrying"}
			default:
				return &ctlError{1, "internal", fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode), "check the HTTPS endpoint and server status"}
			}
		}
		if poll != nil && err != nil {
			poll.transient = true
			return &ctlError{1, "internal", "HTTPS response read failed", "check the server, network and --timeout"}
		}
		if err != nil || len(body) > limit {
			return ctlBadResponse()
		}
		if action == "keys" || action == "keys/revoke" || c.flags["key-file"] != "" {
			err = decodeConsole(bytes.NewReader(body), out)
		} else {
			err = json.Unmarshal(body, out)
		}
		if err != nil {
			return ctlBadResponse()
		}
		// Reject a reflected credential even in a projected public field.
		if token != "" {
			public, err := json.Marshal(out)
			_, auth, _ := strings.Cut(req.Header.Get("Authorization"), " ")
			encoded := base64.RawStdEncoding.EncodeToString([]byte(token))
			if err != nil || bytes.Contains(public, []byte(token)) || bytes.Contains(public, []byte(encoded)) ||
				auth != "" && bytes.Contains(public, []byte(auth)) {
				return ctlBadResponse()
			}
		}
		return nil
	}
}

func ctlBadResponse() *ctlError {
	return &ctlError{1, "internal", "invalid console response", "verify the endpoint and server version"}
}

func ctlKeyID(id string) bool {
	return len(id) == 10 && strings.HasPrefix(id, "k_") && strings.Trim(id[2:], "abcdefghijklmnopqrstuvwxyz234567") == ""
}

func ctlValidKey(key string) bool {
	token, ok := strings.CutPrefix(key, "lj_")
	_, valid := netTokenDigest(token)
	return ok && valid
}

func ctlValidKeyInfo(k consoleKeyInfo) bool {
	if !ctlKeyID(k.ID) || !validNetDeviceName(k.Name) || !validNetLabel(k.Group) || !validNetAllow(k.Allow) ||
		k.Expires.IsZero() || k.Used && k.Revoked {
		return false
	}
	if k.Address != "" {
		addr, err := netip.ParseAddr(k.Address)
		if err != nil || !IsMemoryAddress(addr) {
			return false
		}
	}
	_, _, ok := consoleAliasRoutes(k.Routes)
	exit := k.ExitNode || len(k.Routes) != 0
	return ok && exit == (k.ExitPort != 0) && validConsoleCapabilities(k.Roles, k.Ports, exit, k.ExitPort)
}

func (c *ctlRun) admin(roles []string, ports []uint16, routes []string) *ctlError {
	f := c.flags
	if group, ok := f["group"]; (ok && !validNetLabel(group)) || !validNetAllow(f["allow"]) {
		return c.usage("invalid group or access scope")
	}
	var patch consoleSetRequest
	if v, ok := f["group"]; ok {
		patch.Group = &v
	}
	if v, ok := f["address"]; ok {
		patch.Address = &v
	}
	if v, ok := f["allow"]; ok {
		patch.Allow = &v
	}
	if _, ok := f["port"]; ok {
		patch.Ports = &ports
	}
	if _, ok := f["route"]; ok {
		patch.Routes = &routes
	}
	var in any
	var result consoleResult[consoleJoinResult]
	var revoked consoleResult[consoleRevokeRequest]
	var devices consoleList[consoleDevice]
	var services consoleList[consoleService]
	var pending consoleList[consolePending]
	var groups consoleList[consoleGroup]
	var exits consoleList[consoleRoute]
	var learned consoleLearnedRoutes
	var keys consoleList[consoleKeyInfo]
	var create consoleKeyRequest
	var issued consoleResult[consoleKeyResult]
	var revokedKey consoleResult[consoleDenyRequest]
	var out any = &result
	action := strings.TrimPrefix(c.cmd, "list ")
	switch action {
	case "devices":
		out = &devices
	case "services":
		out = &services
	case "pending":
		out = &pending
	case "groups":
		out = &groups
	case "routes":
		out = &exits
	case "learned":
		// Older entries return only items.
		learned.Learned, learned.Conflicts = []consoleLearnedRoute{}, []consoleRelayConflict{}
		action, out = "routes", &learned
	case "keys":
		out = &keys
	case "key create":
		if f["name"] == "" || f["out"] == "-" || !validNetTablePath(f["out"]) {
			return c.usage("key create requires --name and --out PATH")
		}
		ttl := "1h"
		if v, ok := f["ttl"]; ok {
			if d, err := time.ParseDuration(v); err != nil || d <= 0 {
				return c.usage("expected a positive --ttl duration")
			}
			ttl = v
		}
		port, e := c.declaredExitPort(roles, ports, routes)
		if e != nil {
			return e
		}
		create = consoleKeyRequest{
			Name: f["name"], Group: f["group"], Address: f["address"], Roles: roles, Ports: ports,
			Routes: routes, ExitNode: f["exit"] == "true", ExitPort: port, Allow: patch.Allow, TTL: ttl,
		}
		action, in, out = "keys", create, &issued
	case "key revoke":
		action, in, out = "keys/revoke", consoleDenyRequest{ID: c.args[0]}, &revokedKey
	case "approve":
		if f["name"] == "" || !slices.Contains(roles, "service") && (len(ports) > 0 || len(routes) > 0 || f["exit"] == "true") {
			return c.usage("approve requires --name and only service can publish ports or offer an exit")
		}
		approval := consoleApproveRequest{ID: c.args[0], Name: f["name"], Group: f["group"], Address: f["address"], Roles: roles, Ports: patch.Ports, Routes: patch.Routes, Allow: patch.Allow}
		if v, ok := f["exit"]; ok {
			approval.ExitNode = new(v == "true")
		}
		in = approval
	case "deny":
		in = consoleDenyRequest{ID: c.args[0]}
	case "revoke", "set":
		if !validNetDeviceName(c.args[0]) {
			return c.usage("invalid device name")
		}
		if action == "revoke" {
			in = consoleRevokeRequest{Name: c.args[0]}
			out = &revoked
			break
		}
		if v, ok := f["exit"]; ok {
			if v != "none" && !validNetDeviceName(v) {
				return c.usage("expected --exit DEVICE or none")
			}
			patch.Exit = &v
		}
		if f["exit-node"] == "false" {
			patch.ExitNode = new(false)
		}
		if v, ok := f["relay"]; ok {
			if !validNetRelay(v) {
				return c.usage("expected --relay with device names separated by '|', '*' or ''")
			}
			patch.Relay = &v
		}
		if patch == (consoleSetRequest{}) {
			return c.usage("set requires at least one change")
		}
		patch.Name = c.args[0]
		in = patch
	}
	if c.tokenFile == "" {
		return c.usage("missing --token-file or LINER_TOKEN_FILE")
	}
	b, err := os.ReadFile(c.tokenFile)
	token := strings.TrimSpace(string(b))
	if err != nil {
		return &ctlError{1, "internal", "cannot read administrator token", "check --token-file and file permissions"}
	}
	if _, ok := netTokenDigest(token); !ok {
		return c.usage("invalid administrator token file")
	}
	var file *os.File
	path := f["out"]
	if c.cmd == "key create" {
		// Reserve the destination before issuing a key that can only be retrieved once.
		var e *ctlError
		file, e = ctlCreate(path)
		if e != nil {
			return e
		}
		defer func() {
			if file != nil {
				file.Close()
				os.Remove(path)
			}
		}()
	}
	if e := c.request(context.Background(), action, "", token, in, out); e != nil {
		return e
	}

	var table strings.Builder
	group := f["group"]
	switch action {
	case "keys":
		if file != nil {
			keys.Items = []consoleKeyInfo{issued.Result.consoleKeyInfo}
		}
		if keys.Items == nil {
			return ctlBadResponse()
		}
		table.WriteString("ID\tNAME\tGROUP\tADDRESS\tROLES\tPORTS\tALLOW\tROUTES\tEXIT_NODE\tEXIT_PORT\tEXPIRES\tUSED\tREVOKED\n")
		for _, k := range keys.Items {
			if !ctlValidKeyInfo(k) {
				return ctlBadResponse()
			}
			fmt.Fprintf(&table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%t\t%d\t%s\t%t\t%t\n", k.ID, k.Name, k.Group, k.Address, strings.Join(k.Roles, ","), ctlPortString(k.Ports), k.Allow, strings.Join(k.Routes, ","), k.ExitNode, k.ExitPort, k.Expires.Format(time.RFC3339), k.Used, k.Revoked)
		}
		if file != nil {
			k := issued.Result
			// Only the issuer's clock determines expiry. The secret is returned once.
			if !ctlValidKey(k.Key) || k.Used || k.Revoked ||
				k.Name != create.Name || k.Group != cmp.Or(create.Group, "default") || k.Address != create.Address ||
				!slices.Equal(k.Roles, roles) || !slices.Equal(k.Ports, ports) || !slices.Equal(k.Routes, routes) ||
				k.ExitNode != create.ExitNode || k.ExitPort != create.ExitPort || create.Allow != nil && k.Allow != *create.Allow ||
				strings.Contains(path, k.Key) {
				return ctlBadResponse()
			}
			e := ctlSave(file, k.Key+"\n", path)
			file = nil
			if e != nil {
				return e
			}
			c.print(struct {
				consoleKeyInfo
				File string `json:"file"`
			}{k.consoleKeyInfo, path}, table.String()+"wrote: "+path+"\n")
		} else {
			c.print(keys.Items, table.String())
		}
	case "keys/revoke":
		if revokedKey.Result.ID != c.args[0] {
			return ctlBadResponse()
		}
		c.print(map[string]string{"status": "revoked"}, "revoked\n")
	case "devices":
		devices.Items = slices.DeleteFunc(devices.Items, func(d consoleDevice) bool { return group != "" && group != d.Group })
		table.WriteString("NAME\tGROUP\tADDRESS\tROLES\tPORTS\tALLOW\tONLINE\tLAST_AUTH\tREMOTE_IP\tFORCING\tROUTES\tEXIT_NODE\tEXIT_PORT\tEXIT\tRELAY\tRELAY_PORT\n")
		for _, d := range devices.Items {
			fmt.Fprintf(&table, "%s\t%s\t%s\t%s\t%s\t%s\t%t\t%s\t%s\t%d\t%s\t%t\t%d\t%s\t%s\t%d\n", d.Name, d.Group, d.Address, strings.Join(d.Roles, ","), ctlPortString(d.Ports), d.Allow, d.Online, d.LastAuth, d.RemoteIP, d.Forcing, strings.Join(d.Routes, ","), d.ExitNode, d.ExitPort, d.Exit, d.Relay, d.RelayPort)
		}
		c.print(devices.Items, table.String())
	case "services":
		services.Items = slices.DeleteFunc(services.Items, func(s consoleService) bool { return group != "" && group != s.Group })
		table.WriteString("NAME\tADDRESS\tGROUP\tSINCE\tSTREAMS\n")
		for _, s := range services.Items {
			fmt.Fprintf(&table, "%s\t%s\t%s\t%s\t%d\n", s.Name, s.Address, s.Group, s.Since.Format(time.RFC3339), s.Streams)
		}
		c.print(services.Items, table.String())
	case "groups":
		groups.Items = slices.DeleteFunc(groups.Items, func(g consoleGroup) bool { return group != "" && group != g.Name })
		showLAN := slices.ContainsFunc(groups.Items, func(g consoleGroup) bool { return g.LAN != "" })
		table.WriteString("NAME\tSUBNET\tCAPACITY\tUSED\tUTILIZATION\tCONFLICTS")
		if showLAN {
			table.WriteString("\tLAN")
		}
		table.WriteByte('\n')
		for _, g := range groups.Items {
			fmt.Fprintf(&table, "%s\t%s\t%d\t%d\t%.2f%%\t%s", g.Name, g.Subnet, g.Capacity, g.Used, 100*g.Utilization, strings.Join(g.Conflicts, ","))
			if showLAN {
				fmt.Fprintf(&table, "\t%s", cmp.Or(g.LAN, "-"))
			}
			table.WriteByte('\n')
		}
		c.print(groups.Items, table.String())
	case "routes":
		if c.cmd == "list learned" {
			table.WriteString("NAME\tNEXT_HOP\tHOPS\tPATH\n")
			for _, r := range learned.Learned {
				fmt.Fprintf(&table, "%s\t%s\t%d\t%s\n", r.Name, r.NextHop, r.Hops, strings.Join(r.Path, ","))
			}
			if len(learned.Conflicts) != 0 {
				table.WriteString("\nCONFLICTS\nNAME\tNEXT_HOP\tOWNER\n")
				for _, r := range learned.Conflicts {
					fmt.Fprintf(&table, "%s\t%s\t%s\n", r.Name, r.NextHop, r.Owner)
				}
			}
			c.print(learned, table.String())
			break
		}
		table.WriteString("NAME\tROUTES\tEXIT_NODE\tEXIT_PORT\tONLINE\n")
		for _, r := range exits.Items {
			fmt.Fprintf(&table, "%s\t%s\t%t\t%d\t%t\n", r.Name, strings.Join(r.Routes, ","), r.ExitNode, r.ExitPort, r.Online)
		}
		c.print(exits.Items, table.String())
	case "pending":
		table.WriteString("ID\tTYPE\tHOST\tNAME\tADDRESS\tROLES\tPORTS\tCODE\tFROM\tSUBMITTED\tROUTES\tEXIT_NODE\tEXIT_PORT\tCURRENT\n")
		for _, j := range pending.Items {
			var current string
			if g := j.Current; g != nil {
				current = fmt.Sprintf("group=%s roles=%s ports=%s allow=%s routes=%s exit_node=%t exit_port=%d exit=%s", g.Group, strings.Join(g.Roles, ","), ctlPortString(g.Ports), g.Allow, strings.Join(g.Routes, ","), g.ExitNode, g.ExitPort, g.Exit)
			}
			fmt.Fprintf(&table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%t\t%d\t%s\n", j.ID, j.Type, j.Host, j.Name, j.Address, strings.Join(j.Roles, ","), ctlPortString(j.Ports), j.Code, j.RemoteIP, j.Submitted.Format(time.RFC3339), strings.Join(j.Routes, ","), j.ExitNode, j.ExitPort, current)
		}
		c.print(pending.Items, table.String())
	case "deny", "revoke":
		status := "denied"
		if action == "revoke" {
			status = "revoked"
		}
		c.print(map[string]string{"status": status}, status+"\n")
	default:
		g := result.Result.ConsoleGrant
		if g == nil {
			return ctlBadResponse()
		}
		c.print(g, fmt.Sprintf("NAME\tGROUP\tADDRESS\tROLES\tPORTS\tALLOW\tROUTES\tEXIT_NODE\tEXIT_PORT\tEXIT\n%s\t%s\t%s\t%s\t%s\t%s\t%s\t%t\t%d\t%s\n", g.Name, g.Group, g.Address, strings.Join(g.Roles, ","), ctlPortString(g.Ports), g.Allow, strings.Join(g.Routes, ","), g.ExitNode, g.ExitPort, g.Exit))
	}
	return nil
}

func ctlToken() (string, string) {
	var data [32]byte
	rand.Read(data[:])
	token := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data[:]))
	return token, fmt.Sprintf("0x%x", sha256.Sum256([]byte(token)))
}

func ctlCreate(path string) (*os.File, *ctlError) {
	f, err := createPrivateFile(path)
	if errors.Is(err, os.ErrExist) {
		return nil, &ctlError{2, "invalid", "output file already exists", "rename or remove the old file before trying again"}
	}
	if err != nil {
		return nil, &ctlError{1, "internal", "cannot create private file", "check the destination directory and permissions"}
	}
	return f, nil
}

func ctlSave(file *os.File, data string, path string) *ctlError {
	_, err := file.WriteString(data)
	if err == nil {
		err = file.Sync()
	}
	if e := file.Close(); err == nil {
		err = e
	}
	if err == nil && file.Name() != path {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		os.Remove(file.Name())
		return &ctlError{1, "internal", "cannot save private file", "check disk space and file permissions"}
	}
	return nil
}

func (c *ctlRun) adminToken() *ctlError {
	path := c.flags["out"]
	if !validNetLabel(c.args[0]) || !validNetTablePath(path) {
		return c.usage("expected a valid username and --out PATH")
	}
	file, e := ctlCreate(path)
	if e != nil {
		return e
	}
	token, digest := ctlToken()
	if e = ctlSave(file, token+"\n", path); e != nil {
		return e
	}
	row := c.args[0] + "," + digest + ",1"
	c.print(map[string]string{"row": row, "file": path}, row+"\n"+path+"\n")
	return nil
}

type ctlDeclaration struct {
	roles     []string
	ports     []uint16
	routes    []string
	exitNode  bool
	exitPort  uint16
	transport string
	tun       bool
	tunOn     bool // the operator enabled the generated mesh TUN
}

func (c *ctlRun) readJoinKey(path string) (string, *ctlError) {
	r := cmp.Or(c.stdin, io.Reader(os.Stdin))
	if path != "-" {
		if !validNetTablePath(path) {
			return "", c.usage("expected --key-file PATH or -")
		}
		file, err := os.Open(path)
		if err != nil {
			return "", &ctlError{1, "internal", "cannot open join key", "check --key-file and file permissions"}
		}
		defer file.Close()
		r = file
	}
	// Allow a single line ending, with one extra byte to detect oversized input.
	data, err := io.ReadAll(io.LimitReader(r, 55+2+1))
	if err != nil {
		return "", &ctlError{1, "internal", "cannot read join key", "check --key-file or standard input"}
	}
	key, newline := strings.CutSuffix(string(data), "\n")
	if newline {
		key = strings.TrimSuffix(key, "\r")
	}
	if !ctlValidKey(key) {
		return "", c.usage("invalid join key file")
	}
	return key, nil
}

func (c *ctlRun) join(endpoint string, roles []string, ports []uint16, routes []string) *ctlError {
	path := c.args[1]
	local, err := url.Parse(strings.TrimPrefix(path, filepath.VolumeName(path)))
	if !validNetTablePath(path) || filepath.Ext(path) != ".yaml" || err != nil || local.Scheme != "" || local.Host != "" {
		return c.usage("expected a local .yaml file")
	}
	f := c.flags
	refresh := f["refresh"] != ""
	decl := ctlDeclaration{roles: roles, ports: ports, routes: routes, exitNode: f["exit"] == "true", transport: cmp.Or(f["transport"], "http3"), tun: f["tun"] == "true"}
	if v, ok := f["transport"]; ok && v != "http3" && v != "https" {
		return c.usage("expected --transport http3 or https")
	}
	var file *os.File
	var token string
	var result consoleJoinResult
	var e *ctlError
	name := f["name"]
	if refresh {
		data, err := os.ReadFile(path)
		if err != nil {
			return &ctlError{1, "internal", "cannot read configuration", "check the main YAML file and permissions"}
		}
		var cfg struct {
			Dialer map[string]string `yaml:"dialer"`
			Tun    []TunConfig       `yaml:"tun"`
		}
		if yaml.Unmarshal(data, &cfg) != nil {
			return c.usage("invalid main YAML file")
		}
		u, err := url.Parse(cfg.Dialer["net"])
		if err != nil || u.User == nil || u.Scheme != "http3" && u.Scheme != "https" ||
			u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return c.usage("invalid dialer.net")
		}
		if ctlEndpoint(u) != endpoint {
			return c.usage("server address differs from dialer.net")
		}
		name, ok := strings.CutSuffix(u.User.Username(), ".liner")
		token, _ = u.User.Password()
		if _, valid := netTokenDigest(token); !ok || !valid || !validNetDeviceName(name) {
			return c.usage("invalid device credentials in dialer.net")
		}
		line, _, _ := strings.Cut(string(data), "\n")
		fields, declared := strings.CutPrefix(line, "# liner-join:")
		values := map[string]string{}
		if declared {
			for field := range strings.FieldsSeq(fields) {
				key, value, ok := strings.Cut(field, "=")
				_, dup := values[key]
				if !ok || dup || !slices.Contains([]string{"role", "ports", "transport", "routes", "exit_node", "exit_port", "tun"}, key) {
					return c.usage("unknown or duplicate join declaration field")
				}
				values[key] = value
			}
		}
		if v := values["transport"]; v != "" && v != "http3" && v != "https" {
			return c.usage("invalid join declaration")
		}
		if v, present := values["tun"]; present {
			if v != "true" && v != "false" {
				return c.usage("invalid tun in join declaration")
			}
			f["tun"] = cmp.Or(f["tun"], v)
		}
		decl = ctlDeclaration{transport: cmp.Or(f["transport"], values["transport"], u.Scheme), tun: f["tun"] == "true"}
		// A rewrite must not silently turn off a TUN the operator enabled.
		decl.tunOn = values["tun"] == "true" && slices.ContainsFunc(cfg.Tun, func(tc TunConfig) bool { return tc.Mesh && (tc.Enabled == nil || *tc.Enabled) })
		_, role := f["role"]
		if decl.tun && role && !slices.Contains(roles, "access") {
			return c.usage("--tun requires access in --role. Use --tun=false to remove the preview")
		}
		if values["role"] != "" {
			decl.roles = strings.Split(values["role"], ",")
		}
		decl.ports, ok = ctlPorts(values["ports"])
		if !ok || len(decl.roles) > 0 && !validConsoleRoles(decl.roles) {
			return c.usage("invalid join declaration")
		}
		decl.routes, ok = ctlRoutes(values["routes"], false)
		if !ok {
			return c.usage("invalid routes in join declaration")
		}
		if v, present := values["exit_node"]; present {
			if v != "true" && v != "false" {
				return c.usage("invalid exit_node in join declaration")
			}
			decl.exitNode = v == "true"
		}
		if v, present := values["exit_port"]; present {
			p, err := strconv.ParseUint(v, 10, 16)
			if err != nil || p == 0 {
				return c.usage("invalid exit_port in join declaration")
			}
			decl.exitPort = uint16(p)
		}
		if (len(decl.routes) > 0 || decl.exitNode) && (!slices.Contains(decl.roles, "service") || len(decl.ports) == 32) {
			return c.usage("invalid exit in join declaration")
		}
		if slices.Contains(decl.ports, decl.exitPort) {
			return c.usage("exit_port conflicts with service ports in join declaration")
		}
		var reply consoleResult[consoleJoinResult]
		if e = c.request(context.Background(), "self", name+".liner", token, nil, &reply); e != nil {
			return e
		}
		result = reply.Result
		if result.Status != "approved" || result.ConsoleGrant == nil || result.Name != name {
			return ctlBadResponse()
		}
		_, port := f["port"]
		_, route := f["route"]
		_, exitPort := f["exit-port"]
		if role || port || route || f["exit"] != "" || exitPort {
			if !declared && (!role || slices.Contains(roles, "service") && len(ports) == 0 && len(routes) == 0 && f["exit"] != "true") {
				return c.usage("without a declaration supply --role and for service at least one of --port, --route or --exit")
			}
			if role {
				decl.roles = roles
				if !slices.Contains(roles, "service") {
					decl.ports, decl.routes, decl.exitNode = []uint16{}, nil, false
				}
			}
			if port {
				decl.ports = ports
			}
			if route {
				decl.routes = routes
			}
			if f["exit"] != "" {
				decl.exitNode = f["exit"] == "true"
			}
			result, e = c.change(&decl, result.ConsoleGrant, token)
			if e != nil {
				return e
			}
		} else if !declared {
			decl.roles = result.Roles
			decl.ports = result.Ports
			decl.routes = result.Routes
			decl.exitNode = result.ExitNode
			decl.exitPort = result.ExitPort
			if len(decl.routes) > 0 || decl.exitNode {
				decl.exitPort = cmp.Or(decl.exitPort, 3128)
			}
		}
	} else {
		if decl.tun && !slices.Contains(roles, "access") {
			return c.usage("--tun requires access in --role")
		}
		decl.exitPort, e = c.declaredExitPort(roles, ports, routes)
		if e != nil {
			return e
		}
		var key string
		if source, ok := f["key-file"]; ok {
			key, e = c.readJoinKey(source)
			if e != nil {
				return e
			}
			if strings.Contains(path, key) {
				return c.usage("invalid output path")
			}
		}
		file, e = ctlCreate(path)
		if e != nil {
			return e
		}
		defer func() {
			if file != nil {
				file.Close()
				os.Remove(path)
			}
		}()
		host, _ := os.Hostname()
		host, _, _ = strings.Cut(strings.ToLower(host), ".")
		if !validNetLabel(host) {
			host = "device"
		}
		var digest string
		token, digest = ctlToken()
		pairing, pairDigest := ctlToken()
		in := consoleJoinRequest{
			Host: host, Name: name, Address: f["address"], Roles: roles, Ports: ports,
			Routes: routes, ExitNode: decl.exitNode, ExitPort: decl.exitPort,
			TokenSHA256: digest, PairingSHA256: pairDigest,
		}
		result, e = c.enroll(in, pairing, "", key)
		if e != nil {
			return e
		}
		if key != "" && result.ConsoleGrant != nil {
			if (result.ExitNode || len(result.Routes) > 0) && result.ExitPort == 0 {
				return ctlBadResponse()
			}
			if decl.exitPort == 0 && (decl.exitNode || len(decl.routes) > 0) {
				decl.exitPort = result.ExitPort
			}
		}
		if !decl.accepts(name, result.ConsoleGrant) {
			return ctlBadResponse()
		}
		// An application alone does not reserve an exit port.
		if !result.ExitNode && len(result.Routes) == 0 && result.ExitPort == 0 {
			decl.exitPort = 0
		}
	}
	data, e := decl.config(endpoint, token, result, c.localSubnets)
	var conflict *ctlError
	if !refresh && e != nil && (e.Code == "tun_conflict" || e.Code == "tun_snapshot") {
		// Enrollment already consumed the join key. Keep the only copy of
		// the device token and the declaration so --refresh can recover.
		conflict = e
		result.TunRoutes = nil
		data, e = decl.config(endpoint, token, result, c.localSubnets)
	}
	if e != nil {
		return e
	}
	if refresh {
		file, e = ctlCreate(filepath.Join(filepath.Dir(path), ".liner-"+rand.Text()+".tmp"))
		if e != nil {
			return e
		}
	}
	e = ctlSave(file, data, path)
	file = nil
	if e != nil {
		return e
	}
	if conflict != nil {
		conflict.Hint += ". Enrollment succeeded. The proxy configuration was saved without a TUN preview. Retry with --refresh"
		return conflict
	}
	if decl.tun {
		switch {
		case !slices.Contains(decl.roles, "access") || !slices.Contains(result.Roles, "access"):
			fmt.Fprintln(c.stderr, "warning: TUN preview omitted without effective access. Check the declared and approved roles and retry with --refresh")
		case result.TunRoutes == nil:
			fmt.Fprintln(c.stderr, "warning: server did not return tun_routes. Saved the proxy without a TUN preview. Upgrade the server and retry with --refresh")
		case len(result.TunRoutes) == 0 && (result.Exit == "" || result.Exit == "none") &&
			!slices.ContainsFunc(result.Groups, func(g consoleSubnet) bool { return g.LAN != "" }):
			fmt.Fprintln(c.stderr, "warning: no routes available for the TUN preview. Retry with --refresh after routes become available")
		default:
			fmt.Fprintln(c.stderr, "Mesh TUN runs on Linux and macOS. No system routes or DNS settings were changed")
			switch {
			case !tunMeshSupported:
				fmt.Fprintln(c.stderr, "Mesh TUN is unsupported on this system. Use enabled: false")
			case decl.tunOn:
				fmt.Fprintln(c.stderr, "TUN stays enabled (enabled: true)")
			default:
				requirements := "as root on macOS"
				if runtime.GOOS == "linux" {
					requirements = "as root on Linux with systemd-resolved"
				}
				fmt.Fprintf(c.stderr, "TUN is staged but disabled (enabled: false). To start it, set enabled: true in %s and run Liner %s\n", path, requirements)
			}
		}
		if decl.tunOn && !strings.Contains(data, "\ntun:\n") {
			fmt.Fprintln(c.stderr, "warning: the enabled TUN was removed. Set enabled: true again once --refresh restores it")
		}
	}
	if refresh {
		fmt.Fprintln(c.stderr, "restart Liner to apply the updated configuration")
	} else if slices.Contains(result.Roles, "access") {
		var hosts strings.Builder
		hosts.WriteString("*.liner 240.*")
		for _, cidr := range result.AvailableRoutes {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
				continue
			}
			// OpenSSH Host accepts globs. Expand only the partial octet.
			octets := (p.Bits() + 7) / 8
			ip := p.Addr().As4()
			for range 1 << (octets*8 - p.Bits()) {
				hosts.WriteByte(' ')
				hosts.WriteString(strings.Join(strings.Split(netip.AddrFrom4(ip).String(), ".")[:octets], "."))
				if octets < 4 {
					hosts.WriteString(".*")
				}
				ip[octets-1]++
			}
		}
		fmt.Fprintf(c.stderr, `add to ~/.ssh/config:
  Host %s
    ProxyCommand nc -X connect -x 127.0.0.1:8087 %%h %%p
browser PAC: http://127.0.0.1:8087/proxy.pac
`, hosts.String())
	}
	c.print(map[string]string{"name": result.Name, "address": result.Address, "group": result.Group, "file": path},
		fmt.Sprintf("NAME\tADDRESS\tGROUP\tFILE\n%s\t%s\t%s\t%s\n", result.Name, result.Address, result.Group, path))
	return nil
}

func (c *ctlRun) change(d *ctlDeclaration, current *ConsoleGrant, token string) (consoleJoinResult, *ctlError) {
	var zero consoleJoinResult
	if _, ok := ctlGrantCapabilities(current); !ok {
		return zero, ctlBadResponse()
	}
	if !validConsoleRoles(d.roles) {
		return zero, c.usage("specify --role to change capabilities")
	}
	exit := d.exitNode || len(d.routes) > 0
	if !slices.Contains(d.roles, "service") && (len(d.ports) > 0 || exit) {
		return zero, c.usage("only service can publish ports or offer an exit")
	}
	if exit && len(d.ports) == 32 {
		return zero, c.usage("an exit allows at most 31 service ports")
	}
	// A previous approval may have committed before the local file was saved.
	if d.exitPort != 0 && d.exitPort != current.ExitPort || current.ExitPort == 0 && (current.ExitNode || len(current.Routes) > 0) {
		return zero, ctlBadResponse()
	}
	d.exitPort = current.ExitPort
	if v, ok := c.flags["exit-port"]; ok {
		p, err := strconv.ParseUint(v, 10, 16)
		if err != nil || p == 0 || !exit {
			return zero, c.usage("expected --exit-port in 1-65535 with --route or --exit")
		}
		if d.exitPort != 0 && d.exitPort != uint16(p) {
			return zero, c.usage("cannot change an established --exit-port")
		}
		d.exitPort = uint16(p)
	}
	in := consoleJoinRequest{Host: current.Name, Roles: d.roles, Ports: d.ports, Routes: d.routes, ExitNode: d.exitNode}
	if exit {
		d.exitPort = cmp.Or(d.exitPort, 3128)
		in.ExitPort = d.exitPort
	}
	if slices.Contains(d.ports, d.exitPort) || exit && slices.Contains(current.Ports, d.exitPort) {
		return zero, c.usage("exit port conflicts with service ports")
	}
	pairing, digest := ctlToken()
	in.PairingSHA256 = digest
	result, e := c.enroll(in, pairing, current.Name+".liner", token)
	if e != nil {
		return zero, e
	}
	if !d.accepts(current.Name, result.ConsoleGrant) || result.ExitPort == 0 && (current.ExitPort != 0 || result.ExitNode || len(result.Routes) > 0) {
		return zero, ctlBadResponse()
	}
	// A first exit request may have been approved without any exit capability.
	d.exitPort = result.ExitPort
	return result, nil
}

func (c *ctlRun) approvalHint(in consoleJoinRequest, j consoleJoinResult) {
	name := cmp.Or(in.Name, in.Host)
	if !validNetDeviceName(name) {
		name = "device"
	}
	fmt.Fprintf(c.stderr, "join id: %s\ncode: %s\napprove: %s/console/#join=%s\nliner ctl approve %s --name %s --role %s --server %s", j.ID, j.Code, c.server, j.ID, j.ID, name, strings.Join(in.Roles, ","), ctlQuote(c.server))
	if len(in.Ports) > 0 {
		fmt.Fprint(c.stderr, " --port "+ctlPortString(in.Ports))
	}
	if len(in.Routes) > 0 {
		fmt.Fprint(c.stderr, " --route "+strings.Join(in.Routes, ","))
	}
	if in.ExitNode {
		fmt.Fprint(c.stderr, " --exit")
	}
	if in.Address != "" {
		fmt.Fprint(c.stderr, " --address "+in.Address)
	}
	fmt.Fprintln(c.stderr, "\nwaiting for approval (timeout 10m)...")
}

func (c *ctlRun) enroll(in consoleJoinRequest, pairing, user, credential string) (consoleJoinResult, *ctlError) {
	var reply consoleResult[consoleJoinResult]
	if e := c.request(context.Background(), "join", user, credential, in, &reply); e != nil {
		return consoleJoinResult{}, e
	}
	j := reply.Result
	if user != "" && j.Status == "approved" {
		if j.ID != "" || j.Code != "" || j.ConsoleGrant == nil {
			return consoleJoinResult{}, ctlBadResponse()
		}
		return j, nil
	}
	if len(j.ID) != 26 || strings.Trim(j.ID, "abcdefghijklmnopqrstuvwxyz234567") != "" {
		return consoleJoinResult{}, ctlBadResponse()
	}
	pollInterval := cmp.Or(c.pollInterval, 2*time.Second)
	delay := pollInterval
	keyed := user == "" && credential != ""
	if keyed {
		if j.Status != "approved" || j.Code != "" || j.ConsoleGrant != nil || j.Groups != nil || j.AvailableRoutes != nil || j.TunRoutes != nil {
			return consoleJoinResult{}, ctlBadResponse()
		}
		delay = 0
	} else {
		if j.Status != "pending" || len(j.Code) != 8 || strings.Trim(j.Code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			return consoleJoinResult{}, ctlBadResponse()
		}
		c.approvalHint(in, j)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(c.joinTimeout, 10*time.Minute))
	defer cancel()
	progress := time.NewTicker(cmp.Or(c.progressInterval, 30*time.Second))
	defer progress.Stop()
	poll := time.NewTimer(delay)
	defer poll.Stop()
	deadline, _ := ctx.Deadline()
	var failures int
	var lastFailure string
	for {
		select {
		case <-ctx.Done():
			message := "approval timed out"
			if failures > 0 {
				message += fmt.Sprintf(" (consecutive poll failures: %d, last: %s)", failures, lastFailure)
			}
			return consoleJoinResult{}, &ctlError{8, "timeout", message, "ask the administrator to check the request before joining again"}
		case <-progress.C:
			if !keyed {
				fmt.Fprintf(c.stderr, "waiting for approval (%s elapsed)\n", time.Since(start).Truncate(time.Second))
			}
		case <-poll.C:
			var r consoleResult[consoleJoinResult]
			var retry ctlPollRetry
			e := c.requestWithRetryInfo(ctx, "join/"+j.ID, "", pairing, nil, &r, &retry)
			if ctx.Err() != nil {
				continue
			}
			if e != nil {
				if !retry.transient {
					return consoleJoinResult{}, e
				}
				failures++
				lastFailure = e.Message
				fmt.Fprintf(c.stderr, "poll failure %d: %s\n", failures, lastFailure)
				if wait := max(pollInterval, retry.after); wait < time.Until(deadline) {
					poll.Reset(wait)
				}
				continue
			}
			if r.Result.Code != "" || r.Result.ID != "" && r.Result.ID != j.ID {
				return consoleJoinResult{}, ctlBadResponse()
			}
			switch r.Result.Status {
			case "pending":
				if keyed {
					return consoleJoinResult{}, ctlBadResponse()
				}
				failures = 0
				poll.Reset(pollInterval)
			case "approved":
				return r.Result, nil
			case "denied", "expired":
				if user != "" {
					return consoleJoinResult{}, &ctlError{7, r.Result.Status, "change request " + r.Result.Status, "check with the administrator before retrying liner ctl join --refresh"}
				}
				return consoleJoinResult{}, &ctlError{7, r.Result.Status, "join request " + r.Result.Status, "ask the administrator, then run liner ctl join again"}
			default:
				return consoleJoinResult{}, ctlBadResponse()
			}
		}
	}
}

// Join and change approvals may only narrow a declaration. Read-only refresh intersects it instead.
func (d ctlDeclaration) accepts(name string, grant *ConsoleGrant) bool {
	if grant == nil || !validNetDeviceName(grant.Name) || name != "" && grant.Name != name {
		return false
	}
	for _, r := range grant.Roles {
		if !slices.Contains(d.roles, r) {
			return false
		}
	}
	if _, ok := consolePorts(&grant.Ports, d.ports); !ok || grant.ExitNode && !d.exitNode {
		return false
	}
	limit, ok := consoleRoutes(d.routes)
	if !ok {
		return false
	}
	routes, ok := consoleRoutes(grant.Routes)
	if !ok || !consoleRoutesSubset(routes, limit) {
		return false
	}
	if len(limit) > 0 || d.exitNode {
		d.exitPort = cmp.Or(d.exitPort, 3128)
	}
	port := grant.ExitPort
	if len(routes) > 0 || grant.ExitNode {
		if !slices.Contains(grant.Roles, "service") || len(grant.Ports) >= 32 {
			return false
		}
		port = cmp.Or(port, 3128)
	}
	return port == 0 || port == d.exitPort && !slices.Contains(d.ports, port)
}

func ctlGrantCapabilities(g *ConsoleGrant) ([]netip.Prefix, bool) {
	if g == nil || !validNetDeviceName(g.Name) || !validConsoleRoles(g.Roles) || !validConsolePorts(g.Ports) || !validNetAllow(g.Allow) {
		return nil, false
	}
	exit := len(g.Routes) > 0 || g.ExitNode
	if (len(g.Ports) > 0 || exit) && !slices.Contains(g.Roles, "service") || exit && len(g.Ports) >= 32 {
		return nil, false
	}
	port := g.ExitPort
	if exit {
		port = cmp.Or(port, 3128)
	}
	if slices.Contains(g.Ports, port) {
		return nil, false
	}
	return consoleRoutes(g.Routes)
}

func (d ctlDeclaration) config(endpoint, token string, j consoleJoinResult, snapshot func() ([]tunMeshSubnet, error)) (string, *ctlError) {
	routes, ok := ctlGrantCapabilities(j.ConsoleGrant)
	if j.Status != "approved" || !ok {
		return "", ctlBadResponse()
	}
	if len(d.roles) > 0 && !validConsoleRoles(d.roles) || d.transport != "http3" && d.transport != "https" {
		return "", ctlBadResponse()
	}
	limit, ok := consoleRoutes(d.routes)
	if !ok {
		return "", ctlBadResponse()
	}
	if (len(limit) > 0 || d.exitNode) && len(d.ports) >= 32 || slices.Contains(d.ports, d.exitPort) {
		return "", ctlBadResponse()
	}
	port := j.ExitPort
	if len(routes) > 0 || j.ExitNode {
		port = cmp.Or(port, 3128)
	}
	selected := j.Exit != "" && j.Exit != "none"
	if selected && (!validNetDeviceName(j.Exit) || !slices.Contains(j.Roles, "access")) {
		return "", ctlBadResponse()
	}
	addr, err := netip.ParseAddr(j.Address)
	if err != nil || !IsMemoryAddress(addr) {
		return "", ctlBadResponse()
	}
	var policy, pac strings.Builder
	addSubnet := func(i int, p netip.Prefix) {
		fmt.Fprintf(&policy, ` (isInNet $h "%s")`, p)
		if i > 0 {
			if i%2 == 0 {
				pac.WriteString(" ||\n                   ")
			} else {
				pac.WriteString(" || ")
			}
		}
		mask := net.IP(net.CIDRMask(p.Bits(), 32))
		fmt.Fprintf(&pac, `isInNet(host, "%s", "%s")`, p.Addr(), mask)
	}
	access := slices.Contains(d.roles, "access") && slices.Contains(j.Roles, "access")
	// Only the entry can exclude this device's own exits behind route aliases.
	preview := d.tun && access && j.TunRoutes != nil
	var prefixes, tunRoutes []netip.Prefix
	groups := map[string]netip.Prefix{}
	for i, g := range j.Groups {
		p, err := netip.ParsePrefix(g.Subnet)
		if err != nil || !validNetLabel(g.Name) || groups[g.Name].IsValid() || !IsMemoryAddress(p.Addr()) || p.Bits() < 8 || p.Bits() > 30 || p != p.Masked() {
			return "", ctlBadResponse()
		}
		groups[g.Name] = p
		addSubnet(i, p)
		if preview {
			prefixes = append(prefixes, p)
			lan, err := parseNetLAN(g.LAN, p)
			if err != nil {
				return "", ctlBadResponse()
			}
			if lan.IsValid() {
				prefixes = append(prefixes, lan)
				tunRoutes = append(tunRoutes, lan)
			}
		}
	}
	if !groups["default"].IsValid() || !groups[j.Group].Contains(addr) {
		return "", ctlBadResponse()
	}
	// Match tun_routes in order against validated visible prefixes.
	next := 0
	// Available routes span devices, so the per-device limit does not apply.
	for i, route := range j.AvailableRoutes {
		p, ok := consoleRoutes([]string{route})
		if !ok || len(p) != 1 {
			return "", ctlBadResponse()
		}
		addSubnet(len(groups)+i, p[0])
		if preview {
			if route != p[0].String() {
				return "", ctlBadResponse()
			}
			prefixes = append(prefixes, p[0])
			if next < len(j.TunRoutes) && j.TunRoutes[next] == route {
				tunRoutes = append(tunRoutes, p[0])
				next++
			}
		}
	}
	if preview {
		if next != len(j.TunRoutes) {
			return "", ctlBadResponse()
		}
		slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
			return a.Addr().Compare(b.Addr())
		})
		for i, p := range prefixes {
			if i > 0 && prefixes[i-1].Overlaps(p) {
				return "", ctlBadResponse()
			}
		}
		address, err := (&TunConfig{}).addressPrefix()
		if err != nil {
			return "", ctlBadResponse()
		}
		for _, p := range tunRoutes {
			if p.Overlaps(address) {
				return "", &ctlError{2, "tun_conflict",
					fmt.Sprintf("mesh route %s overlaps TUN subnet %s", p, address.Masked()),
					"ask the administrator to use a non-overlapping exit alias (real via alias) or change the group LAN"}
			}
		}
		if len(tunRoutes) > 0 {
			if snapshot == nil {
				snapshot = tunMeshLocalSubnets
			}
			local, err := snapshot()
			if err != nil {
				return "", &ctlError{1, "tun_snapshot", "cannot read local IPv4 interfaces or routes", "check access to the local routing table and network interfaces"}
			}
			// A running TUN owns the host route to a literal entry address.
			var bypass []netip.Prefix
			if host, _, err := net.SplitHostPort(endpoint); err == nil {
				if ip, err := netip.ParseAddr(host); err == nil {
					ip = ip.Unmap()
					bypass = append(bypass, netip.PrefixFrom(ip, ip.BitLen()))
				}
			}
			if conflicts := tunMeshConflicts(tunRoutes, local, tunMeshOwnInterface(local), bypass...); len(conflicts) > 0 {
				c := conflicts[0]
				return "", &ctlError{2, "tun_conflict", fmt.Sprintf("mesh route %s overlaps local subnet %s on %q", c.mesh.prefix, c.local.prefix, cmp.Or(c.local.name, "unknown interface")), "ask the administrator to use a non-overlapping exit alias (real via alias) or change the group LAN"}
			}
		}
		if selected {
			tunRoutes = append(tunRoutes, netip.MustParsePrefix("0.0.0.0/0"))
		}
	}

	service := slices.Contains(d.roles, "service") && slices.Contains(j.Roles, "service")
	var exitRoutes strings.Builder
	var full bool
	if service && d.exitPort != 0 && d.exitPort == port {
		full = d.exitNode && j.ExitNode
		// Two overlapping CIDRs intersect at the more specific prefix.
		for _, p := range routes {
			for _, q := range limit {
				if p.Overlaps(q) {
					if p.Bits() > q.Bits() {
						q = p
					}
					fmt.Fprintf(&exitRoutes, ` (isInNet $h "%s")`, q)
				}
			}
		}
	}
	exit := full || exitRoutes.Len() > 0
	var b strings.Builder
	fmt.Fprintf(&b, "# liner-join: role=%s", strings.Join(d.roles, ","))
	if len(d.ports) > 0 {
		fmt.Fprintf(&b, " ports=%s", ctlPortString(d.ports))
	}
	if len(limit) > 0 {
		fmt.Fprintf(&b, " routes=%s", strings.Join(d.routes, ","))
	}
	if d.exitNode {
		b.WriteString(" exit_node=true")
	}
	if d.exitPort != 0 {
		fmt.Fprintf(&b, " exit_port=%d", d.exitPort)
	}
	if d.tun {
		b.WriteString(" tun=true")
	}
	fmt.Fprintf(&b, " transport=%s\ndialer:\n  net: %s://%s.liner:%s@%s\n", d.transport, d.transport, j.Name, token, endpoint)
	if full {
		b.WriteString("  exitlocal: local://?public_only=true\n")
	}
	if service {
		tunnel := false
		for _, p := range j.Ports {
			if !slices.Contains(d.ports, p) {
				continue
			}
			if !tunnel {
				b.WriteString("tunnel:\n")
				tunnel = true
			}
			fmt.Fprintf(&b, `  - remote_listen: ['.liner:%d']
    proxy_pass: '127.0.0.1:%d'
    dialer: net
`, p, p)
		}
		if exit {
			if !tunnel {
				b.WriteString("tunnel:\n")
			}
			fmt.Fprintf(&b, `  - remote_listen: ['exit.liner:%d']
    proxy_pass: '240.0.0.1:%d'
    dialer: net
`, d.exitPort, d.exitPort)
		}
	}
	const ipv4 = `(regexMatch ` + "`" + `^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$` + "`" + ` $h)`
	if exit || access {
		b.WriteString("http:\n")
	}
	if exit {
		fmt.Fprintf(&b, `  - listen: ['240.0.0.1:%d']
    forward:
      policy: |
`, d.exitPort)
		if !full {
			fmt.Fprintf(&b, `        {{- $h := host .Request.Host -}}
        {{- if and (eq .Request.Method "CONNECT") %s (or%s) -}}bypass_auth{{- else -}}reject{{- end -}}
      dialer: local
`, ipv4, exitRoutes.String())
		} else {
			b.WriteString(`        {{- if ne .Request.Method "CONNECT" -}}reject{{- else -}}bypass_auth{{- end -}}
`)
			if exitRoutes.Len() == 0 {
				b.WriteString("      dialer: exitlocal\n")
			} else {
				fmt.Fprintf(&b, `      dialer: |
        {{- $h := host .Request.Host -}}
        {{- if and %s (or%s) -}}local{{- else -}}exitlocal{{- end -}}
`, ipv4, exitRoutes.String())
			}
		}
	}
	if access {
		b.WriteString(`  - listen: ['127.0.0.1:8087']
    forward:
`)
		if selected {
			b.WriteString("      policy: bypass_auth\n")
		} else {
			fmt.Fprintf(&b, `      policy: |
        {{- $h := lower (trimSuffix "." (host .Request.Host)) -}}
        {{- if or (hasSuffix ".liner" $h) (and %s (or%s)) -}}
        bypass_auth
        {{- else -}}
        reject
        {{- end -}}
`, ipv4, policy.String())
		}
		b.WriteString(`      dialer: net
    web:
      - location: /proxy.pac
        index:
          headers: "Content-Type: application/x-ns-proxy-autoconfig"
          body: |
            function FindProxyForURL(url, host) {
`)
		if selected {
			b.WriteString("              return \"PROXY 127.0.0.1:8087\";\n")
		} else {
			fmt.Fprintf(&b, `              host = host.toLowerCase().replace(/\.$/, "");
              if (dnsDomainIs(host, ".liner")) return "PROXY 127.0.0.1:8087";
              if (/^\d+\.\d+\.\d+\.\d+$/.test(host) &&
                  (%s))
                return "PROXY 127.0.0.1:8087";
              return "DIRECT";
`, pac.String())
		}
		b.WriteString("            }\n")
	}
	if len(tunRoutes) > 0 {
		fmt.Fprintf(&b, `tun:
  - enabled: %t
    mesh: true
    forward:
      dialer: net
    routes:
`, d.tunOn)
		for _, p := range tunRoutes {
			fmt.Fprintf(&b, "      - %s\n", p)
		}
	}
	return b.String(), nil
}
