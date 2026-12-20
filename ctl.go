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
		"<url> <file.yaml> --role ROLE [--port P[,P]] [--name NAME] [--address IP] [--transport http3|https]\n  liner ctl join --refresh <url> <file.yaml> [--transport http3|https]",
		"role port name address transport refresh", "join https://net.example.com nas.yaml --role service --port 22\n  liner ctl join --refresh https://net.example.com nas.yaml --transport https", 2},
	{"list devices", "List devices and their current grants.", "[--group GROUP]", "group", "list devices --group home", 0},
	{"list services", "List online services.", "[--group GROUP]", "group", "list services", 0},
	{"list pending", "List pending requests. Groups are assigned at approval, so --group does not filter this list.", "[--group GROUP]", "group", "list pending", 0},
	{"list groups", "List network subnets, utilization and address conflicts.", "[--group GROUP]", "group", "list groups", 0},
	{"approve", "Approve a pending request after checking its confirmation code.", "<join-id> --name NAME --role ROLE [--group GROUP] [--address IP] [--port P[,P]|''] [--allow ITEMS|'*'|'']", "name role group address port allow", "approve jz4kq7mxa2tq3n6vw5c7hb4ye7 --name laptop --role access --allow '@home,@work'", 1},
	{"set", "Update only the supplied device fields.", "<name> [--address IP|auto] [--group GROUP] [--allow ITEMS|'*'|''] [--port P[,P]|''] [--yes]", "address group allow port yes", "set nas --allow '@home,@work'\n  liner ctl set nas --allow '*' --yes", 1},
	{"deny", "Deny a pending request.", "<join-id> --yes", "yes", "deny jz4kq7mxa2tq3n6vw5c7hb4ye7 --yes", 1},
	{"revoke", "Revoke a device and its credentials.", "<name> --yes", "yes", "revoke nas --yes", 1},
	{"admin-token", "Create a private administrator token file and print the admins.csv row.", "<username> --out PATH", "out", "admin-token alice --out ~/.liner-admin-token", 1},
	{"help", "Show help without connecting to a server.", "[command [subcommand]]", "", "help list devices", 0},
}

type ctlRun struct {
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
		"port":      "up to 32 comma-separated ports (1-65535), required for service on join. Use '' to clear on approve or set",
		"name":      "device name (lowercase DNS label)",
		"group":     "network group name",
		"address":   "device IPv4 address (or auto with set)",
		"transport": "http3 (default) or https for the local dialer",
		"refresh":   "rewrite the main file from current grants, preserving local declarations",
		"allow":     "separate names or @groups with '|' or ','. Use '*' for all, '' for none",
		"yes":       "required for deny, revoke, set --port and set --allow '*' only",
		"out":       "new private token file",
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
			if eq {
				return c.usage("unexpected value for --" + key)
			}
			v = "true"
		} else if !eq {
			if len(args) == 0 || strings.HasPrefix(args[0], "-") {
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
		if key == "yes" || key == "refresh" {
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
		if topic == "list" || slices.ContainsFunc(ctlCommands, func(cmd ctlCommand) bool { return cmd.name == topic }) {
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
		if topic != "" && topic != "list" && !slices.ContainsFunc(ctlCommands, func(cmd ctlCommand) bool { return cmd.name == topic }) {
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
	needYes := c.cmd == "deny" || c.cmd == "revoke" || c.cmd == "set" && (port || f["allow"] == "*")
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
		for _, k := range []string{"role", "name", "address", "port"} {
			if _, ok := f[k]; ok {
				return &ctlError{2, "invalid", "--refresh does not accept declarations", "收缩请管理员执行 `set --port`；扩大请管理员吊销后重新加入"}
			}
		}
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
	if (c.cmd == "approve" || c.cmd == "join" && f["refresh"] == "") && !validConsoleRoles(roles) {
		return c.usage("expected --role service, access or service,access")
	}
	ports, ok := ctlPorts(f["port"])
	if !ok {
		return c.usage("expected at most 32 distinct ports in 1-65535")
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
		return c.join(ctlEndpoint(u), roles, ports)
	}
	return c.admin(roles, ports)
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

func (c *ctlRun) request(ctx context.Context, action, user, token string, in, out any) *ctlError {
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
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if user != "" {
			req.SetBasicAuth(user, token)
		} else if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return &ctlError{1, "internal", "HTTPS request failed", "check the server, network, TLS certificate and --timeout"}
		}
		const limit = 4 << 20
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if resp.StatusCode == 425 && method == "GET" && attempt == 0 {
			fmt.Fprintln(c.stderr, "retry 1/1: 425 too early")
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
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
				retry := cmp.Or(reply.Error.RetryAfter, first(strconv.Atoi(resp.Header.Get("Retry-After"))))
				return &ctlError{6, "rate_limited", fmt.Sprintf("rate limited (retry_after=%d)", max(1, retry)), "wait before retrying"}
			default:
				return &ctlError{1, "internal", fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode), "check the HTTPS endpoint and server status"}
			}
		}
		if err != nil || len(body) > limit || json.Unmarshal(body, out) != nil {
			return ctlBadResponse()
		}
		// Reject a reflected credential even in a projected public field.
		if token != "" {
			public, err := json.Marshal(out)
			_, auth, _ := strings.Cut(req.Header.Get("Authorization"), " ")
			encoded := base64.RawStdEncoding.EncodeToString([]byte(token))
			if err != nil || bytes.Contains(public, []byte(token)) || bytes.Contains(public, []byte(auth)) || bytes.Contains(public, []byte(encoded)) {
				return ctlBadResponse()
			}
		}
		return nil
	}
}

func ctlBadResponse() *ctlError {
	return &ctlError{1, "internal", "invalid console response", "verify the endpoint and server version"}
}

func (c *ctlRun) admin(roles []string, ports []uint16) *ctlError {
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
	var in any
	var result consoleResult[consoleJoinResult]
	var revoked consoleResult[consoleRevokeRequest]
	var devices consoleList[consoleDevice]
	var services consoleList[consoleService]
	var pending consoleList[consolePending]
	var groups consoleList[consoleGroup]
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
	case "approve":
		if f["name"] == "" || !slices.Contains(roles, "service") && len(ports) > 0 {
			return c.usage("approve requires --name and only service can publish ports")
		}
		in = consoleApproveRequest{ID: c.args[0], Name: f["name"], Group: f["group"], Address: f["address"], Roles: roles, Ports: patch.Ports, Allow: patch.Allow}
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
		if patch.Group == nil && patch.Address == nil && patch.Ports == nil && patch.Allow == nil {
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
	if e := c.request(context.Background(), action, "", token, in, out); e != nil {
		return e
	}

	var table strings.Builder
	group := f["group"]
	switch action {
	case "devices":
		devices.Items = slices.DeleteFunc(devices.Items, func(d consoleDevice) bool { return group != "" && group != d.Group })
		table.WriteString("NAME\tGROUP\tADDRESS\tROLES\tPORTS\tALLOW\tONLINE\tLAST_AUTH\tREMOTE_IP\tFORCING\n")
		for _, d := range devices.Items {
			fmt.Fprintf(&table, "%s\t%s\t%s\t%s\t%s\t%s\t%t\t%s\t%s\t%d\n", d.Name, d.Group, d.Address, strings.Join(d.Roles, ","), ctlPortString(d.Ports), d.Allow, d.Online, d.LastAuth, d.RemoteIP, d.Forcing)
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
		table.WriteString("NAME\tSUBNET\tCAPACITY\tUSED\tUTILIZATION\tCONFLICTS\n")
		for _, g := range groups.Items {
			fmt.Fprintf(&table, "%s\t%s\t%d\t%d\t%.2f%%\t%s\n", g.Name, g.Subnet, g.Capacity, g.Used, 100*g.Utilization, strings.Join(g.Conflicts, ","))
		}
		c.print(groups.Items, table.String())
	case "pending":
		table.WriteString("ID\tHOST\tNAME\tADDRESS\tROLES\tPORTS\tCODE\tFROM\tSUBMITTED\n")
		for _, j := range pending.Items {
			fmt.Fprintf(&table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", j.ID, j.Host, j.Name, j.Address, strings.Join(j.Roles, ","), ctlPortString(j.Ports), j.Code, j.RemoteIP, j.Submitted.Format(time.RFC3339))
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
		c.print(g, fmt.Sprintf("NAME\tGROUP\tADDRESS\tROLES\tPORTS\tALLOW\n%s\t%s\t%s\t%s\t%s\t%s\n", g.Name, g.Group, g.Address, strings.Join(g.Roles, ","), ctlPortString(g.Ports), g.Allow))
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
	transport string
}

func (c *ctlRun) join(endpoint string, roles []string, ports []uint16) *ctlError {
	path := c.args[1]
	local, err := url.Parse(strings.TrimPrefix(path, filepath.VolumeName(path)))
	if !validNetTablePath(path) || filepath.Ext(path) != ".yaml" || err != nil || local.Scheme != "" || local.Host != "" {
		return c.usage("expected a local .yaml file")
	}
	f := c.flags
	refresh := f["refresh"] != ""
	decl := ctlDeclaration{roles, ports, cmp.Or(f["transport"], "http3")}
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
				if !ok || dup || key != "role" && key != "ports" && key != "transport" {
					return c.usage("unknown or duplicate join declaration field")
				}
				values[key] = value
			}
		}
		if v := values["transport"]; v != "" && v != "http3" && v != "https" {
			return c.usage("invalid join declaration")
		}
		decl.transport = cmp.Or(f["transport"], values["transport"], u.Scheme)
		decl.roles = nil
		if values["role"] != "" {
			decl.roles = strings.Split(values["role"], ",")
		}
		decl.ports, ok = ctlPorts(values["ports"])
		if !ok || len(decl.roles) > 0 && !validConsoleRoles(decl.roles) {
			return c.usage("invalid join declaration")
		}
		var reply consoleResult[consoleJoinResult]
		if e = c.request(context.Background(), "self", name+".liner", token, nil, &reply); e != nil {
			return e
		}
		result = reply.Result
		if result.ConsoleGrant == nil || result.Name != name {
			return ctlBadResponse()
		}
		if !declared {
			decl.roles = result.Roles
			decl.ports = result.Ports
		}
	} else {
		_, hasPort := f["port"]
		if slices.Contains(roles, "service") != (len(ports) > 0) || hasPort && len(ports) == 0 {
			return c.usage("declare --port for service only (1-32 ports)")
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
		in := consoleJoinRequest{Host: host, Name: name, Address: f["address"], Roles: roles, Ports: ports, TokenSHA256: digest, PairingSHA256: pairDigest}
		result, e = c.enroll(in, pairing)
		if e != nil {
			return e
		}
		if !decl.accepts(name, result.ConsoleGrant) {
			return ctlBadResponse()
		}
	}
	data, e := decl.config(endpoint, token, result)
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
	if refresh {
		fmt.Fprintln(c.stderr, "restart Liner to apply the updated configuration")
	} else if slices.Contains(result.Roles, "access") {
		io.WriteString(c.stderr, `add to ~/.ssh/config:
  Host *.liner 240.*
    ProxyCommand nc -X connect -x 127.0.0.1:8087 %h %p
browser PAC: http://127.0.0.1:8087/proxy.pac
`)
	}
	c.print(map[string]string{"name": result.Name, "address": result.Address, "group": result.Group, "file": path},
		fmt.Sprintf("NAME\tADDRESS\tGROUP\tFILE\n%s\t%s\t%s\t%s\n", result.Name, result.Address, result.Group, path))
	return nil
}

func (c *ctlRun) enroll(in consoleJoinRequest, pairing string) (consoleJoinResult, *ctlError) {
	var reply consoleResult[consoleJoinResult]
	if e := c.request(context.Background(), "join", "", "", in, &reply); e != nil {
		return consoleJoinResult{}, e
	}
	j := reply.Result
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	_, errID := enc.DecodeString(strings.ToUpper(j.ID))
	_, errCode := enc.DecodeString(j.Code)
	if j.Status != "pending" || len(j.ID) != 26 || len(j.Code) != 8 || errID != nil || errCode != nil {
		return consoleJoinResult{}, ctlBadResponse()
	}
	name := cmp.Or(in.Name, in.Host)
	if !validNetDeviceName(name) {
		name = "device"
	}
	fmt.Fprintf(c.stderr, "join id: %s\ncode: %s\napprove: %s/console/#join=%s\nliner ctl approve %s --name %s --role %s --server %s", j.ID, j.Code, c.server, j.ID, j.ID, name, strings.Join(in.Roles, ","), ctlQuote(c.server))
	if len(in.Ports) > 0 {
		fmt.Fprint(c.stderr, " --port "+ctlPortString(in.Ports))
	}
	if in.Address != "" {
		fmt.Fprint(c.stderr, " --address "+in.Address)
	}
	fmt.Fprintln(c.stderr, "\nwaiting for approval (timeout 10m)...")
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(c.joinTimeout, 10*time.Minute))
	defer cancel()
	progress := time.NewTicker(cmp.Or(c.progressInterval, 30*time.Second))
	defer progress.Stop()
	pollInterval := cmp.Or(c.pollInterval, 2*time.Second)
	poll := time.NewTimer(pollInterval)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return consoleJoinResult{}, &ctlError{8, "timeout", "approval timed out", "ask the administrator to check the request before joining again"}
		case <-progress.C:
			fmt.Fprintf(c.stderr, "waiting for approval (%s elapsed)\n", time.Since(start).Truncate(time.Second))
		case <-poll.C:
			var r consoleResult[consoleJoinResult]
			e := c.request(ctx, "join/"+j.ID, "", pairing, nil, &r)
			if ctx.Err() != nil {
				continue
			}
			if e != nil {
				return consoleJoinResult{}, e
			}
			switch r.Result.Status {
			case "pending":
				poll.Reset(pollInterval)
			case "approved":
				return r.Result, nil
			case "denied", "expired":
				return consoleJoinResult{}, &ctlError{7, r.Result.Status, "join request " + r.Result.Status, "ask the administrator, then run liner ctl join again"}
			default:
				return consoleJoinResult{}, ctlBadResponse()
			}
		}
	}
}

// Initial approval may only narrow a declaration. Refresh intersects it instead.
func (d ctlDeclaration) accepts(name string, grant *ConsoleGrant) bool {
	if grant == nil || !validNetDeviceName(grant.Name) || name != "" && grant.Name != name {
		return false
	}
	for _, r := range grant.Roles {
		if !slices.Contains(d.roles, r) {
			return false
		}
	}
	_, ok := consolePorts(&grant.Ports, d.ports)
	return ok
}

func (d ctlDeclaration) config(endpoint, token string, j consoleJoinResult) (string, *ctlError) {
	if j.Status != "approved" || j.ConsoleGrant == nil || !validNetDeviceName(j.Name) || !validConsoleRoles(j.Roles) || !validConsolePorts(j.Ports) || !validNetAllow(j.Allow) || len(j.Ports) > 0 && !slices.Contains(j.Roles, "service") {
		return "", ctlBadResponse()
	}
	addr, err := netip.ParseAddr(j.Address)
	if err != nil || !IsMemoryAddress(addr) {
		return "", ctlBadResponse()
	}
	var policy, pac strings.Builder
	groups := map[string]netip.Prefix{}
	for i, g := range j.Groups {
		p, err := netip.ParsePrefix(g.Subnet)
		if err != nil || !validNetLabel(g.Name) || groups[g.Name].IsValid() || !IsMemoryAddress(p.Addr()) || p.Bits() < 8 || p.Bits() > 30 || p != p.Masked() {
			return "", ctlBadResponse()
		}
		groups[g.Name] = p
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
	if !groups["default"].IsValid() || !groups[j.Group].Contains(addr) {
		return "", ctlBadResponse()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# liner-join: role=%s", strings.Join(d.roles, ","))
	if len(d.ports) > 0 {
		fmt.Fprintf(&b, " ports=%s", ctlPortString(d.ports))
	}
	fmt.Fprintf(&b, " transport=%s\ndialer:\n  net: %s://%s.liner:%s@%s\n", d.transport, d.transport, j.Name, token, endpoint)
	if slices.Contains(d.roles, "service") && slices.Contains(j.Roles, "service") {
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
	}
	if slices.Contains(d.roles, "access") && slices.Contains(j.Roles, "access") {
		fmt.Fprintf(&b, `http:
  - listen: ['127.0.0.1:8087']
    forward:
      policy: |
        {{- $h := lower (trimSuffix "." (host .Request.Host)) -}}
        {{- if or (hasSuffix ".liner" $h) (and (regexMatch `+"`"+`^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$`+"`"+` $h) (or%s)) -}}
        bypass_auth
        {{- else -}}
        reject
        {{- end -}}
      dialer: net
    web:
      - location: /proxy.pac
        index:
          headers: "Content-Type: application/x-ns-proxy-autoconfig"
          body: |
            function FindProxyForURL(url, host) {
              host = host.toLowerCase().replace(/\.$/, "");
              if (dnsDomainIs(host, ".liner")) return "PROXY 127.0.0.1:8087";
              if (/^\d+\.\d+\.\d+\.\d+$/.test(host) &&
                  (%s))
                return "PROXY 127.0.0.1:8087";
              return "DIRECT";
            }
`, policy.String(), pac.String())
	}
	return b.String(), nil
}
