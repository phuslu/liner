module liner

go 1.27.4

require (
	github.com/coder/websocket v1.8.16
	github.com/go-task/slim-sprig/v3 v3.0.0
	github.com/goccy/go-yaml v1.19.2
	github.com/google/shlex v0.0.0-20191202100458-e7afc7fbc510
	github.com/libp2p/go-yamux/v5 v5.1.0
	github.com/mileusna/useragent v1.3.5
	github.com/oschwald/maxminddb-golang/v2 v2.10.0
	github.com/phuslu/chrometls v0.0.0-20261222144756-8687f452298f
	github.com/phuslu/fastdns v0.18.0
	github.com/phuslu/geosite v1.0.20250901
	github.com/phuslu/gosh v0.0.0-20261201154257-c6cf2b49ae33
	github.com/phuslu/log v1.0.140-0.20261214141750-55bfef51f68b
	github.com/phuslu/lru v1.0.26
	github.com/phuslu/pamtester v0.0.0-20261111084113-667a9a515123
	github.com/phuslu/pty v0.0.0-20260904123709-7bfbeb22b99f
	github.com/phuslu/tcp-brutal v1.0.1
	github.com/pkg/sftp v1.13.13
	github.com/puzpuzpuz/xsync/v4 v4.5.2
	github.com/quic-go/quic-go v0.66.0
	github.com/robfig/cron/v3 v3.0.1
	github.com/smallnest/ringbuffer v0.3.0
	github.com/valyala/bytebufferpool v1.0.0
	go4.org/netipx v0.0.0-20260823151212-3075585bcbeb
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
	gvisor.dev/gvisor v0.0.0-20261216104812-d5da90956687
)

require (
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/libp2p/go-buffer-pool v0.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/exp v0.0.0-20261214193729-c46b427933ef // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	mvdan.cc/sh/v3 v3.15.0 // indirect
)

replace github.com/quic-go/quic-go => github.com/phuslu/quic-go v0.0.0-20261130173533-411139a0a025
